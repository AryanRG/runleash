//! Process, memory probe, tree tracking, and session confirmation contract tests
//! (sections 4.3, 4.4, 4.5, and 7.2).

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::OwnedFd;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use runleash_core::traits::{
    MemoryProbe, PipeId, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable, RunMarker,
    Signal,
};
use runleash_core::tree::{
    FORK_BOMB_THRESHOLD, RUN_ID_ENV_VAR, SessionCheckContext, SessionConfirmation, TrackedTree,
    TreeScanOptions, confirm_session,
};
use runleash_sys::unix::spawn::cloexec_pipe;
use runleash_testkit::process::{FakeProcessControl, FakeProcessTable, RecordedSignal};

#[cfg(target_os = "linux")]
use runleash_sys::linux::{
    memory::LinuxMemoryProbe as NativeMemoryProbe,
    process::{
        LinuxProcessControl as NativeProcessControl, LinuxProcessTable as NativeProcessTable,
        pipe_id_for_fd,
    },
};

#[cfg(target_os = "macos")]
use runleash_sys::macos::{
    memory::MacOsMemoryProbe as NativeMemoryProbe,
    process::{
        MacOsProcessControl as NativeProcessControl, MacOsProcessTable as NativeProcessTable,
        pipe_id_for_fd,
    },
};

const POLL_INTERVAL: Duration = Duration::from_millis(20);
const DEFAULT_DEADLINE: Duration = Duration::from_secs(10);

struct ChildGuard(Child);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(child)
    }

    fn id(&self) -> u32 {
        self.0.id()
    }

    fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.0.stdin.take()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.0.try_wait()
    }

    fn wait(&mut self) -> std::io::Result<ExitStatus> {
        self.0.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct ProcGuard(ProcId);

impl Drop for ProcGuard {
    fn drop(&mut self) {
        let _ = NativeProcessControl.signal_process(self.0, Signal::Kill);
    }
}

fn wait_until<T, F>(deadline: Duration, mut check: F) -> Option<T>
where
    F: FnMut() -> Option<T>,
{
    let start = Instant::now();
    loop {
        if let Some(value) = check() {
            return Some(value);
        }
        if start.elapsed() >= deadline {
            return None;
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

fn spawn_fixture_process(
    alloc_mib: usize,
    extra_envs: &[(&str, &str)],
    clear_marker: bool,
) -> std::io::Result<(ChildGuard, BufReader<std::process::ChildStdout>)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_leash-fixture"));
    cmd.args(["process", "--alloc-mib", &alloc_mib.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    if clear_marker {
        cmd.env_remove(RUN_ID_ENV_VAR);
    }
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    let mut child = ChildGuard::new(cmd.spawn()?);
    let stdout = child
        .0
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing piped stdout on fixture"))?;
    Ok((child, BufReader::new(stdout)))
}

fn read_until_ready<R: BufRead>(reader: &mut R) -> std::io::Result<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "fixture closed stdout before printing READY",
            ));
        }
        let trimmed = line.trim().to_owned();
        if trimmed == "READY" {
            return Ok(lines);
        }
        lines.push(trimmed);
    }
}

fn parse_prefixed_i32(lines: &[String], prefix: &str) -> std::io::Result<i32> {
    let raw = lines
        .iter()
        .find_map(|line| line.strip_prefix(prefix))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected line with prefix {prefix:?} in {lines:?}"),
            )
        })?;
    raw.trim().parse().map_err(|err| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid integer after {prefix:?}: {err}"),
        )
    })
}

#[test]
fn leash_fixture_binary_is_built_and_runnable() {
    let status = Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
        .args(["exit", "0"])
        .status()
        .expect("run leash-fixture exit 0");
    assert_eq!(status.code(), Some(0));

    let nonzero = Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
        .args(["exit", "42"])
        .status()
        .expect("run leash-fixture exit 42");
    assert_eq!(nonzero.code(), Some(42));
}

#[test]
fn process_table_lookup_snapshot_and_command_work_for_system_and_fixture_binaries() {
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;
    let self_pid = i32::try_from(std::process::id()).expect("pid fits i32");

    let mut sleep_child = ChildGuard::new(
        Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sleep"),
    );
    let mut sh_child = ChildGuard::new(
        Command::new("/bin/sh")
            .args(["-c", "read _"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sh"),
    );
    let (mut fixture_child, mut fixture_out) =
        spawn_fixture_process(0, &[], false).expect("spawn fixture");
    read_until_ready(&mut fixture_out).expect("fixture ready");

    let pids = [
        i32::try_from(sleep_child.id()).expect("sleep pid"),
        i32::try_from(sh_child.id()).expect("sh pid"),
        i32::try_from(fixture_child.id()).expect("fixture pid"),
    ];

    let snap = table.snapshot().expect("snapshot process table");
    for pid in pids {
        let info = table.lookup(pid).expect("lookup live child");
        assert_eq!(info.id.pid, pid);
        assert!(
            info.id.start.is_some(),
            "same-user child must have start time"
        );
        assert_eq!(info.ppid, self_pid);
        assert!(!info.zombie);
        assert!(
            snap.iter().any(|p| p.id == info.id),
            "snapshot must include child pid {pid}"
        );
        let cmd = wait_until(Duration::from_secs(2), || {
            table
                .command(info.id)
                .filter(|command| !command.args.is_empty())
        })
        .expect("command line with non-empty argv for child within 2s");
        assert!(!cmd.args.is_empty(), "argv must be non-empty for pid {pid}");
    }

    for pid in pids {
        if let Ok(info) = table.lookup(pid) {
            let _ = ctl.signal_process(info.id, Signal::Kill);
        }
    }
    let _ = sleep_child.wait();
    let _ = sh_child.wait();
    let _ = fixture_child.wait();
}

#[test]
fn run_marker_contract_for_bin_sleep_bin_sh_and_leash_fixture() {
    let table = NativeProcessTable;
    let marker_val = "m3-contract-run-marker-01";

    let sleep_child = ChildGuard::new(
        Command::new("/bin/sleep")
            .arg("30")
            .env(RUN_ID_ENV_VAR, marker_val)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sleep"),
    );
    let sh_child = ChildGuard::new(
        Command::new("/bin/sh")
            .args(["-c", "read _"])
            .env(RUN_ID_ENV_VAR, marker_val)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn /bin/sh"),
    );
    let (fixture_marked, mut out_marked) =
        spawn_fixture_process(0, &[(RUN_ID_ENV_VAR, marker_val)], false)
            .expect("spawn marked fixture");
    read_until_ready(&mut out_marked).expect("marked fixture ready");
    let (fixture_unmarked, mut out_unmarked) =
        spawn_fixture_process(0, &[], true).expect("spawn unmarked fixture");
    read_until_ready(&mut out_unmarked).expect("unmarked fixture ready");

    let sleep_id = table
        .lookup(i32::try_from(sleep_child.id()).expect("pid"))
        .expect("lookup sleep")
        .id;
    let sh_id = table
        .lookup(i32::try_from(sh_child.id()).expect("pid"))
        .expect("lookup sh")
        .id;
    let marked_id = table
        .lookup(i32::try_from(fixture_marked.id()).expect("pid"))
        .expect("lookup marked fixture")
        .id;
    let unmarked_id = table
        .lookup(i32::try_from(fixture_unmarked.id()).expect("pid"))
        .expect("lookup unmarked fixture")
        .id;

    // Non-Apple binary always exposes its marker when set and Absent when omitted.
    assert_eq!(
        table.run_marker(marked_id),
        RunMarker::Value(OsString::from(marker_val))
    );
    assert_eq!(table.run_marker(unmarked_id), RunMarker::Absent);

    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            table.run_marker(sleep_id),
            RunMarker::Value(OsString::from(marker_val))
        );
        assert_eq!(
            table.run_marker(sh_id),
            RunMarker::Value(OsString::from(marker_val))
        );
    }

    #[cfg(target_os = "macos")]
    {
        // Section 4.3 & 7.2: SIP-enabled macOS hosts withhold Apple platform binary
        // environments via KERN_PROCARGS2 (RunMarker::Unreadable), while runners without
        // that restriction expose the real marker value. Neither binary may ever look
        // Absent or return a wrong value, and both platform binaries must behave alike.
        let expected = RunMarker::Value(OsString::from(marker_val));
        let sleep_marker = table.run_marker(sleep_id);
        let sh_marker = table.run_marker(sh_id);
        assert!(
            sleep_marker == RunMarker::Unreadable || sleep_marker == expected,
            "unexpected /bin/sleep run marker on macOS: {sleep_marker:?}"
        );
        assert!(
            sh_marker == RunMarker::Unreadable || sh_marker == expected,
            "unexpected /bin/sh run marker on macOS: {sh_marker:?}"
        );
        assert_eq!(
            sleep_marker, sh_marker,
            "/bin/sleep and /bin/sh run markers should agree on macOS"
        );
    }

    drop(sleep_child);
    drop(sh_child);
    drop(fixture_marked);
    drop(fixture_unmarked);
}

fn wait_for_shell_sleep(table: &NativeProcessTable, pid: i32) -> Option<ProcInfo> {
    // The shell can report $! and redirect the child's output before it execs sleep.
    // PID and start time survive exec, but marker visibility on macOS can change.
    wait_until(DEFAULT_DEADLINE, || {
        let info = table.lookup(pid).ok()?;
        (!info.zombie && info.id.start.is_some() && info.name == "sleep").then_some(info)
    })
}

#[test]
fn holds_pipe_and_session_confirmation_work_for_bin_sleep_after_bin_sh_exits() {
    // Sections 4.3, 4.5, and 7.2: in a dedicated session, `/bin/sh` starts `/bin/sleep`,
    // then both the session leader and `/bin/sh` exit. Even without a readable environment,
    // the surviving `/bin/sleep` is recognized via the inherited output pipe identity.
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;
    let self_pid = i32::try_from(std::process::id()).expect("pid fits i32");
    let self_sid = table.lookup(self_pid).expect("lookup self").sid;

    let (read_end, write_end): (OwnedFd, OwnedFd) = cloexec_pipe().expect("create cloexec pipe");
    let pipe_id = pipe_id_for_fd(&write_end).expect("pipe_id_for_fd on write end");

    let mut leader_child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
            .args(["process", "--alloc-mib", "0"])
            .env("LEASH_FIXTURE_SETSID", "1")
            .env(
                "LEASH_FIXTURE_DETACH_SHELL_CMD",
                "/bin/sleep 30 & echo CHILD $!",
            )
            .env_remove(RUN_ID_ENV_VAR)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(write_end))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn session leader fixture"),
    );

    let mut reader = BufReader::new(std::fs::File::from(read_end));
    let lines = read_until_ready(&mut reader).expect("leader fixture ready");
    let sid = parse_prefixed_i32(&lines, "SID ").expect("parse SID");
    let sleep_pid = parse_prefixed_i32(&lines, "CHILD ").expect("parse CHILD");
    assert_ne!(sid, self_sid, "leader must run in a dedicated session");

    let leader_info = table.lookup(sid).expect("lookup session leader");
    assert_eq!(leader_info.sid, sid);

    let sleep_info = wait_for_shell_sleep(&table, sleep_pid)
        .expect("the shell child should exec /bin/sleep in the dedicated session");
    let _sleep_guard = ProcGuard(sleep_info.id);
    assert_eq!(
        sleep_info.sid, sid,
        "/bin/sleep must belong to the dedicated session"
    );

    // Exit and reap the session leader while /bin/sleep keeps running and holding the pipe.
    drop(leader_child.take_stdin());
    let status = leader_child.wait().expect("wait for session leader");
    assert!(status.success(), "session leader exited with {status}");
    let leader_gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(sid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(leader_gone.is_some(), "session leader should be gone");

    let holds = table
        .holds_pipe(sleep_info.id, &[pipe_id])
        .expect("holds_pipe for /bin/sleep");
    assert!(holds, "/bin/sleep must hold the inherited stdout pipe");

    let bogus_pipe = PipeId {
        device: u64::MAX,
        id: u64::MAX - 1,
    };
    assert!(
        !table
            .holds_pipe(sleep_info.id, &[bogus_pipe])
            .expect("holds_pipe bogus")
    );

    // Verify session confirmation uses the live pipe probe on the real snapshot after the
    // dedicated leader and /bin/sh have both exited.
    let snap = table.snapshot().expect("snapshot");
    let empty_stored = HashSet::new();
    let excluded = HashSet::new();
    let ctx = SessionCheckContext {
        leader: leader_info.id,
        stored: &empty_stored,
        output_pipes: &[pipe_id],
        run_id: None,
        excluded_pids: &excluded,
        same_boot: true,
    };
    assert_eq!(
        confirm_session(&ctx, &snap, &table),
        SessionConfirmation::Confirmed
    );

    ctl.signal_process(sleep_info.id, Signal::Kill)
        .expect("kill surviving /bin/sleep");
    let gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(sleep_pid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(gone.is_some(), "/bin/sleep should exit after SIGKILL");
    drop(reader);
}

#[test]
fn redirected_bin_sleep_after_sh_exit_is_unconfirmed_and_unverified() {
    // Sections 4.5 and 7.2: in a dedicated session, `/bin/sh` starts `/bin/sleep >/dev/null 2>&1`
    // and exits, and the session leader also exits. With output redirected away from the run's
    // pipes and no stored identity for `/bin/sleep`, only a readable, matching run marker
    // can confirm the session. Otherwise the member must be reported as unverified.
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;
    let marker_val = "m3-contract-redirected-sleep-01";

    let (read_end, write_end): (OwnedFd, OwnedFd) = cloexec_pipe().expect("create cloexec pipe");
    let pipe_id = pipe_id_for_fd(&write_end).expect("pipe_id_for_fd on write end");

    let mut leader_child = ChildGuard::new(
        Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
            .args(["process", "--alloc-mib", "0"])
            .env("LEASH_FIXTURE_SETSID", "1")
            .env(
                "LEASH_FIXTURE_DETACH_SHELL_CMD",
                "/bin/sleep 30 >/dev/null 2>&1 & echo CHILD $!",
            )
            .env(RUN_ID_ENV_VAR, marker_val)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(write_end))
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn session leader fixture"),
    );

    let mut reader = BufReader::new(std::fs::File::from(read_end));
    let lines = read_until_ready(&mut reader).expect("leader fixture ready");
    let sid = parse_prefixed_i32(&lines, "SID ").expect("parse SID");
    let sleep_pid = parse_prefixed_i32(&lines, "CHILD ").expect("parse CHILD");

    let leader_info = table.lookup(sid).expect("lookup session leader");
    let sleep_info = wait_for_shell_sleep(&table, sleep_pid)
        .expect("the shell child should exec /bin/sleep with redirected output");
    let _sleep_guard = ProcGuard(sleep_info.id);
    assert_eq!(sleep_info.sid, sid);

    drop(leader_child.take_stdin());
    let status = leader_child.wait().expect("wait for session leader");
    assert!(status.success(), "session leader exited with {status}");
    let leader_gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(sid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(leader_gone.is_some(), "session leader should be gone");

    let pipe_released = wait_until(DEFAULT_DEADLINE, || {
        (!table.holds_pipe(sleep_info.id, &[pipe_id]).ok()?).then_some(())
    });
    assert!(
        pipe_released.is_some(),
        "redirected /bin/sleep must not hold the output pipe"
    );

    let snap = table.snapshot().expect("snapshot");
    let stored = HashSet::from([leader_info.id]);
    let excluded = HashSet::new();

    // Without a marker (or when the environment is unreadable), both Linux and macOS
    // must report Unconfirmed and list /bin/sleep under unverified_session_members.
    let ctx_no_marker = SessionCheckContext {
        leader: leader_info.id,
        stored: &stored,
        output_pipes: &[pipe_id],
        run_id: None,
        excluded_pids: &excluded,
        same_boot: true,
    };
    let mut tree = TrackedTree::new(leader_info.id);
    let scan = tree.update_for_recovery(&ctx_no_marker, &snap, &table, false);
    assert_eq!(scan.confirmation, SessionConfirmation::Unconfirmed);
    assert!(scan.should_warn_session_unconfirmed());
    assert!(
        scan.update.live.is_empty(),
        "unconfirmed /bin/sleep must not enter live tracked set"
    );
    assert!(
        scan.unverified_session_members
            .iter()
            .any(|p| p.id == sleep_info.id),
        "redirected /bin/sleep must be listed in unverified_session_members"
    );

    let ctx_with_marker = SessionCheckContext {
        leader: leader_info.id,
        stored: &stored,
        output_pipes: &[pipe_id],
        run_id: Some(OsStr::new(marker_val)),
        excluded_pids: &excluded,
        same_boot: true,
    };

    #[cfg(target_os = "macos")]
    {
        match table.run_marker(sleep_info.id) {
            RunMarker::Unreadable => {
                // SIP-protected macOS host: KERN_PROCARGS2 withholds /bin/sleep's env,
                // so recovery stays Unconfirmed even when run_id is configured.
                let mut mac_tree = TrackedTree::new(leader_info.id);
                let mac_scan = mac_tree.update_for_recovery(&ctx_with_marker, &snap, &table, true);
                assert_eq!(mac_scan.confirmation, SessionConfirmation::Unconfirmed);
                assert!(mac_scan.should_warn_session_unconfirmed());
                assert!(mac_scan.update.live.is_empty());
                assert!(
                    mac_scan
                        .unverified_session_members
                        .iter()
                        .any(|p| p.id == sleep_info.id),
                    "redirected /bin/sleep must be listed in unverified_session_members"
                );
            }
            RunMarker::Value(val) => {
                // macOS environment where KERN_PROCARGS2 exposes Apple-binary env:
                // the matching RUNLEASH_RUN_ID confirms the session.
                assert_eq!(val, OsStr::new(marker_val));
                assert_eq!(
                    confirm_session(&ctx_with_marker, &snap, &table),
                    SessionConfirmation::Confirmed
                );
            }
            other => {
                panic!("unexpected /bin/sleep run marker on macOS: {other:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        // With RUNLEASH_RUN_ID enabled on Linux, /proc/<pid>/environ confirms the session.
        assert_eq!(
            confirm_session(&ctx_with_marker, &snap, &table),
            SessionConfirmation::Confirmed
        );
    }

    ctl.signal_process(sleep_info.id, Signal::Kill)
        .expect("kill redirected /bin/sleep");
    let gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(sleep_pid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(gone.is_some(), "/bin/sleep should exit after SIGKILL");
    drop(reader);
}

#[test]
fn tracked_tree_rule_2_discovers_real_forked_grandchild() {
    // Section 4.5 Rule 2: parent -> child (in its own session via setsid) -> grandchild.
    // Because child and grandchild are outside parent's session and pgid, and markers/Rule 5
    // are disabled, only fixed-point Rule 2 expansion can discover both child and grandchild.
    let table = NativeProcessTable;

    let (mut parent, mut parent_out) = spawn_fixture_process(
        0,
        &[
            ("LEASH_FIXTURE_SETSID", "1"),
            ("LEASH_FIXTURE_SPAWN_DEPTH", "2"),
            ("LEASH_FIXTURE_CHILD_SETSID", "1"),
        ],
        true,
    )
    .expect("spawn parent fixture");
    let lines = read_until_ready(&mut parent_out).expect("parent fixture ready");
    let descendants: Vec<i32> = lines
        .iter()
        .filter_map(|line| line.strip_prefix("DESCENDANT "))
        .map(|s| s.trim().parse::<i32>().expect("parse descendant pid"))
        .collect();
    assert_eq!(
        descendants.len(),
        2,
        "expected child and grandchild PIDs, got {lines:?}"
    );
    let child_pid = descendants[0];
    let grandchild_pid = descendants[1];

    let parent_pid = i32::try_from(parent.id()).expect("parent pid");
    let parent_info = table.lookup(parent_pid).expect("lookup parent");
    let child_info = table.lookup(child_pid).expect("lookup child");
    let grandchild_info = table.lookup(grandchild_pid).expect("lookup grandchild");
    let _child_guard = ProcGuard(child_info.id);
    let _grandchild_guard = ProcGuard(grandchild_info.id);

    assert_eq!(child_info.ppid, parent_pid);
    assert_eq!(child_info.sid, child_pid);
    assert_ne!(child_info.sid, parent_info.sid);
    assert_ne!(child_info.pgid, parent_info.pgid);
    assert_eq!(grandchild_info.ppid, child_pid);
    assert_eq!(grandchild_info.sid, child_pid);

    let mut tree = TrackedTree::new(parent_info.id);
    let snap = table.snapshot().expect("snapshot");
    let empty_pre = HashSet::new();
    let excluded = HashSet::new();
    let opts = TreeScanOptions {
        run_id: None,
        scan_markers: false,
        session_confirmed: true,
        supervisor_pid: None,
        preexisting_supervisor_children: &empty_pre,
        excluded_pids: &excluded,
    };
    let update = tree.update(&snap, &table, &opts);

    assert!(update.live.iter().any(|p| p.id == parent_info.id));
    assert!(
        update.live.iter().any(|p| p.id == child_info.id),
        "Rule 2 must discover child outside parent's session"
    );
    assert!(
        update.live.iter().any(|p| p.id == grandchild_info.id),
        "Rule 2 fixed-point expansion must discover grandchild"
    );
    assert!(update.newly_tracked.contains(&child_info.id));
    assert!(update.newly_tracked.contains(&grandchild_info.id));

    drop(parent.take_stdin());
    let _ = parent.wait();
}

#[test]
fn tracked_tree_rule_3_keeps_real_setsid_escapee_after_parent_exits() {
    // Section 4.5 Rule 3: a child calls `setsid()`, is seen in snapshot 1 while its parent
    // is alive, and then its parent exits so it is reparented. Snapshot 2 must still track
    // the escaped child by its verified ProcId with no session, parent, or marker match.
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;

    let (mut parent, mut parent_out) = spawn_fixture_process(
        0,
        &[
            ("LEASH_FIXTURE_SETSID", "1"),
            ("LEASH_FIXTURE_SPAWN_DEPTH", "1"),
            ("LEASH_FIXTURE_CHILD_SETSID", "1"),
            ("LEASH_FIXTURE_ORPHAN_CHILD", "1"),
        ],
        true,
    )
    .expect("spawn parent fixture");
    let lines = read_until_ready(&mut parent_out).expect("parent fixture ready");
    let escapee_pid = parse_prefixed_i32(&lines, "DESCENDANT ").expect("parse DESCENDANT");

    let parent_pid = i32::try_from(parent.id()).expect("parent pid");
    let parent_info = table.lookup(parent_pid).expect("lookup parent");
    let escapee_info = table.lookup(escapee_pid).expect("lookup escapee");
    let _escapee_guard = ProcGuard(escapee_info.id);

    assert_eq!(escapee_info.ppid, parent_pid);
    assert_eq!(escapee_info.sid, escapee_pid);
    assert_ne!(escapee_info.sid, parent_info.sid);

    let mut tree = TrackedTree::new(parent_info.id);
    let empty_pre = HashSet::new();
    let excluded = HashSet::new();
    let opts = TreeScanOptions {
        run_id: None,
        scan_markers: false,
        session_confirmed: true,
        supervisor_pid: None,
        preexisting_supervisor_children: &empty_pre,
        excluded_pids: &excluded,
    };

    // Snapshot 1: parent is alive; Rule 2 discovers the setsid child and stores its ProcId.
    let snap1 = table.snapshot().expect("snapshot 1");
    let update1 = tree.update(&snap1, &table, &opts);
    assert!(update1.live.iter().any(|p| p.id == parent_info.id));
    assert!(update1.live.iter().any(|p| p.id == escapee_info.id));
    assert!(tree.tracked.contains(&escapee_info.id));

    // Parent exits and is reaped while the setsid child continues running.
    drop(parent.take_stdin());
    let status = parent.wait().expect("wait for parent");
    assert!(status.success(), "parent exited with {status}");

    let reparented = wait_until(DEFAULT_DEADLINE, || {
        let parent_gone = matches!(table.lookup(parent_pid), Err(ProbeError::Gone));
        let child = table.lookup(escapee_pid).ok()?;
        (parent_gone && child.ppid != parent_pid).then_some(child)
    })
    .expect("parent should exit and escapee should be reparented");
    assert_eq!(reparented.id, escapee_info.id);

    // Snapshot 2: parent is gone, escapee is in its own session and reparented, markers off.
    // Rule 3 must still keep the escapee in update2.live.
    let snap2 = table.snapshot().expect("snapshot 2");
    let update2 = tree.update(&snap2, &table, &opts);
    assert!(
        update2.live.iter().any(|p| p.id == escapee_info.id),
        "Rule 3 must keep previously tracked setsid escapee live after parent exits"
    );
    assert!(!update2.live.iter().any(|p| p.id == parent_info.id));

    ctl.signal_process(escapee_info.id, Signal::Kill)
        .expect("kill setsid escapee");
    let gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(escapee_pid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(gone.is_some(), "escapee should exit after SIGKILL");
}

#[test]
fn memory_probe_measures_incompressible_allocation_accurately() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;
    let alloc_mib = 64usize;

    let (child, mut stdout) =
        spawn_fixture_process(alloc_mib, &[], false).expect("spawn alloc fixture");
    read_until_ready(&mut stdout).expect("alloc fixture ready");

    let pid = i32::try_from(child.id()).expect("fixture pid");
    let info = table.lookup(pid).expect("lookup fixture");
    let sample = probe.sample(info.id).expect("sample fixture memory");

    let min_expected = 48 * 1024 * 1024u64;
    let max_expected = 160 * 1024 * 1024u64;
    assert!(
        sample.physical_now >= min_expected && sample.physical_now <= max_expected,
        "expected physical_now near 64 MiB (48..160 MiB), got {} bytes",
        sample.physical_now
    );

    #[cfg(target_os = "linux")]
    assert_eq!(sample.lifetime_peak, None);

    #[cfg(target_os = "macos")]
    {
        let peak = sample.lifetime_peak.expect("macOS reports lifetime_peak");
        assert!(
            peak >= sample.physical_now,
            "expected lifetime_peak ({peak}) >= physical_now ({})",
            sample.physical_now
        );
        assert!(!sample.degraded);
    }

    // Wrong start time -> Gone; missing start time -> Denied.
    let wrong_id = ProcId {
        pid,
        start: Some(info.id.start.expect("start").wrapping_add(1)),
    };
    assert!(matches!(probe.sample(wrong_id), Err(ProbeError::Gone)));
    assert!(matches!(
        probe.sample(ProcId { pid, start: None }),
        Err(ProbeError::Denied)
    ));

    drop(child);
}

#[test]
fn memory_probe_excludes_clean_read_only_file_cache() {
    // Sections 4.3, 4.4, and 7.2: mapping a 64 MiB read-only file and faulting every page
    // must not be counted as dirty/anonymous physical memory.
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;

    let mut tmp = tempfile::NamedTempFile::new().expect("create temp file for mmap");
    let mut chunk = vec![0u8; 64 * 1024];
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for _ in 0..1024 {
        for word in chunk.chunks_exact_mut(8) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            word.copy_from_slice(&state.wrapping_mul(0x2545_f491_4f6c_dd1d).to_ne_bytes());
        }
        tmp.write_all(&chunk).expect("write mmap file chunk");
    }
    tmp.flush().expect("flush mmap temp file");
    let path_str = tmp
        .path()
        .to_str()
        .expect("temp file path is valid UTF-8")
        .to_owned();

    let (child, mut stdout) =
        spawn_fixture_process(0, &[("LEASH_FIXTURE_MMAP_FILE", &path_str)], false)
            .expect("spawn mmap fixture");
    let lines = read_until_ready(&mut stdout).expect("mmap fixture ready");
    assert!(
        lines.iter().any(|line| line.starts_with("MMAP_SUM ")),
        "expected MMAP_SUM confirmation from fixture, got {lines:?}"
    );

    let pid = i32::try_from(child.id()).expect("fixture pid");
    let info = table.lookup(pid).expect("lookup mmap fixture");
    let sample = probe.sample(info.id).expect("sample mmap fixture");

    let max_expected_clean = 32 * 1024 * 1024u64;
    if !sample.degraded {
        assert!(
            sample.physical_now < max_expected_clean,
            "clean 64 MiB read-only file mapping should be excluded from physical_now, got {} bytes",
            sample.physical_now
        );
    }

    #[cfg(target_os = "linux")]
    {
        if !sample.degraded {
            let rss_estimate = probe
                .sample_fast_estimate(info.id)
                .expect("sample_fast_estimate for mmap fixture");
            assert!(
                rss_estimate >= 48 * 1024 * 1024,
                "expected VmRSS estimate to reflect faulted 64 MiB file pages, got {rss_estimate} bytes"
            );
        }
    }

    #[cfg(target_os = "macos")]
    {
        assert!(!sample.degraded);
    }

    drop(child);
    drop(tmp);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_memory_probe_lifetime_peak_detects_dropped_allocation_spike() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;

    let (child, mut stdout) =
        spawn_fixture_process(64, &[("LEASH_FIXTURE_SPIKE_DROP", "1")], false)
            .expect("spawn spike fixture");
    read_until_ready(&mut stdout).expect("spike fixture ready");

    let pid = i32::try_from(child.id()).expect("fixture pid");
    let info = table.lookup(pid).expect("lookup fixture");
    let sample = probe
        .sample(info.id)
        .expect("sample fixture after spike drop");
    let peak = sample.lifetime_peak.expect("macOS lifetime_peak");
    assert!(
        peak >= 48 * 1024 * 1024,
        "expected lifetime_peak >= 48 MiB after 64 MiB spike drop, got {peak} bytes"
    );

    drop(child);
}

#[test]
fn zombie_child_is_detected_and_memory_probe_returns_gone() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;

    let (parent, mut stdout) = spawn_fixture_process(0, &[("LEASH_FIXTURE_ZOMBIE", "1")], false)
        .expect("spawn zombie fixture");
    let pre_lines = read_until_ready(&mut stdout).expect("zombie fixture ready");
    let zombie_pid = parse_prefixed_i32(&pre_lines, "ZOMBIE ").expect("parse ZOMBIE");

    let zombie_info = wait_until(DEFAULT_DEADLINE, || {
        let info = table.lookup(zombie_pid).ok()?;
        info.zombie.then_some(info)
    })
    .expect("child should transition to zombie state");

    assert!(zombie_info.zombie);
    assert!(zombie_info.id.start.is_some());

    let snap = table.snapshot().expect("snapshot with zombie");
    assert!(
        snap.iter().any(|p| p.id == zombie_info.id && p.zombie),
        "snapshot must report zombie child"
    );

    // Section 3.3.7 & 4.4: zombies hold no memory and must return Gone, never Other/Denied.
    assert!(matches!(
        probe.sample(zombie_info.id),
        Err(ProbeError::Gone)
    ));

    drop(parent);
}

#[test]
fn process_control_verifies_identity_before_signalling() {
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;

    let (mut child, mut stdout) = spawn_fixture_process(0, &[], false).expect("spawn fixture");
    read_until_ready(&mut stdout).expect("fixture ready");

    let pid = i32::try_from(child.id()).expect("fixture pid");
    let info = table.lookup(pid).expect("lookup fixture");

    // Wrong start time must fail with Gone and leave process running.
    let reused_id = ProcId {
        pid,
        start: Some(info.id.start.expect("start").wrapping_add(42)),
    };
    assert!(matches!(
        ctl.signal_process(reused_id, Signal::Kill),
        Err(ProbeError::Gone)
    ));
    assert!(child.try_wait().expect("try_wait").is_none());

    // Missing start time must fail with Denied and leave process running.
    assert!(matches!(
        ctl.signal_process(ProcId { pid, start: None }, Signal::Kill),
        Err(ProbeError::Denied)
    ));
    assert!(child.try_wait().expect("try_wait").is_none());

    // Valid identity supports SIGSTOP, SIGCONT, and SIGKILL.
    ctl.signal_process(info.id, Signal::Stop)
        .expect("SIGSTOP fixture");
    ctl.signal_process(info.id, Signal::Continue)
        .expect("SIGCONT fixture");
    ctl.signal_process(info.id, Signal::Kill)
        .expect("SIGKILL fixture");

    let status = child.wait().expect("wait for killed fixture");
    assert!(!status.success());
}

#[test]
fn fake_probe_contract_session_check_pid_reuse_and_fork_bomb() {
    // Section 7.2 (R3):
    // 1. Session check: P reused with another start time, or pipe held only in another session
    //    -> nothing is signalled.
    // 2. PID reuse -> unrelated process is never signalled.
    // 3. Fork bomb (> 4,096 processes) -> flagged for SIGSTOP-before-SIGKILL.
    let leader = ProcId {
        pid: 500,
        start: Some(1000),
    };
    let pipe = PipeId { device: 1, id: 55 };

    let mut table = FakeProcessTable::new();
    let reused_leader = ProcInfo {
        id: ProcId {
            pid: 500,
            start: Some(9999),
        },
        ppid: 1,
        pgid: 500,
        sid: 500,
        uid: 1000,
        name: OsString::from("unrelated"),
        zombie: false,
    };
    let other_session_holder = ProcInfo {
        id: ProcId {
            pid: 888,
            start: Some(2000),
        },
        ppid: 1,
        pgid: 888,
        sid: 888,
        uid: 1000,
        name: OsString::from("tmux"),
        zombie: false,
    };
    table.insert(reused_leader.clone());
    table.insert(other_session_holder.clone());
    table
        .pipes
        .insert(other_session_holder.id, HashSet::from([pipe]));

    let stored = HashSet::from([leader]);
    let excluded = HashSet::new();
    let ctx = SessionCheckContext {
        leader,
        stored: &stored,
        output_pipes: &[pipe],
        run_id: Some(OsStr::new("run-1")),
        excluded_pids: &excluded,
        same_boot: true,
    };

    let snap = table.snapshot().expect("fake snapshot");
    assert_eq!(
        confirm_session(&ctx, &snap, &table),
        SessionConfirmation::NotOurs
    );

    // PID reuse in FakeProcessControl never signals the unrelated identity.
    let mut ctl = FakeProcessControl::new();
    ctl.live_ids.insert(reused_leader.id);
    assert!(matches!(
        ctl.signal_process(leader, Signal::Kill),
        Err(ProbeError::Gone)
    ));
    assert!(ctl.sent_signals().is_empty());

    // Remove reused leader; keep a session 500 member without evidence and tmux holding pipe.
    table.procs.remove(&500);
    table.insert(ProcInfo {
        id: ProcId {
            pid: 501,
            start: Some(1005),
        },
        ppid: 1,
        pgid: 500,
        sid: 500,
        uid: 1000,
        name: OsString::from("sleep"),
        zombie: false,
    });
    let snap2 = table.snapshot().expect("fake snapshot 2");
    assert_eq!(
        confirm_session(&ctx, &snap2, &table),
        SessionConfirmation::Unconfirmed
    );
    assert_eq!(ctl.sent_signals(), Vec::<RecordedSignal>::new());

    // Fork bomb (> 4,096 processes) flags `fork_bomb` on TrackedTree::update.
    let mut tree = TrackedTree::new(leader);
    let mut bomb_snap = Vec::with_capacity(FORK_BOMB_THRESHOLD + 2);
    bomb_snap.push(ProcInfo {
        id: leader,
        ppid: 100,
        pgid: 500,
        sid: 500,
        uid: 1000,
        name: OsString::from("bomb"),
        zombie: false,
    });
    for i in 1..=FORK_BOMB_THRESHOLD {
        let pid = 10_000 + i32::try_from(i).expect("fits i32");
        bomb_snap.push(ProcInfo {
            id: ProcId {
                pid,
                start: Some(5000 + i as u64),
            },
            ppid: 500,
            pgid: 500,
            sid: 500,
            uid: 1000,
            name: OsString::from("bomb-child"),
            zombie: false,
        });
    }
    let empty_pre = HashSet::new();
    let opts = TreeScanOptions {
        run_id: None,
        scan_markers: false,
        session_confirmed: true,
        supervisor_pid: None,
        preexisting_supervisor_children: &empty_pre,
        excluded_pids: &excluded,
    };
    let update = tree.update(&bomb_snap, &table, &opts);
    assert!(update.fork_bomb);
    assert_eq!(update.live.len(), FORK_BOMB_THRESHOLD + 1);
}
