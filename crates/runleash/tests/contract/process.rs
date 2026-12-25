//! Process, memory probe, tree tracking, and session confirmation contract tests
//! (sections 4.3, 4.4, 4.5, and 7.2).

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::io::{BufRead, BufReader};
use std::os::fd::OwnedFd;
use std::process::{Child, Command, Stdio};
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
) -> std::io::Result<(Child, BufReader<std::process::ChildStdout>)> {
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
    let mut child = cmd.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing piped stdout on fixture"))?;
    Ok((child, BufReader::new(stdout)))
}

fn read_until_ready(
    reader: &mut BufReader<std::process::ChildStdout>,
) -> std::io::Result<Vec<String>> {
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

fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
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

    let mut sleep_child = Command::new("/bin/sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep");
    let mut sh_child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sh");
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
        let cmd = table.command(info.id).expect("command line for child");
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

    let mut sleep_child = Command::new("/bin/sleep")
        .arg("30")
        .env(RUN_ID_ENV_VAR, marker_val)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep");
    let mut sh_child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .env(RUN_ID_ENV_VAR, marker_val)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sh");
    let (mut fixture_marked, mut out_marked) =
        spawn_fixture_process(0, &[(RUN_ID_ENV_VAR, marker_val)], false)
            .expect("spawn marked fixture");
    read_until_ready(&mut out_marked).expect("marked fixture ready");
    let (mut fixture_unmarked, mut out_unmarked) =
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
        let darwin_major = Command::new("/usr/bin/uname")
            .arg("-r")
            .output()
            .ok()
            .and_then(|out| String::from_utf8(out.stdout).ok())
            .and_then(|s| s.split('.').next()?.trim().parse::<u32>().ok())
            .unwrap_or(0);

        let sleep_marker = table.run_marker(sleep_id);
        let sh_marker = table.run_marker(sh_id);

        if darwin_major >= 27 {
            // Section 4.3 & 7.2: on Darwin 27+, Apple binaries withhold their environment.
            assert_eq!(
                sleep_marker,
                RunMarker::Unreadable,
                "expected /bin/sleep environment to be Unreadable on Darwin {darwin_major}"
            );
            assert_eq!(
                sh_marker,
                RunMarker::Unreadable,
                "expected /bin/sh environment to be Unreadable on Darwin {darwin_major}"
            );
        } else {
            // On macOS 14/15/26, Apple binaries may still expose their environment.
            // Either way, a withheld environment must never be reported as Absent.
            let expected = RunMarker::Value(OsString::from(marker_val));
            assert!(
                sleep_marker == RunMarker::Unreadable || sleep_marker == expected,
                "unexpected /bin/sleep run_marker on Darwin {darwin_major}: {sleep_marker:?}"
            );
            assert!(
                sh_marker == RunMarker::Unreadable || sh_marker == expected,
                "unexpected /bin/sh run_marker on Darwin {darwin_major}: {sh_marker:?}"
            );
        }
    }

    kill_and_reap(&mut sleep_child);
    kill_and_reap(&mut sh_child);
    kill_and_reap(&mut fixture_marked);
    kill_and_reap(&mut fixture_unmarked);
}

#[test]
fn holds_pipe_and_session_confirmation_work_for_bin_sleep_after_bin_sh_exits() {
    // Sections 4.3, 4.5, and 7.2: `/bin/sh` starts `/bin/sleep`, then the shell exits.
    // Even without a readable environment, the surviving `/bin/sleep` is recognized via
    // the inherited output pipe identity.
    let table = NativeProcessTable;
    let ctl = NativeProcessControl;

    let (read_end, write_end): (OwnedFd, OwnedFd) = cloexec_pipe().expect("create cloexec pipe");
    let pipe_id = pipe_id_for_fd(&write_end).expect("pipe_id_for_fd on write end");

    let mut sh_child = Command::new("/bin/sh")
        .args(["-c", "/bin/sleep 30 & echo $!"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(write_end))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sh launching /bin/sleep");

    let mut reader = BufReader::new(std::fs::File::from(read_end));
    let mut pid_line = String::new();
    reader
        .read_line(&mut pid_line)
        .expect("read /bin/sleep pid from pipe");
    let sleep_pid: i32 = pid_line.trim().parse().expect("parse /bin/sleep pid");

    // Wait for /bin/sh to exit completely while /bin/sleep still holds the pipe.
    let status = sh_child.wait().expect("wait for /bin/sh");
    assert!(status.success(), "/bin/sh exited with {status}");

    let sleep_info = wait_until(DEFAULT_DEADLINE, || {
        let info = table.lookup(sleep_pid).ok()?;
        if !info.zombie && info.id.start.is_some() {
            Some(info)
        } else {
            None
        }
    })
    .expect("/bin/sleep should still be alive after /bin/sh exited");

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

    // Verify session confirmation uses the live pipe probe when the recorded leader is gone
    // and no stored identities or markers are available.
    let snap = table.snapshot().expect("snapshot");
    let phantom_leader = ProcId {
        pid: sleep_info.sid,
        start: Some(0),
    };
    let filtered_snap: Vec<ProcInfo> = snap
        .into_iter()
        .filter(|p| p.id.pid != sleep_info.sid)
        .collect();
    let empty_stored = HashSet::new();
    let excluded = HashSet::new();
    let ctx = SessionCheckContext {
        leader: phantom_leader,
        stored: &empty_stored,
        output_pipes: &[pipe_id],
        run_id: None,
        excluded_pids: &excluded,
        same_boot: true,
    };
    assert_eq!(
        confirm_session(&ctx, &filtered_snap, &table),
        SessionConfirmation::Confirmed
    );

    ctl.signal_process(sleep_info.id, Signal::Kill)
        .expect("kill surviving /bin/sleep");
    let gone = wait_until(DEFAULT_DEADLINE, || {
        matches!(table.lookup(sleep_pid), Err(ProbeError::Gone)).then_some(())
    });
    assert!(gone.is_some(), "/bin/sleep should exit after SIGKILL");
}

#[test]
fn memory_probe_measures_incompressible_allocation_accurately() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;
    let alloc_mib = 64usize;

    let (mut child, mut stdout) =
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
        assert!(peak >= sample.physical_now);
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

    kill_and_reap(&mut child);
}

#[cfg(target_os = "macos")]
#[test]
fn macos_memory_probe_lifetime_peak_detects_dropped_allocation_spike() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;

    let (mut child, mut stdout) =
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

    kill_and_reap(&mut child);
}

#[test]
fn zombie_child_is_detected_and_memory_probe_returns_gone() {
    let table = NativeProcessTable;
    let probe = NativeMemoryProbe;

    let (mut parent, mut stdout) =
        spawn_fixture_process(0, &[("LEASH_FIXTURE_ZOMBIE", "1")], false)
            .expect("spawn zombie fixture");
    let pre_lines = read_until_ready(&mut stdout).expect("zombie fixture ready");
    let zombie_pid: i32 = pre_lines
        .iter()
        .find_map(|line| line.strip_prefix("ZOMBIE "))
        .expect("fixture must print ZOMBIE <pid>")
        .trim()
        .parse()
        .expect("parse zombie pid");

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

    kill_and_reap(&mut parent);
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
