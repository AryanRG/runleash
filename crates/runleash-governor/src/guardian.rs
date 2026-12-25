//! Guardian process main loop, control pipe protocol, persisted `run.json` state, and
//! R3-safe signal dispatch shared with the supervisor (sections 3.3.8, 4.5, and 4.6).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use runleash_core::reap::{
    ReapAction, ReapState, ReapTargets, next_reap_step, plan_signal_targets,
};
use runleash_core::reason::RunWarning;
use runleash_core::schema::run::{MemoryReceipt, ReapProcessEntry, RunLimitsDoc};
use runleash_core::traits::{
    FileId, PipeId, ProcId, ProcInfo, ProcessControl, ProcessTable, Signal,
};
use runleash_core::tree::{
    SessionCheckContext, SessionConfirmation, TrackedTree, boot_id_matches, verify_group_target,
    verify_signal_target,
};
use runleash_sys::unix::safe_fs::UnixSafeFs;
use runleash_sys::unix::signals::{ignore_guardian_sigterm, install_guardian_idle_signals};
use runleash_sys::unix::spawn::{GuardianInheritedFds, boot_id, read_fd};
use serde::{Deserialize, Serialize};

use crate::receipt::{
    encode_json_path, push_warning_unique, remove_reserve, write_receipt_no_replace,
};
use crate::state::{
    MAX_STATE_JSON_BYTES, RunPhase, RunRecord, build_supervisor_lost_receipt, decode_path,
    read_phase_in_dir, read_regular_capped, transition_phase, write_run_json,
};
use crate::tmpdir::remove_run_tmp_dir;

/// Maximum length of a single control pipe frame (section 4.6: at most 128 bytes).
pub const MAX_CONTROL_FRAME_BYTES: usize = 128;

/// Maximum number of outer recovery scan passes in case new processes appear during reap.
const MAX_RECOVERY_PASSES: usize = 8;

/// Full persisted `runs/<run_id>/run.json` written by the supervisor and read by the
/// guardian and later cleaners (sections 3.3.4, 4.5, and 4.6).
///
/// Flattens [`RunRecord`] so `state::read_run_record` (used by `live_runs` and `status`)
/// remains fully compatible while guardian-specific metadata lives alongside it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PersistedRunRecord {
    #[serde(flatten)]
    pub base: RunRecord,
    #[serde(default)]
    pub runleash_version: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub supervisor_pid: i32,
    #[serde(default)]
    pub guardian_pid: Option<i32>,
    #[serde(default)]
    pub tmp_file_id: Option<FileId>,
    #[serde(default)]
    pub tmp_in_memory: bool,
    #[serde(default)]
    pub output_pipes: Vec<PipeId>,
    #[serde(default = "default_interrupt_grace_ms")]
    pub grace_interrupt_ms: u64,
    #[serde(default = "default_terminate_grace_ms")]
    pub grace_terminate_ms: u64,
    #[serde(default = "default_kill_grace_ms")]
    pub grace_kill_ms: u64,
    #[serde(default)]
    pub limits: Option<RunLimitsDoc>,
    #[serde(default)]
    pub queue_ms: u64,
    #[serde(default)]
    pub leader: Option<ProcId>,
    #[serde(default)]
    pub tracked: Vec<ProcId>,
    #[serde(default)]
    pub memory: Option<MemoryReceipt>,
    #[serde(default)]
    pub disk_min_free_bytes: Option<u64>,
    #[serde(default)]
    pub log_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_path_b64: Option<String>,
    #[serde(default)]
    pub log_bytes: u64,
    #[serde(default)]
    pub log_truncated: bool,
    #[serde(default)]
    pub warnings: Vec<RunWarning>,
}

fn default_interrupt_grace_ms() -> u64 {
    2_000
}

fn default_terminate_grace_ms() -> u64 {
    3_000
}

fn default_kill_grace_ms() -> u64 {
    5_000
}

impl PersistedRunRecord {
    /// Returns the exact temp directory path if recorded.
    #[must_use]
    pub fn tmp_dir_path(&self) -> Option<PathBuf> {
        self.base
            .tmp_dir
            .as_deref()
            .map(|lossy| decode_path(lossy, self.base.tmp_dir_bytes.as_deref()))
    }

    /// Atomically writes this record to `<run_dir>/run.json` (mode `0600`).
    pub fn write_to_dir(&self, run_dir: &Path) -> io::Result<()> {
        match write_run_json(run_dir, self) {
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                // Prefer recovery identities over optional display data. Never
                // silently discard a live worker to fit a long command line.
                let mut compact = self.clone();
                compact.command.truncate(1);
                compact.base.label = self.base.label.chars().take(256).collect();
                if let Some(memory) = &mut compact.memory {
                    memory.top_at_peak.clear();
                }
                write_run_json(run_dir, &compact)
            }
            result => result,
        }
    }

    /// Reads and deserializes `<run_dir>/run.json`.
    pub fn read_from_dir(run_dir: &Path) -> io::Result<Self> {
        let path = run_dir.join("run.json");
        let bytes = read_regular_capped(&path, MAX_STATE_JSON_BYTES)?;
        serde_json::from_slice(&bytes).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt run record `{}`: {err}", path.display()),
            )
        })
    }
}

/// Control pipe frame exchanged between supervisor/workload-child and guardian (section 4.6).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ControlFrame {
    /// Sent by the forked workload child BEFORE `execve`.
    LeaderPid(i32),
    /// Sent by the supervisor after `execve` succeeds with the leader's verified start time.
    LeaderIdentity(ProcId),
    /// Sent by the supervisor when a new tracked process identity is discovered.
    Proc(ProcId),
    /// Drop only the exact identity confirmed dead by the supervisor.
    Retired(ProcId),
    /// Sent by the supervisor when workload `execve` failed; guardian forgets leader and exits.
    SpawnFailed,
    /// Sent by the supervisor after `phase.finished` is set; guardian exits cleanly.
    Done,
}

impl ControlFrame {
    /// Serializes this frame into a single newline-terminated string of at most 128 bytes.
    #[must_use]
    pub fn encode(self) -> String {
        match self {
            Self::LeaderPid(pid) => format!("LEADER {pid}\n"),
            Self::LeaderIdentity(id) => match id.start {
                Some(start) => format!("LEADER_ID {} {start}\n", id.pid),
                None => format!("LEADER {}\n", id.pid),
            },
            Self::Proc(id) => match id.start {
                Some(start) => format!("PROC {} {start}\n", id.pid),
                None => format!("PROC {}\n", id.pid),
            },
            Self::Retired(id) => match id.start {
                Some(start) => format!("RETIRED {} {start}\n", id.pid),
                None => format!("RETIRED {}\n", id.pid),
            },
            Self::SpawnFailed => "SPAWN_FAILED\n".to_owned(),
            Self::Done => "DONE\n".to_owned(),
        }
    }

    /// Parses one trimmed line from the control pipe.
    #[must_use]
    pub fn parse_line(line: &str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed == "DONE" {
            return Some(Self::Done);
        }
        if trimmed == "SPAWN_FAILED" {
            return Some(Self::SpawnFailed);
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let tag = parts.next()?;
        match tag {
            "LEADER" => {
                let pid = parts.next()?.parse::<i32>().ok()?;
                Some(Self::LeaderPid(pid))
            }
            "LEADER_ID" => {
                let pid = parts.next()?.parse::<i32>().ok()?;
                let start = parts.next()?.parse::<u64>().ok()?;
                Some(Self::LeaderIdentity(ProcId {
                    pid,
                    start: Some(start),
                }))
            }
            "PROC" | "RETIRED" => {
                let pid = parts.next()?.parse::<i32>().ok()?;
                let start = parts.next().and_then(|s| s.parse::<u64>().ok());
                let id = ProcId { pid, start };
                Some(if tag == "PROC" {
                    Self::Proc(id)
                } else {
                    Self::Retired(id)
                })
            }
            _ => None,
        }
    }
}

/// Dispatches `signal` to verified `ReapTargets` while enforcing R3 invariants:
/// - Never signals PIDs `<= 1` or any PID in `excluded_pids` (supervisor/guardian).
/// - Never signals a process group unless `targets.group` is `Some` (session confirmed)
///   and passes `verify_group_target`.
/// - Never signals an individual process without a verified start time (`verify_signal_target`).
/// - Falls back to individual verified signalling of `in_group_verified` if `signal_group`
///   returns `PermissionDenied` (for example, a mixed-UID process group).
pub fn dispatch_signal_targets(
    control: &dyn ProcessControl,
    targets: &ReapTargets,
    signal: Signal,
    excluded_pids: &HashSet<i32>,
) {
    let mut group_denied = false;
    if let Some(pgid) = targets.group {
        if verify_group_target(pgid, excluded_pids).is_ok() {
            if let Err(err) = control.signal_group(pgid, signal) {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    group_denied = true;
                }
            }
        }
    }

    if group_denied {
        for &id in &targets.in_group_verified {
            if verify_signal_target(id, excluded_pids).is_ok() {
                let _ = control.signal_process(id, signal);
            }
        }
    }

    for &id in &targets.individual_verified {
        if verify_signal_target(id, excluded_pids).is_ok() {
            let _ = control.signal_process(id, signal);
        }
    }
}

/// Runs the hidden `runleash guardian --run-dir <run_dir>` process (section 4.6).
pub fn run_guardian(run_dir: &Path) -> io::Result<()> {
    install_guardian_idle_signals()?;

    let fds = GuardianInheritedFds::adopt_from_process()?;

    #[cfg(target_os = "linux")]
    let table = runleash_sys::linux::process::LinuxProcessTable;
    #[cfg(target_os = "linux")]
    let control = runleash_sys::linux::process::LinuxProcessControl;

    #[cfg(target_os = "macos")]
    let table = runleash_sys::macos::process::MacOsProcessTable;
    #[cfg(target_os = "macos")]
    let control = runleash_sys::macos::process::MacOsProcessControl;

    run_guardian_with_fds(run_dir, fds, &table, &control)
}

fn run_guardian_with_fds(
    run_dir: &Path,
    fds: GuardianInheritedFds,
    table: &dyn ProcessTable,
    control: &dyn ProcessControl,
) -> io::Result<()> {
    // Fault-injection hooks for testing guardian setup failure and readiness timeout.
    #[cfg(feature = "test-hooks")]
    {
        if std::env::var_os("RUNLEASH_TEST_GUARDIAN_FAIL_SETUP").is_some() {
            return Err(io::Error::other("injected guardian setup failure"));
        }
        if let Ok(ms_str) = std::env::var("RUNLEASH_TEST_GUARDIAN_SETUP_DELAY_MS") {
            if let Ok(ms) = ms_str.parse::<u64>() {
                thread::sleep(Duration::from_millis(ms));
            }
        }
    }

    // Load initial `run.json` before signalling readiness (section 4.6).
    let initial_record = PersistedRunRecord::read_from_dir(run_dir)?;

    // Signal readiness by writing 1 byte and immediately closing the ready pipe.
    runleash_sys::unix::spawn::write_fd(fds.ready_write.as_fd(), b"R")?;
    drop(fds.ready_write);

    // Tight control-pipe read loop: updates only in-memory state plus `lookup(pid)` on LEADER.
    let mut mem_leader: Option<ProcId> = None;
    let mut mem_tracked: HashSet<ProcId> = HashSet::new();
    let mut saw_done = false;
    let mut saw_spawn_failed = false;

    let mut pending = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = read_fd(fds.ctrl_read.as_fd(), &mut chunk)?;
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&chunk[..n]);
        while let Some(nl_pos) = pending.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = pending.drain(..=nl_pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            if let Some(frame) = ControlFrame::parse_line(&line) {
                match frame {
                    ControlFrame::LeaderPid(pid) => {
                        let id = resolve_leader_pid_identity(table, pid);
                        mem_leader = Some(id);
                        if id.start.is_some() {
                            mem_tracked.insert(id);
                        }
                        let _ = ignore_guardian_sigterm();
                    }
                    ControlFrame::LeaderIdentity(id) => {
                        mem_leader = Some(id);
                        if id.start.is_some() {
                            mem_tracked.insert(id);
                        }
                        let _ = ignore_guardian_sigterm();
                    }
                    ControlFrame::Proc(id) => {
                        if id.start.is_some() {
                            mem_tracked.insert(id);
                        }
                    }
                    ControlFrame::Retired(id) => {
                        mem_tracked.remove(&id);
                    }
                    ControlFrame::SpawnFailed => {
                        mem_leader = None;
                        mem_tracked.clear();
                        saw_spawn_failed = true;
                    }
                    ControlFrame::Done => {
                        saw_done = true;
                    }
                }
            }
            if saw_done || saw_spawn_failed {
                break;
            }
        }
        if saw_done || saw_spawn_failed {
            break;
        }
    }

    if saw_done || saw_spawn_failed {
        // Clean exit; dropping `fds.slot_lock` and `fds.run_lock` releases our dup without
        // calling LOCK_UN.
        return Ok(());
    }

    // EOF without DONE: supervisor died! Follow section 4.6 recovery steps verbatim.
    // Step 1: Check phase files in strict forward order. If `finished`, exit IMMEDIATELY:
    // send no signal, delete nothing, do not touch receipt.json.
    if read_phase_in_dir(run_dir)? == Some(RunPhase::Finished) {
        return Ok(());
    }

    // Step 2: Claim `reaping` phase. If `running -> reaping` races with supervisor finishing,
    // re-check phase and exit immediately if `finished`.
    match read_phase_in_dir(run_dir)? {
        Some(RunPhase::Finished) => return Ok(()),
        Some(RunPhase::Running) => {
            if let Err(err) = transition_phase(run_dir, RunPhase::Running, RunPhase::Reaping) {
                if err.kind() == io::ErrorKind::NotFound
                    && read_phase_in_dir(run_dir)? == Some(RunPhase::Finished)
                {
                    return Ok(());
                }
            }
        }
        Some(RunPhase::Reaping) | None => {}
    }

    // Reload `run.json` to pick up all identities persisted by the supervisor, falling back
    // to `initial_record` if unreadable.
    let record = PersistedRunRecord::read_from_dir(run_dir).unwrap_or(initial_record);
    let mut warnings = record.warnings.clone();

    let leader = match (mem_leader, record.leader) {
        (Some(m), Some(r)) if m.pid == r.pid => ProcId {
            pid: m.pid,
            start: m.start.or(r.start),
        },
        (Some(m), _) => m,
        (None, Some(r)) => r,
        (None, None) => ProcId {
            pid: 0,
            start: None,
        },
    };
    let has_leader = leader.pid > 1;

    let mut stored_identities: HashSet<ProcId> = HashSet::new();
    for id in &record.tracked {
        if id.start.is_some() {
            stored_identities.insert(*id);
        }
    }
    for id in &mem_tracked {
        if id.start.is_some() {
            stored_identities.insert(*id);
        }
    }
    if has_leader && leader.start.is_some() {
        stored_identities.insert(leader);
    }

    let my_pid = i32::try_from(std::process::id()).unwrap_or(0);
    let mut excluded_pids = HashSet::new();
    if my_pid > 1 {
        excluded_pids.insert(my_pid);
    }
    if record.supervisor_pid > 1 {
        excluded_pids.insert(record.supervisor_pid);
    }
    if let Some(gpid) = record.guardian_pid {
        if gpid > 1 {
            excluded_pids.insert(gpid);
        }
    }

    let current_boot = boot_id().ok();
    let same_boot = boot_id_matches(record.base.boot_id.as_deref(), current_boot.as_deref());

    // Step 3: Run full reap sequence with §4.5 session confirmation.
    let (signals_sent, survivors) = if has_leader || !stored_identities.is_empty() {
        reap_for_recovery(
            table,
            control,
            if has_leader { Some(leader) } else { None },
            &stored_identities,
            &record.output_pipes,
            Some(OsStr::new(&record.base.run_id)),
            &excluded_pids,
            same_boot,
            Duration::from_millis(record.grace_interrupt_ms),
            Duration::from_millis(record.grace_terminate_ms),
            Duration::from_millis(record.grace_kill_ms),
            &mut warnings,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    // Step 4: Remove temp directory unless `keep_tmp` is true, verifying `(dev, ino)`.
    let tmp_path_opt = record.tmp_dir_path();
    let (tmp_removed, kept_tmp_path, kept_tmp_path_b64) = if record.base.keep_tmp {
        let (p, b64) = tmp_path_opt
            .as_deref()
            .map(encode_json_path)
            .map_or((None, None), |(s, b)| (Some(s), b));
        (false, p, b64)
    } else if let (Some(tmp_path), Some(expected_id)) = (&tmp_path_opt, record.tmp_file_id) {
        match remove_run_tmp_dir(&UnixSafeFs, tmp_path, expected_id) {
            Ok(()) => (true, None, None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (true, None, None),
            Err(_) => {
                push_warning_unique(&mut warnings, RunWarning::CleanupFailed);
                (false, None, None)
            }
        }
    } else {
        (true, None, None)
    };

    // Step 5: Remove reserve and publish `supervisor_lost` receipt with no-replace rename.
    // Never write `--receipt` from guardian (section 3.3.9 & 4.6).
    remove_reserve(run_dir);
    let receipt = build_supervisor_lost_receipt(
        run_dir,
        &record,
        signals_sent,
        survivors,
        (tmp_removed, kept_tmp_path, kept_tmp_path_b64),
        warnings,
    );
    let _ = write_receipt_no_replace(&UnixSafeFs, &run_dir.join("receipt.json"), &receipt);

    // Step 6: Set phase to `finished` regardless of whether receipt storage succeeded.
    if transition_phase(run_dir, RunPhase::Reaping, RunPhase::Finished).is_err() {
        let _ = transition_phase(run_dir, RunPhase::Running, RunPhase::Finished);
    }

    // Hold lock descriptors until the very end of recovery, then drop them cleanly.
    drop(fds.run_lock);
    drop(fds.slot_lock);
    Ok(())
}

/// Runs the full recovery reap sequence with §4.5 session confirmation, repeating until a
/// fresh scan finds no live non-zombie tracked processes (or only survivors remain).
#[allow(clippy::too_many_arguments)]
pub fn reap_for_recovery(
    table: &dyn ProcessTable,
    control: &dyn ProcessControl,
    leader: Option<ProcId>,
    stored_identities: &HashSet<ProcId>,
    output_pipes: &[PipeId],
    run_id: Option<&OsStr>,
    excluded_pids: &HashSet<i32>,
    same_boot: bool,
    interrupt_grace: Duration,
    terminate_grace: Duration,
    kill_grace: Duration,
    warnings: &mut Vec<RunWarning>,
) -> (Vec<Signal>, Vec<ReapProcessEntry>) {
    let mut tree = TrackedTree::from_stored(leader, stored_identities.iter().copied());
    let mut all_signals: Vec<Signal> = Vec::new();
    let mut verified_survivors: Vec<ProcInfo> = Vec::new();
    let mut unverified_members: Vec<ProcInfo> = Vec::new();

    let leader_for_ctx = leader.unwrap_or(ProcId {
        pid: 0,
        start: None,
    });
    let leader_pgid = leader.map(|l| l.pid);

    for pass in 1..=MAX_RECOVERY_PASSES {
        let mut reap_state = ReapState::new(interrupt_grace, terminate_grace, kill_grace, false);
        let reap_origin = Instant::now();
        let mut snapshot_failed = false;

        loop {
            let Ok(snapshot) = table.snapshot() else {
                snapshot_failed = true;
                push_warning_unique(warnings, RunWarning::ReapIncomplete);
                break;
            };
            let stored_snapshot = tree.tracked.clone();
            let ctx = SessionCheckContext {
                leader: leader_for_ctx,
                stored: &stored_snapshot,
                output_pipes,
                run_id,
                excluded_pids,
                same_boot,
            };
            let recovery = tree.update_for_recovery(&ctx, &snapshot, table, true);
            if recovery.should_warn_session_unconfirmed() {
                push_warning_unique(warnings, RunWarning::SessionUnconfirmed);
            }
            if !recovery.update.unresolved.is_empty() {
                push_warning_unique(warnings, RunWarning::ReapIncomplete);
            }
            unverified_members = recovery.unverified_session_members;

            let alive_non_zombie = recovery.update.live_non_zombie;
            let alive_ids: Vec<ProcId> = alive_non_zombie.iter().map(|p| p.id).collect();
            let now = reap_origin.elapsed();

            match next_reap_step(&reap_state, &alive_ids, now) {
                ReapAction::Finished => break,
                ReapAction::Wait(dur) => {
                    thread::sleep(dur);
                }
                ReapAction::SendSignal {
                    signal,
                    follow_with_cont,
                    stop_before_kill,
                } => {
                    let session_confirmed = recovery.confirmation == SessionConfirmation::Confirmed;
                    let targets = plan_signal_targets(
                        &alive_non_zombie,
                        leader_pgid,
                        session_confirmed,
                        excluded_pids,
                    );

                    if stop_before_kill {
                        record_signal_once(&mut all_signals, Signal::Stop);
                        dispatch_signal_targets(control, &targets, Signal::Stop, excluded_pids);
                        // Re-scan after SIGSTOP before sending SIGKILL (section 3.3.8).
                        if let Ok(fresh_snap) = table.snapshot() {
                            let stored_fresh = tree.tracked.clone();
                            let fresh_ctx = SessionCheckContext {
                                leader: leader_for_ctx,
                                stored: &stored_fresh,
                                output_pipes,
                                run_id,
                                excluded_pids,
                                same_boot,
                            };
                            let fresh_rec =
                                tree.update_for_recovery(&fresh_ctx, &fresh_snap, table, true);
                            let fresh_targets = plan_signal_targets(
                                &fresh_rec.update.live_non_zombie,
                                leader_pgid,
                                fresh_rec.confirmation == SessionConfirmation::Confirmed,
                                excluded_pids,
                            );
                            record_signal_once(&mut all_signals, Signal::Kill);
                            dispatch_signal_targets(
                                control,
                                &fresh_targets,
                                Signal::Kill,
                                excluded_pids,
                            );
                        } else {
                            record_signal_once(&mut all_signals, Signal::Kill);
                            dispatch_signal_targets(control, &targets, Signal::Kill, excluded_pids);
                        }
                    } else {
                        record_signal_once(&mut all_signals, signal);
                        dispatch_signal_targets(control, &targets, signal, excluded_pids);
                        if follow_with_cont {
                            record_signal_once(&mut all_signals, Signal::Continue);
                            dispatch_signal_targets(
                                control,
                                &targets,
                                Signal::Continue,
                                excluded_pids,
                            );
                        }
                    }
                    reap_state.record_signal_sent(signal, now);
                }
                ReapAction::Incomplete { .. } => {
                    verified_survivors = alive_non_zombie;
                    break;
                }
            }
        }

        if snapshot_failed || !verified_survivors.is_empty() || !unverified_members.is_empty() {
            break;
        }

        // Fresh confirmation scan after reap (section 4.6 step 3): if nothing remains, done!
        let Ok(check_snap) = table.snapshot() else {
            push_warning_unique(warnings, RunWarning::ReapIncomplete);
            break;
        };
        let stored_check = tree.tracked.clone();
        let check_ctx = SessionCheckContext {
            leader: leader_for_ctx,
            stored: &stored_check,
            output_pipes,
            run_id,
            excluded_pids,
            same_boot,
        };
        let check_rec = tree.update_for_recovery(&check_ctx, &check_snap, table, true);
        if !check_rec.update.unresolved.is_empty() {
            push_warning_unique(warnings, RunWarning::ReapIncomplete);
        }
        // If no more passes remain, report the final scan through the same
        // survivor path as a reap that exhausted its kill grace period.
        if check_rec.update.live_non_zombie.is_empty() || pass == MAX_RECOVERY_PASSES {
            if check_rec.should_warn_session_unconfirmed() {
                push_warning_unique(warnings, RunWarning::SessionUnconfirmed);
            }
            verified_survivors = check_rec.update.live_non_zombie;
            unverified_members = check_rec.unverified_session_members;
            break;
        }
    }

    if !verified_survivors.is_empty() {
        push_warning_unique(warnings, RunWarning::ReapIncomplete);
    }
    let mut final_survivors = Vec::new();
    let mut seen_pids = HashSet::new();
    for (members, status) in [
        (verified_survivors, None),
        (unverified_members, Some("unverified")),
    ] {
        for p in members {
            if seen_pids.insert(p.id.pid) {
                final_survivors.push(ReapProcessEntry {
                    pid: p.id.pid,
                    name: p.name.to_string_lossy().into_owned(),
                    status: status.map(str::to_owned),
                });
            }
        }
    }

    (all_signals, final_survivors)
}

/// Resolves a `ControlFrame::LeaderPid(pid)` start time only if the live process is still
/// the session leader (`info.sid == pid`), guarding against PID reuse if a failed child
/// were somehow reaped early (R3).
fn resolve_leader_pid_identity(table: &dyn ProcessTable, pid: i32) -> ProcId {
    let start = table
        .lookup(pid)
        .ok()
        .filter(|info| info.sid == pid)
        .and_then(|info| info.id.start);
    ProcId { pid, start }
}

fn record_signal_once(signals: &mut Vec<Signal>, sig: Signal) {
    if !signals.contains(&sig) {
        signals.push(sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::traits::{CommandLine, ProbeError, RunMarker};
    use std::ffi::OsString;
    use std::sync::Mutex;

    type RecordedSignal = (Option<i32>, Option<ProcId>, Signal);

    #[derive(Default)]
    struct FakeRecoveryOs {
        procs: Mutex<Vec<ProcInfo>>,
        signals: Mutex<Vec<RecordedSignal>>,
        kill_on_sigkill: bool,
    }

    impl ProcessTable for FakeRecoveryOs {
        fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
            Ok(self.procs.lock().unwrap().clone())
        }

        fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
            self.procs
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.id.pid == pid)
                .cloned()
                .ok_or(ProbeError::Gone)
        }

        fn run_marker(&self, _id: ProcId) -> RunMarker {
            RunMarker::Unreadable
        }

        fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
            Ok(false)
        }

        fn command(&self, _id: ProcId) -> Option<CommandLine> {
            None
        }
    }

    impl ProcessControl for FakeRecoveryOs {
        fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
            self.signals
                .lock()
                .unwrap()
                .push((Some(pgid), None, signal));
            if self.kill_on_sigkill && signal == Signal::Kill {
                self.procs.lock().unwrap().retain(|p| p.pgid != pgid);
            }
            Ok(())
        }

        fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError> {
            self.signals.lock().unwrap().push((None, Some(id), signal));
            if self.kill_on_sigkill && signal == Signal::Kill {
                self.procs.lock().unwrap().retain(|p| p.id != id);
            }
            Ok(())
        }
    }

    #[test]
    fn control_frames_round_trip_and_stay_within_128_bytes() {
        let frames = [
            ControlFrame::LeaderPid(4242),
            ControlFrame::LeaderIdentity(ProcId {
                pid: i32::MAX,
                start: Some(u64::MAX),
            }),
            ControlFrame::Proc(ProcId {
                pid: 99999,
                start: Some(123_456_789),
            }),
            ControlFrame::Retired(ProcId {
                pid: 99999,
                start: Some(123_456_789),
            }),
            ControlFrame::SpawnFailed,
            ControlFrame::Done,
        ];
        for frame in frames {
            let encoded = frame.encode();
            assert!(
                encoded.len() <= MAX_CONTROL_FRAME_BYTES,
                "frame too long: {encoded:?}"
            );
            assert!(encoded.ends_with('\n'));
            assert_eq!(ControlFrame::parse_line(&encoded), Some(frame));
        }
    }

    #[test]
    fn recovery_pid_reuse_signals_nothing_r3() {
        // Section 7.2: PID reuse -> unrelated process is NEVER signalled (R3).
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let os = FakeRecoveryOs {
            procs: Mutex::new(vec![ProcInfo {
                id: ProcId {
                    pid: 500,
                    start: Some(9999), // Different start time!
                },
                ppid: 1,
                pgid: 500,
                sid: 500,
                uid: 1000,
                name: OsString::from("unrelated"),
                zombie: false,
            }]),
            signals: Mutex::new(Vec::new()),
            kill_on_sigkill: true,
        };
        let stored = HashSet::from([leader]);
        let excluded = HashSet::from([100, 101]);
        let mut warnings = Vec::new();
        let (sigs, survivors) = reap_for_recovery(
            &os,
            &os,
            Some(leader),
            &stored,
            &[],
            Some(OsStr::new("run-1")),
            &excluded,
            true,
            Duration::from_millis(10),
            Duration::from_millis(10),
            Duration::from_millis(20),
            &mut warnings,
        );
        assert!(sigs.is_empty());
        assert!(survivors.is_empty());
        assert!(os.signals.lock().unwrap().is_empty());
    }

    #[test]
    fn recovery_unconfirmed_session_signals_nothing_and_warns() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let os = FakeRecoveryOs {
            procs: Mutex::new(vec![ProcInfo {
                id: ProcId {
                    pid: 505,
                    start: Some(2000),
                },
                ppid: 1,
                pgid: 500,
                sid: 500,
                uid: 1000,
                name: OsString::from("sleep"),
                zombie: false,
            }]),
            signals: Mutex::new(Vec::new()),
            kill_on_sigkill: true,
        };
        let stored = HashSet::from([leader]);
        let excluded = HashSet::from([100, 101]);
        let mut warnings = Vec::new();
        let (sigs, survivors) = reap_for_recovery(
            &os,
            &os,
            Some(leader),
            &stored,
            &[],
            Some(OsStr::new("run-1")),
            &excluded,
            true,
            Duration::from_millis(10),
            Duration::from_millis(10),
            Duration::from_millis(20),
            &mut warnings,
        );
        assert!(sigs.is_empty());
        assert!(os.signals.lock().unwrap().is_empty());
        assert_eq!(warnings, vec![RunWarning::SessionUnconfirmed]);
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].pid, 505);
        assert_eq!(survivors[0].status.as_deref(), Some("unverified"));
    }

    #[test]
    fn recovery_fork_bomb_over_4096_sends_sigstop_before_sigkill() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let mut procs = Vec::with_capacity(4100);
        procs.push(ProcInfo {
            id: leader,
            ppid: 1,
            pgid: 500,
            sid: 500,
            uid: 1000,
            name: OsString::from("leader"),
            zombie: false,
        });
        for i in 1..=4100i32 {
            procs.push(ProcInfo {
                id: ProcId {
                    pid: 1000 + i,
                    start: Some(2000 + u64::try_from(i).unwrap()),
                },
                ppid: 500,
                pgid: 500,
                sid: 500,
                uid: 1000,
                name: OsString::from("child"),
                zombie: false,
            });
        }
        let os = FakeRecoveryOs {
            procs: Mutex::new(procs),
            signals: Mutex::new(Vec::new()),
            kill_on_sigkill: true,
        };
        let stored = HashSet::from([leader]);
        let excluded = HashSet::from([100, 101]);
        let mut warnings = Vec::new();
        let (sigs, survivors) = reap_for_recovery(
            &os,
            &os,
            Some(leader),
            &stored,
            &[],
            Some(OsStr::new("run-fb")),
            &excluded,
            true,
            Duration::from_millis(10),
            Duration::from_millis(10),
            Duration::from_millis(20),
            &mut warnings,
        );
        assert!(survivors.is_empty());
        assert_eq!(sigs, vec![Signal::Stop, Signal::Kill]);
        let sent = os.signals.lock().unwrap();
        assert_eq!(sent[0], (Some(500), None, Signal::Stop));
        assert_eq!(sent[1], (Some(500), None, Signal::Kill));
    }

    #[test]
    fn leader_pid_lookup_requires_session_leader_sid_eq_pid() {
        let os = FakeRecoveryOs {
            procs: Mutex::new(vec![
                ProcInfo {
                    id: ProcId {
                        pid: 700,
                        start: Some(1111),
                    },
                    ppid: 1,
                    pgid: 700,
                    sid: 700, // Genuine session leader
                    uid: 1000,
                    name: OsString::from("workload"),
                    zombie: false,
                },
                ProcInfo {
                    id: ProcId {
                        pid: 701,
                        start: Some(2222),
                    },
                    ppid: 50,
                    pgid: 50,
                    sid: 50, // Reused PID in an unrelated session (sid != pid)
                    uid: 1000,
                    name: OsString::from("unrelated"),
                    zombie: false,
                },
            ]),
            signals: Mutex::new(Vec::new()),
            kill_on_sigkill: false,
        };

        assert_eq!(
            resolve_leader_pid_identity(&os, 700),
            ProcId {
                pid: 700,
                start: Some(1111),
            }
        );
        assert_eq!(
            resolve_leader_pid_identity(&os, 701),
            ProcId {
                pid: 701,
                start: None,
            }
        );
        assert_eq!(
            resolve_leader_pid_identity(&os, 702),
            ProcId {
                pid: 702,
                start: None,
            }
        );
    }

    #[test]
    fn r2_recovery_reports_helpers_first_seen_on_the_last_confirmation_scan() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct LateHelpers(AtomicUsize);

        impl ProcessTable for LateHelpers {
            fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
                // Each reap sees an empty tree. Its confirmation sees a new helper
                // carrying our run marker, gone by the start of the next pass.
                let scan = self.0.fetch_add(1, Ordering::Relaxed) + 1;
                if scan % 2 == 1 {
                    return Ok(Vec::new());
                }
                let pid = 500 + i32::try_from(scan / 2).unwrap();
                Ok(vec![ProcInfo {
                    id: ProcId {
                        pid,
                        start: Some(1000),
                    },
                    ppid: 1,
                    pgid: pid,
                    sid: pid,
                    uid: 1000,
                    name: OsString::from("helper"),
                    zombie: false,
                }])
            }

            fn lookup(&self, _pid: i32) -> Result<ProcInfo, ProbeError> {
                Err(ProbeError::Gone)
            }

            fn run_marker(&self, _id: ProcId) -> RunMarker {
                RunMarker::Value(OsString::from("late"))
            }

            fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
                Ok(false)
            }

            fn command(&self, _id: ProcId) -> Option<CommandLine> {
                None
            }
        }

        let table = LateHelpers(AtomicUsize::new(0));
        let mut warnings = Vec::new();
        let (signals, survivors) = reap_for_recovery(
            &table,
            &FakeRecoveryOs::default(),
            None,
            &HashSet::new(),
            &[],
            Some(OsStr::new("late")),
            &HashSet::new(),
            true,
            Duration::ZERO,
            Duration::ZERO,
            Duration::ZERO,
            &mut warnings,
        );
        let last_pid = 500 + i32::try_from(MAX_RECOVERY_PASSES).unwrap();
        assert_eq!(table.0.load(Ordering::Relaxed), 2 * MAX_RECOVERY_PASSES);
        assert!(signals.is_empty());
        assert_eq!(warnings, [RunWarning::ReapIncomplete]);
        assert_eq!(survivors.len(), 1);
        assert_eq!(survivors[0].pid, last_pid);
        assert_eq!(survivors[0].name, "helper");
        assert_eq!(survivors[0].status, None);
    }

    #[test]
    fn reap_for_recovery_reports_reap_incomplete_on_snapshot_failure() {
        struct FailingTable {
            partial: bool,
        }

        impl ProcessTable for FailingTable {
            fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
                if self.partial {
                    Ok(Vec::new())
                } else {
                    Err(io::Error::other("proc table unreadable"))
                }
            }

            fn lookup(&self, _pid: i32) -> Result<ProcInfo, ProbeError> {
                Err(ProbeError::Other(io::Error::other("proc table unreadable")))
            }

            fn run_marker(&self, _id: ProcId) -> RunMarker {
                RunMarker::Unreadable
            }

            fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
                Ok(false)
            }

            fn command(&self, _id: ProcId) -> Option<CommandLine> {
                None
            }
        }

        let control = FakeRecoveryOs {
            procs: Mutex::new(Vec::new()),
            signals: Mutex::new(Vec::new()),
            kill_on_sigkill: true,
        };
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let stored = HashSet::from([leader]);
        let excluded = HashSet::from([100, 101]);
        for partial in [false, true] {
            let mut warnings = Vec::new();
            let (signals, _) = reap_for_recovery(
                &FailingTable { partial },
                &control,
                Some(leader),
                &stored,
                &[],
                Some(OsStr::new("run-fail")),
                &excluded,
                true,
                Duration::from_millis(10),
                Duration::from_millis(10),
                Duration::from_millis(10),
                &mut warnings,
            );
            assert!(warnings.contains(&RunWarning::ReapIncomplete));
            assert!(signals.is_empty());
        }
        assert!(control.signals.lock().unwrap().is_empty());
    }
}
