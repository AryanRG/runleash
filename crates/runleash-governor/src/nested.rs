//! Nested-run detection and leftover protection (section 5.6).

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io;
use std::path::Path;

use runleash_core::traits::{ProcId, ProcInfo, ProcessTable};
use runleash_core::tree::{RUN_ID_ENV_VAR, boot_id_matches};
use runleash_sys::unix::flock::is_locked_by_other;
use runleash_sys::unix::spawn::boot_id;

use crate::guardian::PersistedRunRecord;
use crate::live_runs::{acquire_shared_admission_lock_if_initialized, dir_exists};
use crate::state::{RunPhase, StateLayout, is_valid_run_id, read_phase_in_dir};

/// Environment variable set during single-shot re-exec after stripping a copied
/// `RUNLEASH_RUN_ID` marker to prevent infinite re-exec loops (section 5.6).
pub const REEXEC_ENV_VAR: &str = "RUNLEASH_REEXEC";

/// Classification of the current process's `RUNLEASH_RUN_ID` state (section 5.6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum NestedMode {
    /// No `RUNLEASH_RUN_ID` present: proceed as a normal top-level run.
    TopLevel,
    /// `RUNLEASH_RUN_ID` names a currently live run (`run.lock` held and `phase.running`).
    NestedLive { run_id: String },
    /// `RUNLEASH_RUN_ID` names a dead or `reaping` run and this process belongs to it:
    /// exit with code 125 without starting anything.
    StaleLeftover { run_id: String, reason: String },
    /// `RUNLEASH_RUN_ID` was copied from a dead or nonexistent run into an unrelated
    /// process: strip the marker, set `RUNLEASH_REEXEC=1`, and re-exec self once.
    StaleCopiedMarker { run_id: String },
    /// `RUNLEASH_REEXEC` is already set while a stale `RUNLEASH_RUN_ID` is still present:
    /// exit with code 125 rather than looping.
    ReexecLoop { run_id: String },
}

/// Inspects the current process environment and `state_dir` (read-only) to determine
/// whether this invocation is top-level, nested inside a live run, a leftover of a dead
/// run, or carrying a copied stale marker (section 5.6).
pub fn detect_nested_mode(state_dir: &Path) -> io::Result<NestedMode> {
    let run_id_env = std::env::var_os(RUN_ID_ENV_VAR);
    let reexec_env = std::env::var_os(REEXEC_ENV_VAR);
    let my_pid = i32::try_from(std::process::id()).unwrap_or(0);
    let current_boot = boot_id().ok();

    #[cfg(target_os = "linux")]
    let table = runleash_sys::linux::process::LinuxProcessTable;
    #[cfg(target_os = "macos")]
    let table = runleash_sys::macos::process::MacOsProcessTable;

    detect_nested_mode_with(
        state_dir,
        run_id_env.as_deref(),
        reexec_env.as_deref(),
        my_pid,
        current_boot.as_deref(),
        &table,
    )
}

/// Testable core of nested-mode detection taking explicit environment values, PID,
/// boot ID, and process table (section 5.6).
///
/// Strictly read-only: never creates `state_dir` or any files inside it.
pub fn detect_nested_mode_with(
    state_dir: &Path,
    run_id_env: Option<&OsStr>,
    reexec_env: Option<&OsStr>,
    my_pid: i32,
    current_boot: Option<&str>,
    table: &dyn ProcessTable,
) -> io::Result<NestedMode> {
    let Some(raw_run_id) = run_id_env else {
        return Ok(NestedMode::TopLevel);
    };

    let run_id_display = raw_run_id.to_string_lossy().into_owned();
    let reexec_active = reexec_env.is_some_and(|v| !v.is_empty());

    let Some(run_id) = raw_run_id.to_str().filter(|s| is_valid_run_id(s)) else {
        return Ok(if reexec_active {
            NestedMode::ReexecLoop {
                run_id: run_id_display,
            }
        } else {
            NestedMode::StaleCopiedMarker {
                run_id: run_id_display,
            }
        });
    };

    let layout = StateLayout::new(state_dir.to_path_buf());
    if !dir_exists(&layout.root)? {
        return Ok(if reexec_active {
            NestedMode::ReexecLoop {
                run_id: run_id.to_owned(),
            }
        } else {
            NestedMode::StaleCopiedMarker {
                run_id: run_id.to_owned(),
            }
        });
    }

    let _shared = acquire_shared_admission_lock_if_initialized(&layout)?;
    let Some(run_dir) = layout.try_run_dir(run_id) else {
        return Ok(if reexec_active {
            NestedMode::ReexecLoop {
                run_id: run_id.to_owned(),
            }
        } else {
            NestedMode::StaleCopiedMarker {
                run_id: run_id.to_owned(),
            }
        });
    };

    if !dir_exists(&run_dir)? {
        return Ok(if reexec_active {
            NestedMode::ReexecLoop {
                run_id: run_id.to_owned(),
            }
        } else {
            NestedMode::StaleCopiedMarker {
                run_id: run_id.to_owned(),
            }
        });
    }

    let run_lock_path = run_dir.join("run.lock");
    let run_lock_held = is_locked_by_other(&run_lock_path)?;
    let phase = read_phase_in_dir(&run_dir)?;

    // Section 3.3.3 & 5.6: A run is LIVE only if its `run.lock` is held AND its phase is `running`.
    // A held lock alone is NOT enough because a cleaner also holds `run.lock` during `reaping`.
    if run_lock_held && phase == Some(RunPhase::Running) {
        return Ok(NestedMode::NestedLive {
            run_id: run_id.to_owned(),
        });
    }

    // Section 5.6 Case 1: Named run is NOT alive.
    // If the run is in `reaping` phase, refuse immediately as a leftover.
    if phase == Some(RunPhase::Reaping) {
        return Ok(NestedMode::StaleLeftover {
            run_id: run_id.to_owned(),
            reason: format!("run `{run_id}` is currently in phase `reaping`"),
        });
    }

    // Check whether this process belongs to the dead run's own session or stored tree.
    if let Ok(record) = PersistedRunRecord::read_from_dir(&run_dir) {
        let same_boot = boot_id_matches(record.base.boot_id.as_deref(), current_boot);
        if same_boot {
            if let Some(reason) = check_process_in_dead_run(my_pid, &record, table) {
                return Ok(NestedMode::StaleLeftover {
                    run_id: run_id.to_owned(),
                    reason,
                });
            }
        }
    }

    // Section 5.6 Case 2: Copied marker in an unrelated process.
    if reexec_active {
        Ok(NestedMode::ReexecLoop {
            run_id: run_id.to_owned(),
        })
    } else {
        Ok(NestedMode::StaleCopiedMarker {
            run_id: run_id.to_owned(),
        })
    }
}

/// Returns `Some(reason)` if `my_pid` belongs to `record`'s session, process group, or
/// stored process tree (checking both self and ancestors, guarded against leader PID reuse).
fn check_process_in_dead_run(
    my_pid: i32,
    record: &PersistedRunRecord,
    table: &dyn ProcessTable,
) -> Option<String> {
    if my_pid <= 1 {
        return None;
    }

    let snapshot = table.snapshot().ok();
    let my_info: ProcInfo = snapshot
        .as_deref()
        .and_then(|snap| snap.iter().find(|p| p.id.pid == my_pid).cloned())
        .or_else(|| table.lookup(my_pid).ok())?;

    let mut stored: HashSet<ProcId> = HashSet::new();
    for &id in &record.tracked {
        if id.pid > 1 && id.start.is_some() {
            stored.insert(id);
        }
    }
    if let Some(leader) = record.leader {
        if leader.pid > 1 && leader.start.is_some() {
            stored.insert(leader);
        }
    }

    let leader_pid = record.leader.map(|l| l.pid).filter(|&p| p > 1);
    let leader_pid_reused = match (record.leader, snapshot.as_deref()) {
        (Some(leader), Some(snap)) if leader.pid > 1 => snap
            .iter()
            .find(|p| p.id.pid == leader.pid)
            .is_some_and(|p| match (leader.start, p.id.start) {
                (Some(expected), Some(actual)) => expected != actual,
                (Some(_), None) => p.sid != 0 && p.sid != leader.pid,
                _ => false,
            }),
        (Some(leader), None) if leader.pid > 1 => {
            table
                .lookup(leader.pid)
                .ok()
                .is_some_and(|p| match (leader.start, p.id.start) {
                    (Some(expected), Some(actual)) => expected != actual,
                    (Some(_), None) => p.sid != 0 && p.sid != leader.pid,
                    _ => false,
                })
        }
        _ => false,
    };

    if my_info.id.start.is_some() && stored.contains(&my_info.id) {
        return Some(format!(
            "process pid {my_pid} matches a stored identity of dead run `{}`",
            record.base.run_id
        ));
    }

    if !leader_pid_reused {
        if let Some(lpid) = leader_pid {
            if my_info.sid == lpid || my_info.pgid == lpid {
                return Some(format!(
                    "process pid {my_pid} belongs to session/group {lpid} of dead run `{}`",
                    record.base.run_id
                ));
            }
        }
    }

    // Walk ancestors in the snapshot to catch children of stored processes that called `setsid`.
    if let Some(snap) = snapshot {
        let by_pid: HashMap<i32, &ProcInfo> = snap.iter().map(|p| (p.id.pid, p)).collect();
        let mut visited = HashSet::new();
        visited.insert(my_pid);
        let mut cur_ppid = my_info.ppid;
        while cur_ppid > 1 && visited.insert(cur_ppid) {
            let Some(anc) = by_pid.get(&cur_ppid) else {
                break;
            };
            if anc.id.start.is_some() && stored.contains(&anc.id) {
                return Some(format!(
                    "ancestor pid {} matches a stored identity of dead run `{}`",
                    anc.id.pid, record.base.run_id
                ));
            }
            if !leader_pid_reused {
                if let Some(lpid) = leader_pid {
                    if anc.sid == lpid || anc.pgid == lpid {
                        return Some(format!(
                            "ancestor pid {} belongs to session/group {lpid} of dead run `{}`",
                            anc.id.pid, record.base.run_id
                        ));
                    }
                }
            }
            cur_ppid = anc.ppid;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::fs;
    use std::path::PathBuf;

    use runleash_core::traits::{CommandLine, PipeId, ProbeError, RunMarker};
    use runleash_sys::unix::flock::FileLock;
    use tempfile::TempDir;

    use crate::state::{RunRecord, transition_phase, write_initial_phase};

    #[derive(Default)]
    struct FakeTable {
        procs: Vec<ProcInfo>,
    }

    impl ProcessTable for FakeTable {
        fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
            Ok(self.procs.clone())
        }

        fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
            self.procs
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

    fn make_proc(pid: i32, start: u64, ppid: i32, pgid: i32, sid: i32) -> ProcInfo {
        ProcInfo {
            id: ProcId {
                pid,
                start: Some(start),
            },
            ppid,
            pgid,
            sid,
            uid: 1000,
            name: OsString::from("sh"),
            zombie: false,
        }
    }

    fn make_persisted(
        run_id: &str,
        boot: Option<&str>,
        leader: Option<ProcId>,
        tracked: Vec<ProcId>,
    ) -> PersistedRunRecord {
        let mut base = RunRecord::new(
            run_id.to_owned(),
            "test".to_owned(),
            Path::new("/tmp"),
            Some(0),
        );
        base.boot_id = boot.map(str::to_owned);
        PersistedRunRecord {
            base,
            runleash_version: "0.1.0".to_owned(),
            command: vec!["true".to_owned()],
            supervisor_pid: 100,
            guardian_pid: Some(101),
            tmp_file_id: None,
            tmp_in_memory: false,
            output_pipes: Vec::new(),
            grace_interrupt_ms: 2000,
            grace_terminate_ms: 3000,
            grace_kill_ms: 5000,
            limits: None,
            queue_ms: 0,
            leader,
            tracked,
            memory: None,
            disk_min_free_bytes: None,
            log_path: None,
            log_path_b64: None,
            log_bytes: 0,
            log_truncated: false,
            warnings: Vec::new(),
        }
    }

    fn setup_state() -> (TempDir, PathBuf, StateLayout) {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();
        (tmp, state_dir, layout)
    }

    #[test]
    fn top_level_when_no_run_id_env_present() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let table = FakeTable::default();
        let mode = detect_nested_mode_with(
            &missing,
            None,
            Some(OsStr::new("1")),
            500,
            Some("b1"),
            &table,
        )
        .unwrap();
        assert_eq!(mode, NestedMode::TopLevel);
        assert!(
            !missing.exists(),
            "nested detection must be strictly read-only"
        );
    }

    #[test]
    fn live_run_requires_both_held_lock_and_running_phase() {
        let (_tmp, state_dir, layout) = setup_state();
        let run_dir = layout.try_run_dir("01LIVE").unwrap();
        fs::create_dir(&run_dir).unwrap();
        write_initial_phase(&run_dir).unwrap();
        let record = make_persisted(
            "01LIVE",
            Some("boot-1"),
            Some(ProcId {
                pid: 2000,
                start: Some(50),
            }),
            vec![],
        );
        record.write_to_dir(&run_dir).unwrap();
        let _lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        let table = FakeTable::default();
        let mode = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01LIVE")),
            None,
            3000,
            Some("boot-1"),
            &table,
        )
        .unwrap();
        assert_eq!(
            mode,
            NestedMode::NestedLive {
                run_id: "01LIVE".to_owned()
            }
        );

        // Moving to `reaping` while `run.lock` is STILL held MUST NOT be NestedLive;
        // it must be classified as StaleLeftover (exit 125).
        transition_phase(&run_dir, RunPhase::Running, RunPhase::Reaping).unwrap();
        let reaping_mode = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01LIVE")),
            None,
            3000,
            Some("boot-1"),
            &table,
        )
        .unwrap();
        assert!(matches!(reaping_mode, NestedMode::StaleLeftover { .. }));
    }

    #[test]
    fn dead_run_same_session_or_stored_ancestor_is_stale_leftover() {
        let (_tmp, state_dir, layout) = setup_state();
        let run_dir = layout.try_run_dir("01DEAD").unwrap();
        fs::create_dir(&run_dir).unwrap();
        write_initial_phase(&run_dir).unwrap();
        // Unlocked run.lock -> dead run!
        fs::write(run_dir.join("run.lock"), b"").unwrap();

        let leader = ProcId {
            pid: 5000,
            start: Some(100),
        };
        let escaped_parent = ProcId {
            pid: 5050,
            start: Some(200),
        };
        let record = make_persisted(
            "01DEAD",
            Some("boot-1"),
            Some(leader),
            vec![leader, escaped_parent],
        );
        record.write_to_dir(&run_dir).unwrap();

        // Case A: Child still in dead leader's session (sid == 5000).
        let table_same_session = FakeTable {
            procs: vec![make_proc(5002, 300, 1, 5000, 5000)],
        };
        let mode_a = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01DEAD")),
            None,
            5002,
            Some("boot-1"),
            &table_same_session,
        )
        .unwrap();
        assert!(matches!(mode_a, NestedMode::StaleLeftover { .. }));

        // Case B: Child in another session whose ancestor is in `tracked`.
        let table_ancestor = FakeTable {
            procs: vec![
                make_proc(5050, 200, 1, 5050, 5050),
                make_proc(5051, 301, 5050, 5050, 5050),
            ],
        };
        let mode_b = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01DEAD")),
            None,
            5051,
            Some("boot-1"),
            &table_ancestor,
        )
        .unwrap();
        assert!(matches!(mode_b, NestedMode::StaleLeftover { .. }));

        // Case C: Unrelated process in another session with copied marker -> StaleCopiedMarker!
        let table_unrelated = FakeTable {
            procs: vec![make_proc(9001, 900, 9000, 9000, 9000)],
        };
        let mode_c = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01DEAD")),
            None,
            9001,
            Some("boot-1"),
            &table_unrelated,
        )
        .unwrap();
        assert_eq!(
            mode_c,
            NestedMode::StaleCopiedMarker {
                run_id: "01DEAD".to_owned()
            }
        );

        // Case D: Same copied marker with RUNLEASH_REEXEC=1 -> ReexecLoop!
        let mode_d = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01DEAD")),
            Some(OsStr::new("1")),
            9001,
            Some("boot-1"),
            &table_unrelated,
        )
        .unwrap();
        assert_eq!(
            mode_d,
            NestedMode::ReexecLoop {
                run_id: "01DEAD".to_owned()
            }
        );

        // Case E: Different boot ID -> never treated as leftover, treated as copied marker!
        let mode_e = detect_nested_mode_with(
            &state_dir,
            Some(OsStr::new("01DEAD")),
            None,
            5002,
            Some("boot-2"),
            &table_same_session,
        )
        .unwrap();
        assert_eq!(
            mode_e,
            NestedMode::StaleCopiedMarker {
                run_id: "01DEAD".to_owned()
            }
        );
    }

    #[test]
    fn nonexistent_or_invalid_run_id_is_copied_marker_with_reexec_guard() {
        let (_tmp, state_dir, _layout) = setup_state();
        let table = FakeTable::default();

        assert_eq!(
            detect_nested_mode_with(
                &state_dir,
                Some(OsStr::new("01NOPE")),
                None,
                500,
                Some("boot-1"),
                &table,
            )
            .unwrap(),
            NestedMode::StaleCopiedMarker {
                run_id: "01NOPE".to_owned()
            }
        );
        assert_eq!(
            detect_nested_mode_with(
                &state_dir,
                Some(OsStr::new("../evil")),
                None,
                500,
                Some("boot-1"),
                &table,
            )
            .unwrap(),
            NestedMode::StaleCopiedMarker {
                run_id: "../evil".to_owned()
            }
        );
        assert_eq!(
            detect_nested_mode_with(
                &state_dir,
                Some(OsStr::new("01NOPE")),
                Some(OsStr::new("1")),
                500,
                Some("boot-1"),
                &table,
            )
            .unwrap(),
            NestedMode::ReexecLoop {
                run_id: "01NOPE".to_owned()
            }
        );
    }
}
