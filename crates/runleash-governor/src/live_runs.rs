//! Read-only inspection of live runs and waiters for `prune` and `check` (section 3.3.3).
//!
//! All inspection here is strictly read-only: it never creates directories or lock files,
//! opens `admission.lock` read-only with `LOCK_SH`, and probes slot, ticket, and run locks
//! with `LOCK_SH | LOCK_NB`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use runleash_core::traits::{LiveRuns, SlotCounts, SlotProbe};
use runleash_sys::unix::flock::{
    FLOCK_UNSUPPORTED_DEGRADED, FileLock, NETWORK_FS_DEGRADED, detect_network_fs,
    format_flock_unsupported, is_flock_unsupported, is_locked_by_other, network_fs_warning,
    probe_flock_support,
};

use crate::state::{
    RunPhase, RunRecord, StateLayout, TicketRecord, parse_slot_filename, read_phase_in_dir,
    read_run_record, read_ticket_record, sort_ticket_entries,
};

/// Maximum time a read-only observer polls for `LOCK_SH` on `admission.lock`.
const SHARED_ADMISSION_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval between non-blocking `LOCK_SH` polls on `admission.lock`.
const SHARED_ADMISSION_POLL: Duration = Duration::from_millis(5);

/// Metadata for a currently active (locked, non-finished) run in `runs/<run_id>/`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ActiveRunInfo {
    pub run_id: String,
    pub run_dir: PathBuf,
    pub phase: Option<RunPhase>,
    pub record: RunRecord,
}

/// Metadata for a live queued waiter holding a lock on `queue/<ticket>.json`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WaitingTicketInfo {
    pub ticket: u64,
    pub path: PathBuf,
    pub record: TicketRecord,
}

/// Consistent read-only snapshot of slots, active runs, and live queued waiters.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StateSnapshot {
    pub slots: SlotCounts,
    pub active_runs: Vec<ActiveRunInfo>,
    pub waiting_tickets: Vec<WaitingTicketInfo>,
    pub warnings: Vec<String>,
}

/// Non-fatal health diagnostics for the state directory filesystem.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct StateDirHealth {
    pub warnings: Vec<String>,
    pub degraded: Vec<&'static str>,
}

/// Alias emphasizing slot-reading use in `check` and `status`.
pub type SlotReader = StateLiveRuns;

/// State-directory-backed implementation of [`LiveRuns`] and [`SlotProbe`].
#[derive(Clone, Debug)]
pub struct StateLiveRuns {
    pub state_dir: PathBuf,
}

impl StateLiveRuns {
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }

    /// Checks whether the nearest existing ancestor of `state_dir` resides on a
    /// known network filesystem or fails `flock` support probing (section 3.7.3).
    ///
    /// Never creates directories or files.
    #[must_use]
    pub fn check_health(&self) -> StateDirHealth {
        let mut health = StateDirHealth::default();
        let Some(probe_path) = nearest_existing_ancestor(&self.state_dir) else {
            return health;
        };

        if let Ok(Some(net_info)) = detect_network_fs(&probe_path) {
            health.degraded.push(NETWORK_FS_DEGRADED);
            health
                .warnings
                .push(network_fs_warning(&self.state_dir, &net_info));
        }

        if let Err(err) = probe_flock_support(&probe_path) {
            if is_flock_unsupported(&err) {
                health.degraded.push(FLOCK_UNSUPPORTED_DEGRADED);
                health.warnings.push(err.to_string());
            }
        }

        health
    }

    /// Returns `true` if `run_id` is currently alive per section 3.3.3:
    /// its `run.lock` is held AND its forward-read phase is `RunPhase::Running`.
    pub fn is_run_alive(&self, run_id: &str) -> io::Result<bool> {
        let layout = StateLayout::new(self.state_dir.clone());
        let _shared = acquire_shared_admission_lock(&layout)?;

        let run_dir = layout.run_dir(run_id);
        let run_lock = layout.run_lock_path(run_id);
        if !is_locked_by_other(&run_lock)? {
            return Ok(false);
        }
        Ok(read_phase_in_dir(&run_dir)? == Some(RunPhase::Running))
    }

    /// Returns metadata for every currently active run whose `run.lock` is held
    /// and whose phase is not `Finished`.
    pub fn active_runs(&self) -> io::Result<Vec<ActiveRunInfo>> {
        let snapshot = self.inspect(0)?;
        Ok(snapshot.active_runs)
    }

    /// Takes a consistent read-only snapshot of held slots, live queued waiters,
    /// and active runs under a shared `admission.lock`.
    pub fn inspect(&self, configured_slots: usize) -> io::Result<StateSnapshot> {
        let layout = StateLayout::new(self.state_dir.clone());
        if !dir_exists(&layout.root)? {
            return Ok(StateSnapshot {
                slots: SlotCounts {
                    active: 0,
                    total: configured_slots,
                    waiting: 0,
                },
                active_runs: Vec::new(),
                waiting_tickets: Vec::new(),
                warnings: Vec::new(),
            });
        }

        let _shared = acquire_shared_admission_lock(&layout)?;
        let mut warnings = Vec::new();

        let active_slots = count_locked_slots(&layout)?;
        let (waiting_count, waiting_tickets) = scan_live_waiters(&layout, &mut warnings)?;
        let active_runs = scan_active_runs(&layout, &mut warnings)?;

        Ok(StateSnapshot {
            slots: SlotCounts {
                active: active_slots,
                total: configured_slots,
                waiting: waiting_count,
            },
            active_runs,
            waiting_tickets,
            warnings,
        })
    }
}

impl LiveRuns for StateLiveRuns {
    fn working_directories(&self) -> io::Result<Vec<PathBuf>> {
        let snapshot = self.inspect(0)?;
        let mut seen = HashSet::new();
        let mut dirs = Vec::new();

        for run in snapshot.active_runs {
            let cwd = run.record.cwd_path();
            if seen.insert(cwd.clone()) {
                dirs.push(cwd);
            }
        }
        for waiter in snapshot.waiting_tickets {
            let cwd = waiter.record.cwd_path();
            if seen.insert(cwd.clone()) {
                dirs.push(cwd);
            }
        }
        Ok(dirs)
    }
}

impl SlotProbe for StateLiveRuns {
    fn slot_counts(&self, configured_slots: usize) -> io::Result<SlotCounts> {
        let layout = StateLayout::new(self.state_dir.clone());
        if !dir_exists(&layout.root)? {
            return Ok(SlotCounts {
                active: 0,
                total: configured_slots,
                waiting: 0,
            });
        }

        let _shared = acquire_shared_admission_lock(&layout)?;
        let active = count_locked_slots(&layout)?;
        let waiting = count_locked_waiters(&layout)?;

        Ok(SlotCounts {
            active,
            total: configured_slots,
            waiting,
        })
    }
}

/// Acquires `LOCK_SH` on `admission.lock` if it exists, polling non-blockingly up
/// to `SHARED_ADMISSION_TIMEOUT`. Never creates `admission.lock`.
fn acquire_shared_admission_lock(layout: &StateLayout) -> io::Result<Option<FileLock>> {
    let path = layout.admission_lock_path();
    let deadline = Instant::now() + SHARED_ADMISSION_TIMEOUT;

    loop {
        match FileLock::try_lock_shared(&path) {
            Ok(Some(lock)) => return Ok(Some(lock)),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("timed out acquiring shared lock on `{}`", path.display()),
                    ));
                }
                thread::sleep(SHARED_ADMISSION_POLL);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) if is_flock_unsupported(&err) => {
                return Err(format_flock_unsupported(&layout.root, &err));
            }
            Err(err) => return Err(err),
        }
    }
}

fn dir_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(meta.file_type().is_dir()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut current = Some(path);
    while let Some(dir) = current {
        match fs::metadata(dir) {
            Ok(_) => return Some(dir.to_path_buf()),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                current = dir.parent();
            }
            Err(_) => return None,
        }
    }
    None
}

fn count_locked_slots(layout: &StateLayout) -> io::Result<usize> {
    let slots_dir = layout.slots_dir();
    let entries = match fs::read_dir(&slots_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };

    let mut held = 0usize;
    for entry in entries {
        let entry = entry?;
        if parse_slot_filename(&entry.file_name()).is_none() {
            continue;
        }
        if is_locked_by_other(&entry.path())? {
            held += 1;
        }
    }
    Ok(held)
}

fn count_locked_waiters(layout: &StateLayout) -> io::Result<usize> {
    let queue_dir = layout.queue_dir();
    let entries = match fs::read_dir(&queue_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };

    let mut names = Vec::new();
    for entry in entries {
        names.push(entry?.file_name());
    }
    let (valid, _ignored) = sort_ticket_entries(names);

    let mut waiting = 0usize;
    for (_ticket_num, file_name) in valid {
        let path = queue_dir.join(&file_name);
        if is_locked_by_other(&path)? {
            waiting += 1;
        }
    }
    Ok(waiting)
}

fn scan_live_waiters(
    layout: &StateLayout,
    warnings: &mut Vec<String>,
) -> io::Result<(usize, Vec<WaitingTicketInfo>)> {
    let queue_dir = layout.queue_dir();
    let entries = match fs::read_dir(&queue_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(err) => return Err(err),
    };

    let mut names = Vec::new();
    for entry in entries {
        names.push(entry?.file_name());
    }
    let (valid, ignored) = sort_ticket_entries(names);

    for name in ignored {
        let lossy = name.to_string_lossy();
        if !lossy.starts_with(".tmp.") {
            warnings.push(format!(
                "ignoring non-ticket entry `{}` in `{}`",
                lossy,
                queue_dir.display()
            ));
        }
    }

    let mut live_count = 0usize;
    let mut infos = Vec::new();
    for (ticket, file_name) in valid {
        let path = queue_dir.join(&file_name);
        if !is_locked_by_other(&path)? {
            continue;
        }
        live_count += 1;
        match read_ticket_record(&path) {
            Ok(record) => infos.push(WaitingTicketInfo {
                ticket,
                path,
                record,
            }),
            Err(err) => {
                warnings.push(format!(
                    "failed to parse live ticket `{}`: {err}",
                    path.display()
                ));
            }
        }
    }

    Ok((live_count, infos))
}

fn scan_active_runs(
    layout: &StateLayout,
    warnings: &mut Vec<String>,
) -> io::Result<Vec<ActiveRunInfo>> {
    let runs_dir = layout.runs_dir();
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };

    let mut active = Vec::new();
    for entry in entries {
        let entry = entry?;
        let run_dir = entry.path();
        let meta = match fs::symlink_metadata(&run_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        let run_id = entry.file_name().to_string_lossy().into_owned();
        let run_lock = run_dir.join("run.lock");

        // An unlocked run.lock is never a live run (flock releases on close).
        if !is_locked_by_other(&run_lock)? {
            continue;
        }

        let phase = match read_phase_in_dir(&run_dir) {
            Ok(phase) => phase,
            Err(err) => {
                warnings.push(format!(
                    "failed to read phase for `{}`: {err}",
                    run_dir.display()
                ));
                continue;
            }
        };

        if phase == Some(RunPhase::Finished) {
            continue;
        }

        let record_path = run_dir.join("run.json");
        match read_run_record(&record_path) {
            Ok(record) => active.push(ActiveRunInfo {
                run_id,
                run_dir,
                phase,
                record,
            }),
            Err(err) => {
                warnings.push(format!(
                    "failed to read active run record `{}`: {err}",
                    record_path.display()
                ));
            }
        }
    }

    active.sort_by(|a, b| a.run_id.cmp(&b.run_id));
    Ok(active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::write_initial_phase;
    use tempfile::TempDir;

    #[test]
    fn missing_state_dir_reports_zero_without_creating_anything() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("does-not-exist");
        let probe = StateLiveRuns::new(missing.clone());

        assert_eq!(
            probe.slot_counts(3).unwrap(),
            SlotCounts {
                active: 0,
                total: 3,
                waiting: 0,
            }
        );
        assert!(probe.working_directories().unwrap().is_empty());
        assert!(
            !missing.exists(),
            "read-only probe must not create state dir"
        );
    }

    #[test]
    fn live_runs_ignores_unlocked_stale_runs_and_finished_runs_and_reports_locked_ones() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // 1. Stale run: run.json + phase.running + unlocked run.lock -> must be IGNORED.
        let stale_dir = layout.run_dir("run-stale");
        fs::create_dir(&stale_dir).unwrap();
        write_initial_phase(&stale_dir).unwrap();
        layout
            .write_run_record(
                &stale_dir,
                &RunRecord::new(
                    "run-stale".to_owned(),
                    "cargo test".to_owned(),
                    Path::new("/work/stale"),
                    Some(0),
                ),
            )
            .unwrap();
        {
            let _temp_lock = FileLock::try_lock_exclusive(&stale_dir.join("run.lock"))
                .unwrap()
                .unwrap();
            // Released immediately when dropped!
        }

        // 2. Finished run: run.lock still momentarily held, but phase.finished -> IGNORED.
        let finished_dir = layout.run_dir("run-finished");
        fs::create_dir(&finished_dir).unwrap();
        fs::write(finished_dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        layout
            .write_run_record(
                &finished_dir,
                &RunRecord::new(
                    "run-finished".to_owned(),
                    "pytest".to_owned(),
                    Path::new("/work/finished"),
                    Some(1),
                ),
            )
            .unwrap();
        let _finished_lock = FileLock::try_lock_exclusive(&finished_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 3. Active run: run.lock held + phase.running -> REPORTED.
        let active_dir = layout.run_dir("run-active");
        fs::create_dir(&active_dir).unwrap();
        write_initial_phase(&active_dir).unwrap();
        layout
            .write_run_record(
                &active_dir,
                &RunRecord::new(
                    "run-active".to_owned(),
                    "cargo test".to_owned(),
                    Path::new("/work/active"),
                    Some(0),
                ),
            )
            .unwrap();
        let active_lock = FileLock::try_lock_exclusive(&active_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 4. Queued waiter: locked ticket -> REPORTED; unlocked stale ticket -> IGNORED.
        let live_ticket_path = layout.ticket_path(1);
        let live_ticket_lock = FileLock::try_lock_exclusive_create_new(&live_ticket_path).unwrap();
        let live_ticket_json = serde_json::to_vec(&TicketRecord::new(
            1,
            "waiter-1".to_owned(),
            std::process::id(),
            "npm test".to_owned(),
            Path::new("/work/waiting"),
            0,
        ))
        .unwrap();
        live_ticket_lock
            .write_all_and_sync(&live_ticket_json)
            .unwrap();

        let stale_ticket_path = layout.ticket_path(2);
        fs::write(
            &stale_ticket_path,
            serde_json::to_vec(&TicketRecord::new(
                2,
                "stale-waiter".to_owned(),
                99999,
                "stale".to_owned(),
                Path::new("/work/stale-waiter"),
                0,
            ))
            .unwrap(),
        )
        .unwrap();

        // 5. One held slot + one unlocked slot file.
        let slot0 = FileLock::try_lock_exclusive(&layout.slot_lock_path(0))
            .unwrap()
            .unwrap();
        fs::write(layout.slot_lock_path(1), b"").unwrap();

        let probe = StateLiveRuns::new(state_dir);
        assert!(probe.is_run_alive("run-active").unwrap());
        assert!(!probe.is_run_alive("run-stale").unwrap());
        assert!(!probe.is_run_alive("run-finished").unwrap());

        let counts = probe.slot_counts(2).unwrap();
        assert_eq!(
            counts,
            SlotCounts {
                active: 1,
                total: 2,
                waiting: 1,
            }
        );

        let dirs = probe.working_directories().unwrap();
        assert_eq!(
            dirs,
            vec![
                PathBuf::from("/work/active"),
                PathBuf::from("/work/waiting")
            ]
        );

        let runs = probe.active_runs().unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].run_id, "run-active");
        assert_eq!(runs[0].phase, Some(RunPhase::Running));

        // Dropping active_lock and slot0 immediately flips readings to idle.
        drop(active_lock);
        drop(live_ticket_lock);
        drop(slot0);

        assert!(!probe.is_run_alive("run-active").unwrap());
        assert!(probe.working_directories().unwrap().is_empty());
        assert_eq!(
            probe.slot_counts(2).unwrap(),
            SlotCounts {
                active: 0,
                total: 2,
                waiting: 0,
            }
        );
    }
}
