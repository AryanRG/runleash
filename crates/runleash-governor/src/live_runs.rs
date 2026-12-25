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
    RunPhase, RunRecord, StateLayout, TicketRecord, is_valid_run_id, parse_slot_filename,
    read_phase_in_dir, read_run_record, read_ticket_record, sort_ticket_entries,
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
    /// `run_id` is a valid single path component, its `runs/<run_id>` directory is
    /// a real directory, its `run.lock` is held, and its forward-read phase is
    /// `RunPhase::Running`.
    pub fn is_run_alive(&self, run_id: &str) -> io::Result<bool> {
        if !is_valid_run_id(run_id) {
            return Ok(false);
        }
        let layout = StateLayout::new(self.state_dir.clone());
        let (Some(run_dir), Some(run_lock)) =
            (layout.try_run_dir(run_id), layout.try_run_lock_path(run_id))
        else {
            return Ok(false);
        };
        let _shared = acquire_shared_admission_lock(&layout)?;

        if !dir_exists(&run_dir)? {
            return Ok(false);
        }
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
        self.inspect_inner(configured_slots, false)
    }

    fn inspect_inner(
        &self,
        configured_slots: usize,
        require_cwd: bool,
    ) -> io::Result<StateSnapshot> {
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

        let _shared = acquire_shared_admission_lock_if_initialized(&layout)?;
        let mut warnings = Vec::new();

        let active_slots = count_locked_slots(&layout)?;
        let (waiting_count, waiting_tickets) = scan_live_waiters(&layout, &mut warnings)?;
        if require_cwd && waiting_count != waiting_tickets.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot determine the working directory of a live ticket",
            ));
        }
        let mut errors = Vec::new();
        let active_runs = scan_active_runs(&layout, &HashSet::new(), &mut errors, require_cwd)?;
        let total = effective_slot_count(
            configured_slots,
            active_slots,
            &active_runs,
            errors,
            &mut warnings,
        );

        Ok(StateSnapshot {
            slots: SlotCounts {
                active: active_slots,
                total,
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
        let snapshot = self.inspect_inner(0, true)?;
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
        if dirs
            .iter()
            .any(|cwd| !cwd.is_absolute() || cwd.as_os_str().as_encoded_bytes().contains(&0))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid working directory in a live run or ticket",
            ));
        }
        Ok(dirs)
    }
}

impl SlotProbe for StateLiveRuns {
    fn slot_counts(&self, configured_slots: usize) -> io::Result<SlotCounts> {
        Ok(self.inspect(configured_slots)?.slots)
    }
}

/// Acquires `LOCK_SH` on `admission.lock`, retrying once if `admission.lock` was
/// initially absent while `ensure_private_dirs` concurrently initialized `slots/`,
/// `queue/`, or `runs/` after creating `admission.lock`.
pub(crate) fn acquire_shared_admission_lock_if_initialized(
    layout: &StateLayout,
) -> io::Result<Option<FileLock>> {
    let shared = acquire_shared_admission_lock(layout)?;
    if shared.is_none()
        && (dir_exists(&layout.slots_dir())?
            || dir_exists(&layout.queue_dir())?
            || dir_exists(&layout.runs_dir())?)
    {
        return acquire_shared_admission_lock(layout);
    }
    Ok(shared)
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
                if err.kind() == io::ErrorKind::Unsupported && err.raw_os_error().is_none() {
                    return Err(err);
                }
                return Err(format_flock_unsupported(&layout.root, &err));
            }
            Err(err) => return Err(err),
        }
    }
}

pub(crate) fn dir_exists(path: &Path) -> io::Result<bool> {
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

pub(crate) fn count_locked_slots(layout: &StateLayout) -> io::Result<usize> {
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

pub(crate) fn scan_live_waiters(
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

/// Caller holds admission.lock. Skip the waiter's cache of final phases.
pub(crate) fn live_slot_limit(
    layout: &StateLayout,
    configured: usize,
    held: usize,
    known_finished: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> io::Result<usize> {
    if held == 0 {
        return Ok(configured);
    }
    let mut errors = Vec::new();
    let runs = scan_active_runs(layout, known_finished, &mut errors, false)?;
    Ok(effective_slot_count(
        configured, held, &runs, errors, warnings,
    ))
}

/// Called under admission.lock after locking the candidate and claiming stale runs.
/// A shared retention probe can mask a dead owner from both lock probes. Only a
/// finished phase releases a run's claim, regardless of who holds run.lock.
pub(crate) fn has_unaccounted_owner(
    layout: &StateLayout,
    known_finished: &HashSet<String>,
    candidate: usize,
) -> io::Result<bool> {
    for entry in fs::read_dir(layout.runs_dir())? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if id.starts_with(".tmp.") || id.ends_with(".corrupt") || known_finished.contains(&id) {
            continue;
        }
        let dir = entry.path();
        if !dir_exists(&dir)? || read_phase_in_dir(&dir)? == Some(RunPhase::Finished) {
            continue;
        }
        let record = match read_run_record(&dir.join("run.json")) {
            Ok(record) => record,
            Err(err) if err.kind() == io::ErrorKind::NotFound && !dir_exists(&dir)? => continue,
            Err(_) => return Ok(true),
        };
        let Some(slot) = record.slot else {
            return Ok(true);
        };
        // Our own lock would make the candidate appear occupied. For other
        // slots recheck the current locks, since the earlier count can be stale.
        if slot == candidate || !is_locked_by_other(&layout.slot_lock_path(slot))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn effective_slot_count(
    configured: usize,
    held: usize,
    runs: &[ActiveRunInfo],
    errors: Vec<String>,
    warnings: &mut Vec<String>,
) -> usize {
    // An unreadable live record may have the most restrictive possible ceiling.
    let mut total = if held > 0 && !errors.is_empty() {
        configured.min(1)
    } else {
        configured
    };
    for error in errors {
        if !warnings.contains(&error) {
            warnings.push(error);
        }
    }
    let mut mismatch = false;
    for count in runs.iter().filter_map(|run| run.record.slot_count) {
        total = total.min(count.max(1));
        mismatch |= count != configured;
    }
    if configured != 0 && mismatch {
        let warning = format!("slots.count differs across runs, using {total} slots");
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    total
}

fn scan_active_runs(
    layout: &StateLayout,
    known_finished: &HashSet<String>,
    warnings: &mut Vec<String>,
    require_cwd: bool,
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
        let run_id = entry.file_name().to_string_lossy().into_owned();
        if known_finished.contains(&run_id) {
            continue;
        }
        let run_dir = entry.path();
        let meta = match fs::symlink_metadata(&run_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        let run_lock = run_dir.join("run.lock");
        match is_locked_by_other(&run_lock) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(err) if require_cwd || is_flock_unsupported(&err) => return Err(err),
            Err(err) => {
                warnings.push(format!(
                    "failed to probe lock for `{}`: {err}",
                    run_lock.display()
                ));
                continue;
            }
        }

        let phase = match read_phase_in_dir(&run_dir) {
            Ok(phase) => phase,
            Err(err) if require_cwd => return Err(err),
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
            Err(err) if require_cwd => return Err(err),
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
    use std::time::{Duration, Instant};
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
        let stale_dir = layout.try_run_dir("run-stale").unwrap();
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
        let finished_dir = layout.try_run_dir("run-finished").unwrap();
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
        let active_dir = layout.try_run_dir("run-active").unwrap();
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
        let live_ticket_json = serde_json::to_vec(&TicketRecord::new(
            1,
            "waiter-1".to_owned(),
            std::process::id(),
            "npm test".to_owned(),
            Path::new("/work/waiting"),
            0,
        ))
        .unwrap();
        let live_ticket_lock =
            FileLock::create_locked_atomic(&live_ticket_path, &live_ticket_json).unwrap();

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

        // Dropping active_lock and slot0 flips readings to idle (poll briefly in case a
        // parallel test spawns a child across the fork..execve O_CLOEXEC window).
        drop(active_lock);
        drop(live_ticket_lock);
        drop(slot0);

        let deadline = Instant::now() + Duration::from_millis(500);
        let idle = SlotCounts {
            active: 0,
            total: 2,
            waiting: 0,
        };
        loop {
            let alive = probe.is_run_alive("run-active").unwrap();
            let dirs = probe.working_directories().unwrap();
            let counts = probe.slot_counts(2).unwrap();
            if !alive && dirs.is_empty() && counts == idle {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "locks did not release after drop: alive={alive}, dirs={dirs:?}, counts={counts:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn is_run_alive_rejects_invalid_and_traversal_run_ids() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Place a real locked run inside a sibling directory (`state/other`) and in an
        // outside attacker directory to prove traversal cannot reach them.
        let sibling_dir = state_dir.join("other");
        fs::create_dir_all(&sibling_dir).unwrap();
        write_initial_phase(&sibling_dir).unwrap();
        let _sibling_lock = FileLock::try_lock_exclusive(&sibling_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        let attacker_dir = tmp.path().join("attacker");
        fs::create_dir_all(&attacker_dir).unwrap();
        write_initial_phase(&attacker_dir).unwrap();
        let _attacker_lock = FileLock::try_lock_exclusive(&attacker_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        let attacker_abs = attacker_dir.to_string_lossy().into_owned();
        let probe = StateLiveRuns::new(state_dir);

        for bad_id in [
            "/tmp/attacker",
            attacker_abs.as_str(),
            "../other",
            ".",
            "..",
            "",
            "a/b",
            "a\0b",
        ] {
            assert!(
                !probe.is_run_alive(bad_id).unwrap(),
                "expected is_run_alive({bad_id:?}) to return Ok(false)"
            );
        }
    }

    #[test]
    fn prune_requires_readable_live_tickets_but_ignores_stray_files() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();
        let probe = StateLiveRuns::new(layout.root.clone());
        fs::write(layout.queue_dir().join("stray"), b"").unwrap();
        assert!(probe.working_directories().unwrap().is_empty());

        let _ticket = FileLock::create_locked_atomic(&layout.ticket_path(1), b"{").unwrap();
        assert_eq!(probe.inspect(1).unwrap().slots.waiting, 1);
        assert!(probe.working_directories().is_err());
    }

    #[test]
    fn corrupt_and_truncated_live_runs_warn_check_and_fail_prune() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // 1. Valid active run (locked + valid run.json).
        let valid_dir = layout.try_run_dir("run-valid").unwrap();
        fs::create_dir(&valid_dir).unwrap();
        write_initial_phase(&valid_dir).unwrap();
        layout
            .write_run_record(
                &valid_dir,
                &RunRecord::new(
                    "run-valid".to_owned(),
                    "cargo test".to_owned(),
                    Path::new("/work/valid"),
                    Some(0),
                ),
            )
            .unwrap();
        let _valid_lock = FileLock::try_lock_exclusive(&valid_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 2. Locked run with corrupt JSON.
        let corrupt_locked_dir = layout.try_run_dir("run-corrupt-locked").unwrap();
        fs::create_dir(&corrupt_locked_dir).unwrap();
        write_initial_phase(&corrupt_locked_dir).unwrap();
        fs::write(corrupt_locked_dir.join("run.json"), "{\"run_id\": \"broken").unwrap();
        let _corrupt_lock = FileLock::try_lock_exclusive(&corrupt_locked_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 3. Locked run with 0-byte truncated run.json.
        let truncated_locked_dir = layout.try_run_dir("run-truncated-locked").unwrap();
        fs::create_dir(&truncated_locked_dir).unwrap();
        write_initial_phase(&truncated_locked_dir).unwrap();
        fs::write(truncated_locked_dir.join("run.json"), b"").unwrap();
        let _truncated_lock = FileLock::try_lock_exclusive(&truncated_locked_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 4. Unlocked run with corrupt/truncated run.json (stale crashed run).
        let corrupt_unlocked_dir = layout.try_run_dir("run-corrupt-unlocked").unwrap();
        fs::create_dir(&corrupt_unlocked_dir).unwrap();
        write_initial_phase(&corrupt_unlocked_dir).unwrap();
        fs::write(corrupt_unlocked_dir.join("run.lock"), b"").unwrap();
        fs::write(corrupt_unlocked_dir.join("run.json"), "not valid json").unwrap();

        let probe = StateLiveRuns::new(state_dir);

        // inspect succeeds, keeps the valid run, records warnings for the two locked corrupt
        // records, and ignores the unlocked corrupt record cleanly.
        let snapshot = probe.inspect(2).unwrap();
        assert_eq!(snapshot.active_runs.len(), 1);
        assert_eq!(snapshot.active_runs[0].run_id, "run-valid");
        assert_eq!(
            snapshot.warnings.len(),
            2,
            "expected 2 warnings for locked corrupt/truncated run.json, got {:?}",
            snapshot.warnings
        );
        assert!(
            snapshot
                .warnings
                .iter()
                .any(|w| w.contains("run-corrupt-locked"))
        );
        assert!(
            snapshot
                .warnings
                .iter()
                .any(|w| w.contains("run-truncated-locked"))
        );
        assert!(
            !snapshot
                .warnings
                .iter()
                .any(|w| w.contains("run-corrupt-unlocked"))
        );

        // A partial list of live working directories must never authorize pruning.
        assert!(probe.working_directories().is_err());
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
