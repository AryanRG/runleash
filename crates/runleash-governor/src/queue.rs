//! FIFO ticket queue and slot acquisition (section 3.3.3).

use core::fmt;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use runleash_core::reason::{RunReason, exit_code};
use runleash_sys::unix::flock::{
    FileLock, detect_network_fs, format_flock_unsupported, is_flock_unsupported,
    is_locked_by_other, network_fs_warning,
};
use runleash_sys::unix::safe_fs::UnixSafeFs;

use crate::guardian::PersistedRunRecord;
use crate::live_runs::{has_unaccounted_owner, live_slot_limit};
use crate::state::{
    ClaimedStaleRun, RunPhase, RunRecord, StateLayout, TicketRecord, compute_next_ticket,
    parse_slot_filename, quarantine_corrupt, read_phase_in_dir, remove_run_dir_safe,
    sort_ticket_entries, transition_phase, write_initial_phase,
};

/// Default interval between queue polls (section 3.3.3: 250 ms).
pub const DEFAULT_QUEUE_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Default upper bound on random jitter added to each queue poll (section 3.3.3: 50 ms).
pub const DEFAULT_QUEUE_POLL_JITTER_MAX: Duration = Duration::from_millis(50);

/// Default interval between non-blocking attempts to acquire `admission.lock`.
pub const DEFAULT_ADMISSION_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Maximum sleep slice while waiting so cancellation is observed promptly.
const MAX_CANCEL_SLEEP_SLICE: Duration = Duration::from_millis(20);

/// Short grace period to contend for `admission.lock` even when `queue_timeout == 0`
/// ("try once"), so transient 1-2 ms contention from another waiter does not spuriously fail.
const ZERO_TIMEOUT_ADMISSION_GRACE: Duration = Duration::from_millis(50);

/// Outcome of the capacity check invoked once a waiter reaches the head of the queue
/// and a slot is free (section 3.3.3 step 4).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum CapacityDecision {
    /// Capacity allows starting immediately.
    Go,
    /// System pressure is at HOLD; stay at the head of the queue until capacity returns
    /// or the queue timeout expires.
    Hold(String),
    /// Disk free space is below the floor; fail immediately with exit code 122.
    DiskFloor(String),
}

/// Reason a queued waiter is still waiting on a given poll cycle.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum QueueWaitReason {
    /// Other live tickets are ahead of this waiter in the FIFO queue.
    QueuedBehind { ahead: usize },
    /// This waiter is at the head of the queue, waiting for a slot to become free.
    SlotsBusy { active: usize, total: usize },
    /// A slot is free, but system capacity is currently at HOLD.
    CapacityHold { message: String },
}

/// Progress snapshot delivered to the caller's wait callback.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct QueueWaitUpdate {
    pub ticket: u64,
    pub position: usize,
    pub active_slots: usize,
    pub total_slots: usize,
    pub waited: Duration,
    pub reason: QueueWaitReason,
}

/// Parameters for joining the machine-wide FIFO slot queue.
#[derive(Clone, Debug)]
pub struct QueueRequest {
    pub state_dir: PathBuf,
    pub max_slots: usize,
    /// Maximum wait for a slot and capacity. `Duration::ZERO` means try once.
    pub queue_timeout: Duration,
    pub run_id: String,
    pub label: String,
    pub cwd: PathBuf,
    pub poll_interval: Duration,
    pub poll_jitter_max: Duration,
    pub admission_poll_interval: Duration,
    /// Optional initial `run.json` metadata written inside the `admission.lock`
    /// critical section when a slot is acquired (section 3.3.3 step 3).
    pub initial_run_record: Option<PersistedRunRecord>,
}

impl QueueRequest {
    /// Constructs a [`QueueRequest`] with the spec default polling intervals.
    #[must_use]
    pub fn new(
        state_dir: PathBuf,
        max_slots: usize,
        queue_timeout: Duration,
        run_id: String,
        label: String,
        cwd: PathBuf,
    ) -> Self {
        Self {
            state_dir,
            max_slots,
            queue_timeout,
            run_id,
            label,
            cwd,
            poll_interval: DEFAULT_QUEUE_POLL_INTERVAL,
            poll_jitter_max: DEFAULT_QUEUE_POLL_JITTER_MAX,
            admission_poll_interval: DEFAULT_ADMISSION_POLL_INTERVAL,
            initial_run_record: None,
        }
    }
}

/// Acquired slot lease held for the duration of a run.
///
/// Created inside the `admission.lock` critical section together with `runs/<run_id>/`,
/// its locked `run.lock`, initial `run.json`, and `phase.running` (section 3.3.3 step 3).
/// Mark a completed run `Finished` before dropping its lease. An unfinished run
/// reserves its slot until a waiter with cleanup can recover it.
/// Dropping `SlotLease` closes `run.lock` first, then the `O_CLOEXEC` slot lock descriptor
/// (unless duplicated descriptors are still held by a guardian process).
#[derive(Debug)]
pub struct SlotLease {
    pub slot_index: usize,
    pub ticket: u64,
    pub waited: Duration,
    pub warnings: Vec<String>,
    pub run_dir: PathBuf,
    // Declared before `lock` so `run.lock` drops before the slot lock is released.
    run_lock: FileLock,
    lock: FileLock,
}

impl SlotLease {
    /// Borrows the underlying `O_CLOEXEC` slot file lock.
    #[must_use]
    pub fn lock(&self) -> &FileLock {
        &self.lock
    }

    /// Borrows the underlying `O_CLOEXEC` per-run `run.lock` file lock.
    #[must_use]
    pub fn run_lock(&self) -> &FileLock {
        &self.run_lock
    }

    /// Borrows the initialized `runs/<run_id>` directory path.
    #[must_use]
    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Consumes the lease and returns the underlying slot [`FileLock`] without releasing it.
    #[must_use]
    pub fn into_lock(self) -> FileLock {
        self.lock
    }
}

/// Error returned when acquiring a slot from the FIFO queue fails.
#[derive(Debug)]
pub enum QueueError {
    /// Queue timeout elapsed while waiting for a slot or turn (exit 75).
    QueueTimeout {
        waited: Duration,
        last_position: usize,
    },
    /// Queue timeout elapsed while capacity stayed at HOLD (exit 75).
    CapacityHoldTimeout { waited: Duration, message: String },
    /// Free disk space fell below the floor before starting (exit 122).
    DiskFloor { message: String },
    /// Cancellation was requested while waiting in the queue.
    Cancelled,
    /// State directory filesystem does not support `flock(2)` (exit 125).
    FlockUnsupported { path: PathBuf, source: io::Error },
    /// Internal filesystem or serialization failure (exit 125).
    Io { context: String, source: io::Error },
}

impl QueueError {
    /// Machine-readable `RunReason` corresponding to this queue failure.
    #[must_use]
    pub const fn run_reason(&self) -> RunReason {
        match self {
            Self::QueueTimeout { .. } => RunReason::QueueTimeout,
            Self::CapacityHoldTimeout { .. } => RunReason::CapacityHold,
            Self::DiskFloor { .. } => RunReason::DiskFloor,
            Self::Cancelled => RunReason::Cancelled,
            Self::FlockUnsupported { .. } | Self::Io { .. } => RunReason::Internal,
        }
    }

    /// Process exit code for this failure (section 3.2).
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::QueueTimeout { .. } | Self::CapacityHoldTimeout { .. } => exit_code::NOT_STARTED,
            Self::DiskFloor { .. } => exit_code::DISK_FLOOR,
            Self::Cancelled => exit_code::from_signal(15),
            Self::FlockUnsupported { .. } | Self::Io { .. } => exit_code::INTERNAL,
        }
    }
}

impl fmt::Display for QueueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::QueueTimeout {
                waited,
                last_position,
            } => write!(
                f,
                "queue timed out after {}ms (position {last_position})",
                waited.as_millis()
            ),
            Self::CapacityHoldTimeout { waited, message } => write!(
                f,
                "capacity stayed at HOLD for {}ms: {message}",
                waited.as_millis()
            ),
            Self::DiskFloor { message } => write!(f, "disk floor reached: {message}"),
            Self::Cancelled => f.write_str("cancelled while waiting in queue"),
            Self::FlockUnsupported { source, .. } => write!(f, "{source}"),
            Self::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for QueueError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FlockUnsupported { source, .. } | Self::Io { source, .. } => Some(source),
            Self::QueueTimeout { .. }
            | Self::CapacityHoldTimeout { .. }
            | Self::DiskFloor { .. }
            | Self::Cancelled => None,
        }
    }
}

/// RAII guard for a waiter's own locked ticket file in `queue/`.
///
/// Unlinks the ticket file while still holding its exclusive lock on drop so
/// no dead-ticket reaper can race with normal cleanup.
struct TicketGuard {
    ticket: u64,
    path: PathBuf,
    _lock: FileLock,
    removed: bool,
}

impl TicketGuard {
    fn remove_now(&mut self) {
        if !self.removed {
            let _ = fs::remove_file(&self.path);
            self.removed = true;
        }
    }
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        self.remove_now();
    }
}

/// Joins the FIFO slot queue and acquires a slot lease with default no-cancellation,
/// always-ready capacity, and silent wait reporting.
pub fn acquire_slot_simple(request: &QueueRequest) -> Result<SlotLease, QueueError> {
    acquire_slot(request, || false, || CapacityDecision::Go, |_| {})
}

/// Joins the FIFO slot queue and waits for a slot and capacity (section 3.3.3).
///
/// - `is_cancelled`: polled while contending for `admission.lock` and while sleeping;
///   returning `true` removes the waiter's ticket cleanly without acquiring a slot.
/// - `check_capacity`: invoked only when this waiter is at the head of the queue and
///   fewer than `request.max_slots` slots are held.
/// - `on_wait`: invoked after each unsuccessful poll cycle so callers can render wait
///   status lines.
pub fn acquire_slot<Cancel, Cap, OnWait>(
    request: &QueueRequest,
    is_cancelled: Cancel,
    check_capacity: Cap,
    on_wait: OnWait,
) -> Result<SlotLease, QueueError>
where
    Cancel: FnMut() -> bool,
    Cap: FnMut() -> CapacityDecision,
    OnWait: FnMut(QueueWaitUpdate),
{
    acquire_slot_inner(
        request,
        is_cancelled,
        check_capacity,
        None::<fn(ClaimedStaleRun) -> Vec<String>>,
        on_wait,
    )
}

/// Joins the FIFO slot queue, claims and cleans any stale run records at the head of
/// the queue BEFORE waiting for a slot or checking capacity (sections 3.3.3 and 5.3),
/// and then acquires a slot lease.
///
/// Each stale record is claimed under `admission.lock` (locking `run.lock` and moving
/// its phase to `reaping`), `admission.lock` is released immediately, and `clean_stale`
/// runs outside `admission.lock` so other waiters and readers are never blocked during
/// slow reaping.
pub fn acquire_slot_with_cleanup<Cancel, Cap, Clean, OnWait>(
    request: &QueueRequest,
    is_cancelled: Cancel,
    check_capacity: Cap,
    clean_stale: Clean,
    on_wait: OnWait,
) -> Result<SlotLease, QueueError>
where
    Cancel: FnMut() -> bool,
    Cap: FnMut() -> CapacityDecision,
    Clean: FnMut(ClaimedStaleRun) -> Vec<String>,
    OnWait: FnMut(QueueWaitUpdate),
{
    acquire_slot_inner(
        request,
        is_cancelled,
        check_capacity,
        Some(clean_stale),
        on_wait,
    )
}

#[allow(clippy::too_many_lines)]
fn acquire_slot_inner<Cancel, Cap, Clean, OnWait>(
    request: &QueueRequest,
    mut is_cancelled: Cancel,
    mut check_capacity: Cap,
    mut clean_stale: Option<Clean>,
    mut on_wait: OnWait,
) -> Result<SlotLease, QueueError>
where
    Cancel: FnMut() -> bool,
    Cap: FnMut() -> CapacityDecision,
    Clean: FnMut(ClaimedStaleRun) -> Vec<String>,
    OnWait: FnMut(QueueWaitUpdate),
{
    if request.max_slots == 0 {
        return Err(QueueError::Io {
            context: "invalid slot configuration".to_owned(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "max_slots must be at least 1"),
        });
    }

    if is_cancelled() {
        return Err(QueueError::Cancelled);
    }

    let start = Instant::now();
    let deadline = start + request.queue_timeout;
    let layout = StateLayout::new(request.state_dir.clone());

    layout
        .ensure_private_dirs()
        .map_err(|source| QueueError::Io {
            context: format!(
                "failed to initialize state directory `{}`",
                layout.root.display()
            ),
            source,
        })?;

    let mut warnings = Vec::new();
    let mut reported_ignored: HashSet<OsString> = HashSet::new();
    let mut known_finished: HashSet<String> = HashSet::new();
    let mut cleaned_this_wait: HashSet<String> = HashSet::new();

    if let Ok(Some(net_info)) = detect_network_fs(&layout.root) {
        warnings.push(network_fs_warning(&layout.root, &net_info));
    }

    // Step 1: Acquire admission.lock, issue our monotonic ticket, create and lock
    // the ticket file, then immediately evaluate promotion inside the same lock.
    let initial_admission_deadline = if request.queue_timeout.is_zero() {
        Instant::now() + ZERO_TIMEOUT_ADMISSION_GRACE
    } else {
        deadline
    };

    let mut admission_opt = Some(acquire_admission_lock(
        &layout,
        initial_admission_deadline,
        request.admission_poll_interval,
        &mut is_cancelled,
        start,
    )?);

    let mut ticket_guard = issue_ticket(&layout, request, &mut warnings, &mut reported_ignored)?;
    let mut last_wait: Option<WaitStatus> = None;
    let mut just_cleaned_stale = false;

    loop {
        let admission = match admission_opt.take() {
            Some(lock) => lock,
            None => {
                if !just_cleaned_stale {
                    let sleep_dur =
                        poll_sleep_duration(request.poll_interval, request.poll_jitter_max);
                    if sleep_until_cancel_or_deadline(sleep_dur, deadline, &mut is_cancelled) {
                        ticket_guard.remove_now();
                        return Err(QueueError::Cancelled);
                    }
                }
                let lock_deadline = if just_cleaned_stale && request.queue_timeout.is_zero() {
                    Instant::now() + ZERO_TIMEOUT_ADMISSION_GRACE
                } else {
                    deadline
                };
                match acquire_admission_lock(
                    &layout,
                    lock_deadline,
                    request.admission_poll_interval,
                    &mut is_cancelled,
                    start,
                ) {
                    Ok(lock) => lock,
                    Err(QueueError::QueueTimeout { .. }) => {
                        ticket_guard.remove_now();
                        return Err(queue_timeout(start, last_wait));
                    }
                    Err(err) => {
                        ticket_guard.remove_now();
                        return Err(err);
                    }
                }
            }
        };
        just_cleaned_stale = false;
        if !request.queue_timeout.is_zero() && Instant::now() >= deadline {
            ticket_guard.remove_now();
            return Err(queue_timeout(start, last_wait));
        }

        let enable_stale_cleanup = clean_stale.is_some();
        match try_promote_at_head(
            &layout,
            request.max_slots,
            ticket_guard.ticket,
            enable_stale_cleanup,
            &mut check_capacity,
            &mut known_finished,
            &cleaned_this_wait,
            &mut warnings,
            &mut reported_ignored,
        ) {
            Ok(PromoteOutcome::ClaimedStale(claimed)) => {
                // CRITICAL (section 5.3): Release admission.lock BEFORE slow reaping/cleanup!
                drop(admission);
                cleaned_this_wait.insert(claimed.run_id.clone());
                if let Some(ref mut cleaner) = clean_stale {
                    let clean_warnings = cleaner(claimed);
                    warnings.extend(clean_warnings);
                }
                if is_cancelled() {
                    ticket_guard.remove_now();
                    return Err(QueueError::Cancelled);
                }
                just_cleaned_stale = true;
            }
            Ok(PromoteOutcome::Acquired {
                slot_index,
                slot_lock,
            }) => {
                if !request.queue_timeout.is_zero() && Instant::now() >= deadline {
                    ticket_guard.remove_now();
                    return Err(queue_timeout(start, last_wait));
                }
                let waited = start.elapsed();
                // Section 3.3.3 step 3: Create `runs/<run_id>/`, lock `run.lock`, write
                // initial `run.json` and `phase.running`, and remove our ticket ALL INSIDE
                // the `admission.lock` critical section so no concurrent waiter or `status`
                // reader can observe an unlocked or phase-less run directory.
                match initialize_run_under_admission_lock(&layout, request, slot_index, waited) {
                    Ok((run_dir, run_lock)) => {
                        ticket_guard.remove_now();
                        drop(admission);
                        return Ok(SlotLease {
                            slot_index,
                            ticket: ticket_guard.ticket,
                            waited,
                            warnings,
                            run_dir,
                            run_lock,
                            lock: slot_lock,
                        });
                    }
                    Err(err) => {
                        drop(slot_lock);
                        ticket_guard.remove_now();
                        drop(admission);
                        return Err(err);
                    }
                }
            }
            Ok(PromoteOutcome::DiskFloor(message)) => {
                ticket_guard.remove_now();
                drop(admission);
                return Err(QueueError::DiskFloor { message });
            }
            Ok(PromoteOutcome::Waiting(status)) => {
                // Unlink the ticket while admission.lock is still held on cancel/timeout so a
                // cancelled or zero-timeout waiter never briefly appears live to observers.
                if is_cancelled() {
                    ticket_guard.remove_now();
                    drop(admission);
                    return Err(QueueError::Cancelled);
                }
                if request.queue_timeout.is_zero() || Instant::now() >= deadline {
                    ticket_guard.remove_now();
                    drop(admission);
                    return Err(timeout_error_from_wait(start.elapsed(), status));
                }
                let update = QueueWaitUpdate {
                    ticket: ticket_guard.ticket,
                    position: status.position,
                    active_slots: status.active_slots,
                    total_slots: match &status.reason {
                        QueueWaitReason::SlotsBusy { total, .. } => *total,
                        _ => request.max_slots,
                    },
                    waited: start.elapsed(),
                    reason: status.reason.clone(),
                };
                last_wait = Some(status);
                drop(admission);
                on_wait(update);
            }
            Err(err) => {
                ticket_guard.remove_now();
                drop(admission);
                return Err(err);
            }
        }
    }
}

/// Creates `runs/<run_id>/` (mode `0700`), acquires exclusive `run.lock`, writes initial
/// `run.json`, and creates `phase.running` while `admission.lock` is held (section 3.3.3 step 3).
///
/// On any failure, removes `runs/<run_id>/` via descriptor-based [`SafeFs::remove_tree`]
/// BEFORE releasing `run.lock` (and still under `admission.lock`) so no unlocked or phase-less
/// run directory is ever exposed to concurrent waiters or `status` readers.
fn initialize_run_under_admission_lock(
    layout: &StateLayout,
    request: &QueueRequest,
    slot_index: usize,
    waited: Duration,
) -> Result<(PathBuf, FileLock), QueueError> {
    let run_dir = layout
        .try_run_dir(&request.run_id)
        .ok_or_else(|| QueueError::Io {
            context: format!("invalid run ID `{}`", request.run_id),
            source: io::Error::new(io::ErrorKind::InvalidInput, "invalid run ID"),
        })?;

    DirBuilder::new()
        .mode(0o700)
        .create(&run_dir)
        .map_err(|source| QueueError::Io {
            context: format!("failed to create run directory `{}`", run_dir.display()),
            source,
        })?;

    let run_lock_path = run_dir.join("run.lock");
    let run_lock = match FileLock::try_lock_exclusive_create_new(&run_lock_path) {
        Ok(lock) => lock,
        Err(err) => {
            let _ = remove_run_dir_safe(layout, &UnixSafeFs, &request.run_id);
            if is_flock_unsupported(&err) {
                return Err(map_flock_unsupported(&layout.root, err));
            }
            return Err(QueueError::Io {
                context: format!("failed to lock `{}`", run_lock_path.display()),
                source: err,
            });
        }
    };

    let write_res = match &request.initial_run_record {
        Some(template) => {
            let mut persisted = template.clone();
            persisted.base.slot = Some(slot_index);
            persisted.base.slot_count = Some(request.max_slots);
            persisted.queue_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
            persisted
                .write_to_dir(&run_dir)
                .and_then(|()| write_initial_phase(&run_dir))
        }
        None => {
            let mut record = RunRecord::new(
                request.run_id.clone(),
                request.label.clone(),
                &request.cwd,
                Some(slot_index),
            );
            record.slot_count = Some(request.max_slots);
            layout
                .write_run_record(&run_dir, &record)
                .and_then(|()| write_initial_phase(&run_dir))
        }
    };

    if let Err(source) = write_res {
        // Remove `run_dir` BEFORE dropping `run_lock` while `admission.lock` is still held.
        let _ = remove_run_dir_safe(layout, &UnixSafeFs, &request.run_id);
        drop(run_lock);
        return Err(QueueError::Io {
            context: format!("failed to initialize run directory `{}`", run_dir.display()),
            source,
        });
    }

    Ok((run_dir, run_lock))
}

struct WaitStatus {
    position: usize,
    active_slots: usize,
    reason: QueueWaitReason,
}

enum PromoteOutcome {
    ClaimedStale(ClaimedStaleRun),
    Acquired {
        slot_index: usize,
        slot_lock: FileLock,
    },
    DiskFloor(String),
    Waiting(WaitStatus),
}

fn queue_timeout(start: Instant, last_wait: Option<WaitStatus>) -> QueueError {
    let waited = start.elapsed();
    match last_wait {
        Some(status) => timeout_error_from_wait(waited, status),
        None => QueueError::QueueTimeout {
            waited,
            last_position: 1,
        },
    }
}

fn timeout_error_from_wait(waited: Duration, status: WaitStatus) -> QueueError {
    match status.reason {
        QueueWaitReason::CapacityHold { message } => {
            QueueError::CapacityHoldTimeout { waited, message }
        }
        QueueWaitReason::QueuedBehind { .. } | QueueWaitReason::SlotsBusy { .. } => {
            QueueError::QueueTimeout {
                waited,
                last_position: status.position,
            }
        }
    }
}

fn map_flock_unsupported(root: &Path, err: io::Error) -> QueueError {
    let source = if err.kind() == io::ErrorKind::Unsupported && err.raw_os_error().is_none() {
        err
    } else {
        format_flock_unsupported(root, &err)
    };
    QueueError::FlockUnsupported {
        path: root.to_path_buf(),
        source,
    }
}

fn acquire_admission_lock<Cancel>(
    layout: &StateLayout,
    deadline: Instant,
    poll_interval: Duration,
    is_cancelled: &mut Cancel,
    start: Instant,
) -> Result<FileLock, QueueError>
where
    Cancel: FnMut() -> bool,
{
    let path = layout.admission_lock_path();
    let step = poll_interval.max(Duration::from_millis(1));

    loop {
        if is_cancelled() {
            return Err(QueueError::Cancelled);
        }

        if Instant::now() >= deadline {
            return Err(queue_timeout(start, None));
        }
        match FileLock::try_lock_exclusive(&path) {
            Ok(Some(lock)) => return Ok(lock),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(QueueError::QueueTimeout {
                        waited: start.elapsed(),
                        last_position: 1,
                    });
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(step.min(remaining));
            }
            Err(err) if is_flock_unsupported(&err) => {
                return Err(map_flock_unsupported(&layout.root, err));
            }
            Err(source) => {
                return Err(QueueError::Io {
                    context: format!("failed to lock `{}`", path.display()),
                    source,
                });
            }
        }
    }
}

/// Issues the next strictly monotonic ticket number while `admission.lock` is held.
fn issue_ticket(
    layout: &StateLayout,
    request: &QueueRequest,
    warnings: &mut Vec<String>,
    reported_ignored: &mut HashSet<OsString>,
) -> Result<TicketGuard, QueueError> {
    let (valid_tickets, ignored) = scan_queue_dir(layout)?;
    record_ignored_queue_files(layout, ignored, warnings, reported_ignored);

    let (counter_val, counter_warnings) =
        layout
            .read_ticket_counter()
            .map_err(|source| QueueError::Io {
                context: format!(
                    "failed to read ticket counter `{}`",
                    layout.ticket_counter_path().display()
                ),
                source,
            })?;
    warnings.extend(counter_warnings);

    let queue_nums: Vec<u64> = valid_tickets.iter().map(|(n, _)| *n).collect();
    let next_ticket =
        compute_next_ticket(counter_val, &queue_nums).ok_or_else(|| QueueError::Io {
            context: "ticket counter overflow".to_owned(),
            source: io::Error::other("ticket counter reached u64::MAX"),
        })?;

    // Per section 3.3.3, update ticket.counter atomically BEFORE creating the ticket file.
    layout
        .write_ticket_counter(next_ticket)
        .map_err(|source| QueueError::Io {
            context: format!(
                "failed to update ticket counter `{}`",
                layout.ticket_counter_path().display()
            ),
            source,
        })?;

    let queued_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let record = TicketRecord::new(
        next_ticket,
        request.run_id.clone(),
        std::process::id(),
        request.label.clone(),
        &request.cwd,
        queued_at_ms,
    );
    let mut payload = serde_json::to_vec(&record).map_err(|err| QueueError::Io {
        context: "failed to serialize ticket record".to_owned(),
        source: io::Error::other(err),
    })?;
    payload.push(b'\n');

    let ticket_path = layout.ticket_path(next_ticket);
    let ticket_lock = FileLock::create_locked_atomic(&ticket_path, &payload).map_err(|err| {
        if is_flock_unsupported(&err) {
            map_flock_unsupported(&layout.root, err)
        } else {
            QueueError::Io {
                context: format!("failed to create ticket file `{}`", ticket_path.display()),
                source: err,
            }
        }
    })?;

    Ok(TicketGuard {
        ticket: next_ticket,
        path: ticket_path,
        _lock: ticket_lock,
        removed: false,
    })
}

/// Evaluates queue order, reaps dead tickets ahead of `my_ticket`, claims any stale run
/// record when at the head of the queue (sections 3.3.3 and 5.3), counts all held slots,
/// checks capacity, and acquires a free slot in `0..max_slots` when eligible.
///
/// Must be called while `admission.lock` is held exclusively.
#[allow(clippy::too_many_arguments)]
fn try_promote_at_head<Cap>(
    layout: &StateLayout,
    max_slots: usize,
    my_ticket: u64,
    enable_stale_cleanup: bool,
    check_capacity: &mut Cap,
    known_finished: &mut HashSet<String>,
    cleaned_this_wait: &HashSet<String>,
    warnings: &mut Vec<String>,
    reported_ignored: &mut HashSet<OsString>,
) -> Result<PromoteOutcome, QueueError>
where
    Cap: FnMut() -> CapacityDecision,
{
    let (valid_tickets, ignored) = scan_queue_dir(layout)?;
    record_ignored_queue_files(layout, ignored, warnings, reported_ignored);

    let mut live_ahead = 0usize;
    for (ticket_num, file_name) in valid_tickets {
        if ticket_num >= my_ticket {
            break;
        }
        let other_path = layout.queue_dir().join(&file_name);
        match FileLock::try_lock_exclusive_existing(&other_path) {
            Ok(Some(_dead_lock)) => {
                // Lock acquired: waiter process died. Remove the dead ticket while holding it.
                let _ = fs::remove_file(&other_path);
            }
            Ok(None) => {
                // Still locked by a live waiter ahead of us.
                live_ahead += 1;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Already removed concurrently.
            }
            Err(err) if is_flock_unsupported(&err) => {
                return Err(map_flock_unsupported(&layout.root, err));
            }
            Err(err) => {
                // Conservatively treat an unreadable ticket ahead as live and report it.
                warnings.push(format!(
                    "failed to probe queued ticket `{}`: {err}",
                    other_path.display()
                ));
                live_ahead += 1;
            }
        }
    }

    if live_ahead > 0 {
        let (held_count, _) = count_held_slots(layout)?;
        return Ok(PromoteOutcome::Waiting(WaitStatus {
            position: live_ahead + 1,
            active_slots: held_count,
            reason: QueueWaitReason::QueuedBehind { ahead: live_ahead },
        }));
    }

    // Section 3.3.3 step 3 & section 5.3: Only the head waiter claims stale run records,
    // BEFORE waiting for a slot or checking capacity, even if another run holds the slot.
    if enable_stale_cleanup {
        if let Some(claimed) =
            claim_next_stale_run(layout, known_finished, cleaned_this_wait, warnings)?
        {
            return Ok(PromoteOutcome::ClaimedStale(claimed));
        }
    }

    let (held_count, busy_indices) = count_held_slots(layout)?;
    let max_slots = live_slot_limit(layout, max_slots, held_count, known_finished, warnings)
        .map_err(|source| QueueError::Io {
            context: "failed to inspect active slot limits".to_owned(),
            source,
        })?;

    if held_count >= max_slots {
        return Ok(slots_busy(held_count, max_slots));
    }

    match check_capacity() {
        CapacityDecision::DiskFloor(message) => return Ok(PromoteOutcome::DiskFloor(message)),
        CapacityDecision::Hold(message) => {
            return Ok(PromoteOutcome::Waiting(WaitStatus {
                position: 1,
                active_slots: held_count,
                reason: QueueWaitReason::CapacityHold { message },
            }));
        }
        CapacityDecision::Go => {}
    }

    // Acquire the lowest-numbered free slot in `0..max_slots`.
    for slot_index in 0..max_slots {
        if busy_indices.contains(&slot_index) {
            continue;
        }
        let slot_path = layout.slot_lock_path(slot_index);
        match FileLock::try_lock_exclusive(&slot_path) {
            Ok(Some(slot_lock)) => {
                if enable_stale_cleanup {
                    let stale =
                        claim_next_stale_run(layout, known_finished, cleaned_this_wait, warnings)?;
                    if let Some(claimed) = stale {
                        drop(slot_lock);
                        return Ok(PromoteOutcome::ClaimedStale(claimed));
                    }
                }
                // A reader may still hold a shared run.lock after the supervisor
                // and guardian die. Recheck phase and slot claims before publishing.
                let conflict = has_unaccounted_owner(layout, known_finished, slot_index).map_err(
                    |source| QueueError::Io {
                        context: "failed to verify slot ownership".to_owned(),
                        source,
                    },
                )?;
                if conflict {
                    drop(slot_lock);
                    return Ok(slots_busy(held_count + 1, max_slots));
                }
                return Ok(PromoteOutcome::Acquired {
                    slot_index,
                    slot_lock,
                });
            }
            Ok(None) => continue,
            Err(err) if is_flock_unsupported(&err) => {
                return Err(map_flock_unsupported(&layout.root, err));
            }
            Err(source) => {
                return Err(QueueError::Io {
                    context: format!("failed to lock slot file `{}`", slot_path.display()),
                    source,
                });
            }
        }
    }

    Ok(slots_busy(max_slots, max_slots))
}

fn slots_busy(active: usize, total: usize) -> PromoteOutcome {
    PromoteOutcome::Waiting(WaitStatus {
        position: 1,
        active_slots: active,
        reason: QueueWaitReason::SlotsBusy { active, total },
    })
}

/// Scans `runs/` under `admission.lock` and claims at most one stale run record by locking
/// its `run.lock` exclusively and advancing its phase to `reaping` (sections 3.3.3 & 5.3).
///
/// - Remembers runs already seen in `RunPhase::Finished` in `known_finished`.
/// - Never treats a `finished` record without a receipt as stale.
/// - Quarantines corrupt state entries (missing all three phase files while `run.lock` is
///   free under `admission.lock`, or non-directory stray files in `runs/`) with `.corrupt`
///   suffix without stalling the queue.
fn claim_next_stale_run(
    layout: &StateLayout,
    known_finished: &mut HashSet<String>,
    cleaned_this_wait: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Result<Option<ClaimedStaleRun>, QueueError> {
    let runs_dir = layout.runs_dir();
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(QueueError::Io {
                context: format!("failed to read runs directory `{}`", runs_dir.display()),
                source,
            });
        }
    };

    let mut names: Vec<OsString> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| QueueError::Io {
            context: format!(
                "failed to read entry in runs directory `{}`",
                runs_dir.display()
            ),
            source,
        })?;
        names.push(entry.file_name());
    }
    names.sort();

    for name in names {
        let lossy = name.to_string_lossy();
        if lossy.starts_with(".tmp.") || lossy.ends_with(".corrupt") {
            continue;
        }
        let run_id = lossy.into_owned();
        if known_finished.contains(&run_id) {
            continue;
        }

        let run_dir = runs_dir.join(&name);
        let meta = match fs::symlink_metadata(&run_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                warnings.push(format!(
                    "failed to inspect run entry `{}`: {err}",
                    run_dir.display()
                ));
                continue;
            }
        };

        if !meta.file_type().is_dir() {
            quarantine_corrupt_entry_with_warning(&run_dir, "stray runs entry", warnings);
            continue;
        }

        let run_lock_path = run_dir.join("run.lock");
        match read_phase_in_dir(&run_dir) {
            Ok(Some(RunPhase::Finished)) => {
                known_finished.insert(run_id);
            }
            Ok(Some(RunPhase::Running | RunPhase::Reaping)) => {
                // Only a confirmed final phase can retire an old slot claim.
                if cleaned_this_wait.contains(&run_id) {
                    return Err(QueueError::Io {
                        context: format!("cleanup left run `{run_id}` unfinished"),
                        source: io::Error::other("missing phase.finished"),
                    });
                }
                let claimed_lock = match FileLock::try_lock_exclusive_existing(&run_lock_path) {
                    Ok(Some(lock)) => Some(lock),
                    Ok(None) => None, // A shared retention probe can also block the claim.
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        match FileLock::try_lock_exclusive(&run_lock_path) {
                            Ok(Some(lock)) => Some(lock),
                            Ok(None) => None,
                            Err(e) if is_flock_unsupported(&e) => {
                                return Err(map_flock_unsupported(&layout.root, e));
                            }
                            Err(e) => {
                                warnings.push(format!(
                                    "failed to lock stale run `{}`: {e}",
                                    run_lock_path.display()
                                ));
                                None
                            }
                        }
                    }
                    Err(err) if is_flock_unsupported(&err) => {
                        return Err(map_flock_unsupported(&layout.root, err));
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to probe stale run `{}`: {err}",
                            run_lock_path.display()
                        ));
                        None
                    }
                };

                let Some(run_lock) = claimed_lock else {
                    continue;
                };

                // Re-check phase after acquiring `run.lock` in case the previous holder
                // transitioned to `finished` right before releasing the lock.
                match read_phase_in_dir(&run_dir) {
                    Ok(Some(RunPhase::Finished)) => {
                        known_finished.insert(run_id);
                        drop(run_lock);
                        continue;
                    }
                    Ok(Some(RunPhase::Running)) => {
                        if let Err(err) =
                            transition_phase(&run_dir, RunPhase::Running, RunPhase::Reaping)
                        {
                            if err.kind() == io::ErrorKind::NotFound
                                && matches!(
                                    read_phase_in_dir(&run_dir),
                                    Ok(Some(RunPhase::Finished))
                                )
                            {
                                known_finished.insert(run_id);
                                drop(run_lock);
                                continue;
                            }
                            warnings.push(format!(
                                "failed to mark stale run `{run_id}` as reaping: {err}"
                            ));
                            drop(run_lock);
                            continue;
                        }
                    }
                    Ok(Some(RunPhase::Reaping)) => {}
                    Ok(None) => {
                        // Phase disappeared after locking `run.lock` (e.g. directory removed or
                        // external corruption). Drop `run_lock` without returning a phase-less
                        // `ClaimedStaleRun` so the on-disk `phase.reaping` invariant always holds.
                        drop(run_lock);
                        continue;
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to re-read phase for stale run `{run_id}`: {err}"
                        ));
                        drop(run_lock);
                        continue;
                    }
                }

                return Ok(Some(ClaimedStaleRun {
                    run_id,
                    run_dir,
                    run_lock,
                }));
            }
            Ok(None) => {
                // Section 3.3.3: All three phase files absent after retry -> corrupt ONLY if
                // `run.lock` is free and `admission.lock` is held (which we hold right now).
                if fs::symlink_metadata(&run_dir).is_err() {
                    continue;
                }
                match is_locked_by_other(&run_lock_path) {
                    Ok(true) => continue,
                    Ok(false) => {
                        if matches!(read_phase_in_dir(&run_dir), Ok(None)) {
                            quarantine_corrupt_entry_with_warning(
                                &run_dir,
                                "run directory missing phase marker",
                                warnings,
                            );
                        }
                    }
                    Err(err) if is_flock_unsupported(&err) => {
                        return Err(map_flock_unsupported(&layout.root, err));
                    }
                    Err(err) => {
                        warnings.push(format!(
                            "failed to probe lock for phase-less run `{run_id}`: {err}"
                        ));
                    }
                }
            }
            Err(err) => {
                warnings.push(format!(
                    "corrupt phase marker in `{}`: {err}",
                    run_dir.display()
                ));
                if !is_locked_by_other(&run_lock_path).unwrap_or(true) {
                    quarantine_corrupt_entry_with_warning(
                        &run_dir,
                        "run directory with invalid phase marker",
                        warnings,
                    );
                }
            }
        }
    }

    Ok(None)
}

fn quarantine_corrupt_entry_with_warning(path: &Path, kind: &str, warnings: &mut Vec<String>) {
    match quarantine_corrupt(path) {
        Ok(Some(dest)) => warnings.push(format!(
            "corrupt {kind} `{}` quarantined to `{}`",
            path.display(),
            dest.display()
        )),
        Ok(None) => {}
        Err(err) => warnings.push(format!(
            "corrupt {kind} `{}` could not be quarantined: {err}",
            path.display()
        )),
    }
}

type QueueScan = (Vec<(u64, OsString)>, Vec<OsString>);

fn scan_queue_dir(layout: &StateLayout) -> Result<QueueScan, QueueError> {
    let queue_dir = layout.queue_dir();
    let entries = fs::read_dir(&queue_dir).map_err(|source| QueueError::Io {
        context: format!("failed to read queue directory `{}`", queue_dir.display()),
        source,
    })?;

    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| QueueError::Io {
            context: format!(
                "failed to read entry in queue directory `{}`",
                queue_dir.display()
            ),
            source,
        })?;
        names.push(entry.file_name());
    }
    Ok(sort_ticket_entries(names))
}

fn record_ignored_queue_files(
    layout: &StateLayout,
    ignored: Vec<OsString>,
    warnings: &mut Vec<String>,
    reported_ignored: &mut HashSet<OsString>,
) {
    for name in ignored {
        let lossy = name.to_string_lossy();
        // Skip sibling atomic temp files.
        if lossy.starts_with(".tmp.") {
            continue;
        }
        if reported_ignored.insert(name.clone()) {
            warnings.push(format!(
                "ignoring non-ticket entry `{}` in `{}`",
                lossy,
                layout.queue_dir().display()
            ));
        }
    }
}

/// Counts ALL held slot lock files in `slots/`, regardless of whether their index
/// is `< max_slots` (section 3.3.3: keeps limit correct if `slots.count` is lowered
/// while runs are active).
fn count_held_slots(layout: &StateLayout) -> Result<(usize, HashSet<usize>), QueueError> {
    let slots_dir = layout.slots_dir();
    let entries = match fs::read_dir(&slots_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, HashSet::new())),
        Err(source) => {
            return Err(QueueError::Io {
                context: format!("failed to read slots directory `{}`", slots_dir.display()),
                source,
            });
        }
    };

    let mut held = 0usize;
    let mut busy_indices = HashSet::new();

    for entry in entries {
        let entry = entry.map_err(|source| QueueError::Io {
            context: format!(
                "failed to read entry in slots directory `{}`",
                slots_dir.display()
            ),
            source,
        })?;
        let name = entry.file_name();
        let Some(slot_index) = parse_slot_filename(&name) else {
            continue;
        };
        let path = entry.path();
        match is_locked_by_other(&path) {
            Ok(true) => {
                held += 1;
                busy_indices.insert(slot_index);
            }
            Ok(false) => {}
            Err(err) if is_flock_unsupported(&err) => {
                return Err(map_flock_unsupported(&layout.root, err));
            }
            Err(source) => {
                return Err(QueueError::Io {
                    context: format!("failed to probe slot file `{}`", path.display()),
                    source,
                });
            }
        }
    }

    Ok((held, busy_indices))
}

fn poll_sleep_duration(base: Duration, jitter_max: Duration) -> Duration {
    if jitter_max.is_zero() {
        return base;
    }
    let max_ms = u64::try_from(jitter_max.as_millis()).unwrap_or(u64::MAX);
    if max_ms == 0 {
        return base;
    }
    let mut rand_bytes = [0u8; 8];
    let jitter_ms = if getrandom::fill(&mut rand_bytes).is_ok() {
        u64::from_le_bytes(rand_bytes) % (max_ms.saturating_add(1))
    } else {
        0
    };
    base.saturating_add(Duration::from_millis(jitter_ms))
}

/// Sleeps for up to `duration` (bounded by `deadline`), waking in small slices so
/// cancellation is detected quickly. Returns `true` if cancelled.
fn sleep_until_cancel_or_deadline<Cancel>(
    duration: Duration,
    deadline: Instant,
    is_cancelled: &mut Cancel,
) -> bool
where
    Cancel: FnMut() -> bool,
{
    let target = (Instant::now() + duration).min(deadline);
    loop {
        if is_cancelled() {
            return true;
        }
        let now = Instant::now();
        if now >= target {
            return false;
        }
        let remaining = target.saturating_duration_since(now);
        thread::sleep(remaining.min(MAX_CANCEL_SLEEP_SLICE));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use tempfile::TempDir;

    fn fast_request(
        state_dir: PathBuf,
        max_slots: usize,
        timeout: Duration,
        id: &str,
    ) -> QueueRequest {
        QueueRequest {
            state_dir,
            max_slots,
            queue_timeout: timeout,
            run_id: id.to_owned(),
            label: id.to_owned(),
            cwd: PathBuf::from("/tmp"),
            poll_interval: Duration::from_millis(15),
            poll_jitter_max: Duration::from_millis(5),
            admission_poll_interval: Duration::from_millis(2),
            initial_run_record: None,
        }
    }

    fn finish_lease(lease: SlotLease) {
        transition_phase(lease.run_dir(), RunPhase::Running, RunPhase::Finished).unwrap();
        drop(lease);
    }

    fn wait_for_condition(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        pred()
    }

    #[test]
    fn corrupt_and_missing_counter_with_live_tickets_500_and_501_issues_502() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Create two live (locked) tickets 500 and 501, plus a bogus non-ticket file.
        let t500 = FileLock::try_lock_exclusive_create_new(&layout.ticket_path(500)).unwrap();
        let t501 = FileLock::try_lock_exclusive_create_new(&layout.ticket_path(501)).unwrap();
        fs::write(layout.queue_dir().join("not-a-ticket.txt"), "junk").unwrap();

        // Corrupt ticket.counter.
        fs::write(layout.ticket_counter_path(), "corrupt!!!\n").unwrap();

        // Join with timeout 0: ticket 502 must be issued, counter updated to 502,
        // corrupt counter quarantined, and non-ticket file ignored (not deleted).
        let req = fast_request(state_dir.clone(), 1, Duration::ZERO, "run-502");
        let err = acquire_slot_simple(&req).unwrap_err();
        assert!(matches!(
            err,
            QueueError::QueueTimeout {
                last_position: 3,
                ..
            }
        ));
        assert_eq!(err.exit_code(), exit_code::NOT_STARTED);

        assert!(layout.root.join("ticket.counter.corrupt").exists());
        assert_eq!(
            fs::read_to_string(layout.ticket_counter_path())
                .unwrap()
                .trim(),
            "502"
        );
        assert!(layout.queue_dir().join("not-a-ticket.txt").exists());
        // Ticket 502 must have been removed on timeout.
        assert!(!layout.ticket_path(502).exists());

        // Now remove ticket.counter completely (missing) while 501 is still locked and 500 is dead;
        // next issued ticket must again be 502 (max(0, 501) + 1), dead ticket 500 is reaped,
        // and waiter 502 proceeds as soon as 501 releases.
        fs::remove_file(layout.ticket_counter_path()).unwrap();
        drop(t500);

        let req2 = fast_request(
            state_dir.clone(),
            1,
            Duration::from_secs(5),
            "run-after-501",
        );
        let handle = thread::spawn(move || acquire_slot_simple(&req2));

        assert!(
            wait_for_condition(Duration::from_secs(2), || layout.ticket_path(502).exists()),
            "expected ticket 502 to be created"
        );
        // Drop live ticket 501 (simulating dead waiter 501) so 502 reaps it and acquires slot 0.
        drop(t501);

        let lease = handle
            .join()
            .unwrap()
            .expect("waiter 502 should acquire slot");
        assert_eq!(lease.ticket, 502);
        assert_eq!(lease.slot_index, 0);
        assert!(!layout.ticket_path(500).exists());
        assert!(!layout.ticket_path(501).exists());
        assert!(!layout.ticket_path(502).exists());
        assert!(
            lease
                .warnings
                .iter()
                .any(|w| w.contains("not-a-ticket.txt")),
            "expected non-ticket file warning, got {:?}",
            lease.warnings
        );
    }

    #[test]
    fn tickets_2_and_10_order_numerically_not_lexicographically() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Hold slot 0 so neither ticket can acquire immediately.
        let slot0 = FileLock::try_lock_exclusive(&layout.slot_lock_path(0))
            .unwrap()
            .unwrap();
        // Pre-seed locked ticket 2 and ticket 10.
        let t2 = FileLock::try_lock_exclusive_create_new(&layout.ticket_path(2)).unwrap();
        let t10 = FileLock::try_lock_exclusive_create_new(&layout.ticket_path(10)).unwrap();

        // Ticket 11 sees 2 live tickets ahead -> position 3.
        let req = fast_request(state_dir.clone(), 1, Duration::ZERO, "run-11");
        let err = acquire_slot_simple(&req).unwrap_err();
        assert!(matches!(
            err,
            QueueError::QueueTimeout {
                last_position: 3,
                ..
            }
        ));

        // Verify ticket 2 is strictly ahead of ticket 10:
        // If we remove ticket 10, ticket 2 is still ahead (position 2 for next).
        drop(t10);
        let req2 = fast_request(state_dir.clone(), 1, Duration::ZERO, "run-12");
        let err2 = acquire_slot_simple(&req2).unwrap_err();
        assert!(matches!(
            err2,
            QueueError::QueueTimeout {
                last_position: 2,
                ..
            }
        ));
        // Dead ticket 10 was reaped!
        assert!(!layout.ticket_path(10).exists());
        // Live ticket 2 is still present!
        assert!(layout.ticket_path(2).exists());

        drop(t2);
        drop(slot0);
    }

    #[test]
    fn timeout_zero_short_timeout_cancellation_and_capacity_decisions() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Hold the only slot.
        let holder = acquire_slot_simple(&fast_request(
            state_dir.clone(),
            1,
            Duration::ZERO,
            "holder",
        ))
        .unwrap();
        assert_eq!(holder.slot_index, 0);

        // 1. Timeout 0 fails immediately with QueueTimeout (exit 75) and removes ticket
        // without sleeping for poll_interval.
        let mut req_zero = fast_request(state_dir.clone(), 1, Duration::ZERO, "zero");
        req_zero.poll_interval = Duration::from_secs(10);
        let t0 = Instant::now();
        let err0 = acquire_slot_simple(&req_zero).unwrap_err();
        assert_eq!(err0.run_reason(), RunReason::QueueTimeout);
        assert_eq!(err0.exit_code(), exit_code::NOT_STARTED);
        assert!(t0.elapsed() < Duration::from_secs(5));
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);

        // 2. Short timeout waits briefly then returns QueueTimeout and removes ticket.
        let t1 = Instant::now();
        let err1 = acquire_slot_simple(&fast_request(
            state_dir.clone(),
            1,
            Duration::from_millis(80),
            "short",
        ))
        .unwrap_err();
        assert_eq!(err1.run_reason(), RunReason::QueueTimeout);
        assert_eq!(err1.exit_code(), exit_code::NOT_STARTED);
        assert!(t1.elapsed() >= Duration::from_millis(70));
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);

        // 3. Cancellation while queued removes ticket without acquiring a slot.
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel_flag = Arc::clone(&cancelled);
        let req_cancel = fast_request(state_dir.clone(), 1, Duration::from_secs(10), "cancel");
        let cancel_thread = thread::spawn(move || {
            acquire_slot(
                &req_cancel,
                || cancel_flag.load(Ordering::Acquire),
                || CapacityDecision::Go,
                |_| {},
            )
        });

        assert!(
            wait_for_condition(Duration::from_secs(2), || {
                fs::read_dir(layout.queue_dir()).unwrap().count() == 1
            }),
            "cancelled waiter should create its ticket"
        );
        cancelled.store(true, Ordering::Release);
        let cancel_err = cancel_thread.join().unwrap().unwrap_err();
        assert!(matches!(cancel_err, QueueError::Cancelled));
        assert_eq!(cancel_err.run_reason(), RunReason::Cancelled);
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);

        // Release holder so capacity decisions run at head of queue.
        finish_lease(holder);

        // 4. DiskFloor fails immediately with exit 122.
        let disk_err = acquire_slot(
            &fast_request(state_dir.clone(), 1, Duration::from_secs(5), "disk"),
            || false,
            || CapacityDecision::DiskFloor("below 10GiB".to_owned()),
            |_| {},
        )
        .unwrap_err();
        assert_eq!(disk_err.run_reason(), RunReason::DiskFloor);
        assert_eq!(disk_err.exit_code(), exit_code::DISK_FLOOR);
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);

        // Allow time for ticket I/O, then expire during the first observed HOLD.
        let mut hold = fast_request(state_dir, 1, Duration::from_secs(1), "hold");
        hold.poll_interval = hold.queue_timeout;
        let mut observed_hold = false;
        let hold_err = acquire_slot(
            &hold,
            || false,
            || CapacityDecision::Hold("memory pressure critical".to_owned()),
            |update| {
                observed_hold = matches!(update.reason, QueueWaitReason::CapacityHold { .. });
            },
        )
        .unwrap_err();
        assert!(observed_hold, "expected a capacity reading before expiry");
        assert_eq!(hold_err.run_reason(), RunReason::CapacityHold);
        assert_eq!(hold_err.exit_code(), exit_code::NOT_STARTED);
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);
    }

    #[test]
    fn r1_live_run_limits_new_waiters_with_larger_configurations() {
        use crate::live_runs::StateLiveRuns;
        use runleash_core::traits::SlotProbe;

        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state");
        let first = fast_request(state.clone(), 1, Duration::ZERO, "first");
        let _lease = acquire_slot_simple(&first).unwrap();
        let probe = StateLiveRuns::new(state.clone());
        assert_eq!(probe.slot_counts(2).unwrap().total, 1);
        assert_eq!(probe.inspect(2).unwrap().warnings.len(), 1);

        let second = fast_request(state, 2, Duration::ZERO, "second");
        assert!(matches!(
            acquire_slot_simple(&second),
            Err(QueueError::QueueTimeout { .. })
        ));
    }

    #[test]
    fn r2_crash_during_capacity_check_is_cleaned_before_promotion() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state");
        let layout = StateLayout::new(state.clone());
        let first = fast_request(state.clone(), 2, Duration::ZERO, "first");
        let mut owner = Some(acquire_slot_simple(&first).unwrap());
        let second = fast_request(state, 2, Duration::ZERO, "second");
        let mut cleaned = false;
        let lease = acquire_slot_with_cleanup(
            &second,
            || false,
            || {
                // Lose both locks after the first stale scan, before taking slot 1.
                drop(owner.take());
                CapacityDecision::Go
            },
            |claimed| {
                assert_eq!(claimed.run_id, "first");
                assert!(!layout.runs_dir().join("second").exists());
                assert_eq!(count_held_slots(&layout).unwrap().0, 0);
                transition_phase(&claimed.run_dir, RunPhase::Reaping, RunPhase::Finished).unwrap();
                cleaned = true;
                Vec::new()
            },
            |_| {},
        )
        .unwrap();
        assert!(cleaned);
        assert_eq!(lease.slot_index, 0);
    }

    #[test]
    fn r2_free_slot_waits_for_the_previous_run_lock_and_cleanup() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state");
        let layout = StateLayout::new(state.clone());
        let first = fast_request(state, 1, Duration::ZERO, "first");
        let holder = acquire_slot_simple(&first).unwrap();

        // On process death the kernel can close the slot before the per-run lock.
        drop(holder.lock);
        assert!(wait_for_condition(Duration::from_secs(2), || {
            !is_locked_by_other(&layout.slot_lock_path(0)).unwrap()
        }));
        assert_slot_waits_for_cleanup(&layout, holder.run_lock);
    }

    #[test]
    fn r2_shared_reader_cannot_hide_an_unfinished_slot_claim() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state");
        let layout = StateLayout::new(state.clone());
        let first = fast_request(state, 1, Duration::ZERO, "first");
        let holder = acquire_slot_simple(&first).unwrap();
        let run_lock = holder.run_dir().join("run.lock");
        drop(holder);

        // A retention probe can take LOCK_SH after the owner dies. It admits a
        // second shared probe but prevents the waiter from claiming cleanup.
        let mut reader = None;
        assert!(wait_for_condition(Duration::from_secs(2), || {
            reader = FileLock::try_lock_shared(&run_lock).unwrap();
            reader.is_some() && !is_locked_by_other(&layout.slot_lock_path(0)).unwrap()
        }));
        assert!(!is_locked_by_other(&run_lock).unwrap());
        assert_slot_waits_for_cleanup(&layout, reader.unwrap());
    }

    fn assert_slot_waits_for_cleanup(layout: &StateLayout, lock: FileLock) {
        let mut owner = Some(lock);
        let mut cleaned = false;
        let second = fast_request(layout.root.clone(), 1, Duration::from_secs(5), "second");
        let lease = acquire_slot_with_cleanup(
            &second,
            || false,
            || CapacityDecision::Go,
            |claimed| {
                assert_eq!(claimed.run_id, "first");
                assert!(!layout.runs_dir().join("second").exists());
                transition_phase(&claimed.run_dir, RunPhase::Reaping, RunPhase::Finished).unwrap();
                cleaned = true;
                Vec::new()
            },
            |update| {
                assert!(matches!(update.reason, QueueWaitReason::SlotsBusy { .. }));
                assert!(!layout.runs_dir().join("second").exists());
                drop(owner.take());
            },
        )
        .unwrap();
        assert!(owner.is_none(), "waiter promoted before run.lock closed");
        assert!(cleaned);
        assert_eq!(lease.slot_index, 0);
    }

    #[test]
    fn expired_waiter_does_not_retry_capacity_after_its_last_sleep() {
        let tmp = TempDir::new().unwrap();
        let mut req = fast_request(
            tmp.path().join("state"),
            1,
            Duration::from_millis(250),
            "waiter",
        );
        req.poll_interval = Duration::from_secs(1);
        let mut attempts = 0;
        let result = acquire_slot(
            &req,
            || false,
            || {
                attempts += 1;
                if attempts == 1 {
                    CapacityDecision::Hold("busy".to_owned())
                } else {
                    CapacityDecision::Go
                }
            },
            |_| {},
        );
        assert!(matches!(
            result,
            Err(QueueError::CapacityHoldTimeout { .. })
        ));
        assert_eq!(attempts, 1);
    }

    #[test]
    fn lowering_max_slots_respects_all_currently_held_slot_files() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Suppose slot-2 is held from an earlier max_slots=3 configuration.
        let slot2 = FileLock::try_lock_exclusive(&layout.slot_lock_path(2))
            .unwrap()
            .unwrap();

        // Now max_slots is lowered to 1: held_count == 1 >= 1, so slot-0 must NOT be granted.
        let err = acquire_slot_simple(&fast_request(
            state_dir.clone(),
            1,
            Duration::ZERO,
            "lowered",
        ))
        .unwrap_err();
        assert_eq!(err.run_reason(), RunReason::QueueTimeout);

        // With max_slots = 2: held_count == 1 < 2, so slot-0 IS granted.
        let lease = acquire_slot_simple(&fast_request(
            state_dir.clone(),
            2,
            Duration::ZERO,
            "room-for-one",
        ))
        .unwrap();
        assert_eq!(lease.slot_index, 0);

        drop(lease);
        drop(slot2);
    }

    /// Child helper invoked via `current_exe() --exact queue::tests::child_helper_queue_worker`
    /// for multi-process concurrency and SIGKILL tests. Exits immediately in normal test runs.
    #[test]
    fn child_helper_queue_worker() {
        let Some(role) = std::env::var_os("RUNLEASH_QUEUE_TEST_ROLE") else {
            return;
        };
        let state_dir = PathBuf::from(std::env::var_os("RUNLEASH_QUEUE_TEST_STATE").unwrap());
        let max_slots: usize = std::env::var("RUNLEASH_QUEUE_TEST_SLOTS")
            .unwrap()
            .parse()
            .unwrap();
        let worker_id = std::env::var("RUNLEASH_QUEUE_TEST_ID").unwrap();
        let hold_ms: u64 = std::env::var("RUNLEASH_QUEUE_TEST_HOLD_MS")
            .unwrap_or_else(|_| "50".to_owned())
            .parse()
            .unwrap();

        let req = fast_request(state_dir, max_slots, Duration::from_secs(30), &worker_id);
        let lease = acquire_slot_simple(&req).expect("child worker should acquire slot");

        if role == "r1_overlap" {
            let active_dir = PathBuf::from(std::env::var_os("RUNLEASH_QUEUE_TEST_ACTIVE").unwrap());
            let results_dir =
                PathBuf::from(std::env::var_os("RUNLEASH_QUEUE_TEST_RESULTS").unwrap());
            let marker = active_dir.join(&worker_id);
            fs::write(&marker, format!("{}\n", lease.slot_index)).unwrap();

            let mut max_seen = 0usize;
            let hold_until = Instant::now() + Duration::from_millis(hold_ms);
            while Instant::now() < hold_until {
                let count = fs::read_dir(&active_dir).unwrap().count();
                max_seen = max_seen.max(count);
                thread::sleep(Duration::from_millis(5));
            }
            let count = fs::read_dir(&active_dir).unwrap().count();
            max_seen = max_seen.max(count);

            fs::write(
                results_dir.join(&worker_id),
                format!("slot={} max_seen={max_seen}\n", lease.slot_index),
            )
            .unwrap();
            fs::remove_file(&marker).unwrap();
        } else if role == "fifo_record" {
            let order_file = PathBuf::from(std::env::var_os("RUNLEASH_QUEUE_TEST_ORDER").unwrap());
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&order_file)
                .unwrap();
            writeln!(f, "{worker_id}").unwrap();
            f.sync_all().unwrap();
            thread::sleep(Duration::from_millis(hold_ms));
        }

        finish_lease(lease);
    }

    #[test]
    fn r1_eight_concurrent_processes_respect_two_slot_limit() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let active_dir = tmp.path().join("active");
        let results_dir = tmp.path().join("results");
        fs::create_dir_all(&active_dir).unwrap();
        fs::create_dir_all(&results_dir).unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut children = Vec::new();
        for i in 0..8 {
            let child = Command::new(&exe)
                .args([
                    "--exact",
                    "queue::tests::child_helper_queue_worker",
                    "--nocapture",
                ])
                .env("RUNLEASH_QUEUE_TEST_ROLE", "r1_overlap")
                .env("RUNLEASH_QUEUE_TEST_STATE", &state_dir)
                .env("RUNLEASH_QUEUE_TEST_SLOTS", "2")
                .env("RUNLEASH_QUEUE_TEST_ID", format!("w{i}"))
                .env("RUNLEASH_QUEUE_TEST_HOLD_MS", "60")
                .env("RUNLEASH_QUEUE_TEST_ACTIVE", &active_dir)
                .env("RUNLEASH_QUEUE_TEST_RESULTS", &results_dir)
                .spawn()
                .expect("spawn child worker");
            children.push(child);
        }

        let mut observer_peak = 0usize;
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let count = fs::read_dir(&active_dir).unwrap().count();
            observer_peak = observer_peak.max(count);
            assert!(
                count <= 2,
                "R1 violated: observed {count} concurrent active holders with 2 slots"
            );
            let done = fs::read_dir(&results_dir).unwrap().count();
            if done == 8 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for 8 workers (only {done} completed)"
            );
            thread::sleep(Duration::from_millis(5));
        }

        for (i, mut child) in children.into_iter().enumerate() {
            let status = child.wait().unwrap();
            assert!(status.success(), "worker w{i} failed with {status}");
        }

        // Verify every worker saw <= 2 concurrent holders and used only slot 0 or 1.
        for i in 0..8 {
            let text = fs::read_to_string(results_dir.join(format!("w{i}"))).unwrap();
            let mut parts = text.split_whitespace();
            let slot: usize = parts
                .next()
                .unwrap()
                .strip_prefix("slot=")
                .unwrap()
                .parse()
                .unwrap();
            let max_seen: usize = parts
                .next()
                .unwrap()
                .strip_prefix("max_seen=")
                .unwrap()
                .parse()
                .unwrap();
            assert!(slot < 2, "worker w{i} acquired invalid slot {slot}");
            assert!(
                max_seen <= 2,
                "R1 violated: worker w{i} saw {max_seen} concurrent holders"
            );
        }
        assert!(observer_peak <= 2);
        assert_eq!(fs::read_dir(state_dir.join("queue")).unwrap().count(), 0);
    }

    #[test]
    fn fifo_order_holds_when_middle_waiter_is_sigkilled() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let order_file = tmp.path().join("order.log");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Parent holds the single slot so spawned children queue in deterministic FIFO order.
        let parent_lease = acquire_slot_simple(&fast_request(
            state_dir.clone(),
            1,
            Duration::ZERO,
            "parent-holder",
        ))
        .unwrap();

        let exe = std::env::current_exe().unwrap();
        let spawn_waiter = |id: &str| {
            Command::new(&exe)
                .args([
                    "--exact",
                    "queue::tests::child_helper_queue_worker",
                    "--nocapture",
                ])
                .env("RUNLEASH_QUEUE_TEST_ROLE", "fifo_record")
                .env("RUNLEASH_QUEUE_TEST_STATE", &state_dir)
                .env("RUNLEASH_QUEUE_TEST_SLOTS", "1")
                .env("RUNLEASH_QUEUE_TEST_ID", id)
                .env("RUNLEASH_QUEUE_TEST_HOLD_MS", "40")
                .env("RUNLEASH_QUEUE_TEST_ORDER", &order_file)
                .spawn()
                .expect("spawn fifo waiter")
        };

        let mut child_a = spawn_waiter("A");
        assert!(
            wait_for_condition(Duration::from_secs(5), || {
                is_locked_by_other(&layout.ticket_path(2)).unwrap_or(false)
            }),
            "child A should lock ticket 2"
        );

        let mut child_b = spawn_waiter("B");
        assert!(
            wait_for_condition(Duration::from_secs(5), || {
                is_locked_by_other(&layout.ticket_path(3)).unwrap_or(false)
            }),
            "child B should lock ticket 3"
        );

        let mut child_c = spawn_waiter("C");
        assert!(
            wait_for_condition(Duration::from_secs(5), || {
                is_locked_by_other(&layout.ticket_path(4)).unwrap_or(false)
            }),
            "child C should lock ticket 4"
        );

        // Kill middle waiter B with SIGKILL; kernel releases ticket 3's flock immediately.
        child_b.kill().expect("SIGKILL child B");
        let _ = child_b.wait().expect("reap child B");
        assert!(
            layout.ticket_path(3).exists(),
            "dead ticket 3 should remain on disk until reaped by queue"
        );
        assert!(!is_locked_by_other(&layout.ticket_path(3)).unwrap());

        // Release parent's slot: A must run first, then C must reap dead ticket 3 and run second.
        finish_lease(parent_lease);

        let status_a = child_a.wait().unwrap();
        let status_c = child_c.wait().unwrap();
        assert!(status_a.success(), "child A failed: {status_a}");
        assert!(status_c.success(), "child C failed: {status_c}");

        let order = fs::read_to_string(&order_file).unwrap();
        let lines: Vec<&str> = order.lines().collect();
        assert_eq!(lines, vec!["A", "C"]);
        assert!(
            !layout.ticket_path(3).exists(),
            "dead ticket 3 must be cleaned up"
        );
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);
    }

    #[test]
    fn capacity_hold_preserved_when_admission_lock_contended_at_deadline() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        let saw_hold = Arc::new(AtomicBool::new(false));
        let saw_hold_cb = Arc::clone(&saw_hold);

        let mut req = fast_request(
            state_dir.clone(),
            1,
            Duration::from_millis(400),
            "hold-contended",
        );
        req.poll_interval = Duration::from_millis(30);
        req.poll_jitter_max = Duration::ZERO;

        let handle = thread::spawn(move || {
            acquire_slot(
                &req,
                || false,
                || CapacityDecision::Hold("memory pressure critical".to_owned()),
                |update| {
                    if matches!(update.reason, QueueWaitReason::CapacityHold { .. }) {
                        saw_hold_cb.store(true, Ordering::Release);
                    }
                },
            )
        });

        assert!(
            wait_for_condition(Duration::from_secs(5), || {
                saw_hold.load(Ordering::Acquire)
            }),
            "waiter did not report initial CapacityHold wait"
        );

        // Hold admission.lock past the waiter's deadline so the poll loop hits
        // admission.lock timeout rather than running try_promote_at_head again.
        let mut held_admission = None;
        assert!(
            wait_for_condition(Duration::from_secs(5), || {
                if let Ok(Some(lock)) = FileLock::try_lock_exclusive(&layout.admission_lock_path())
                {
                    held_admission = Some(lock);
                    true
                } else {
                    false
                }
            }),
            "main thread should acquire admission.lock while waiter is sleeping"
        );

        let err = handle.join().unwrap().unwrap_err();
        drop(held_admission);

        assert!(
            matches!(
                &err,
                QueueError::CapacityHoldTimeout { message, .. }
                    if message == "memory pressure critical"
            ),
            "expected CapacityHoldTimeout preserving message, got {err:?}"
        );
        assert_eq!(err.run_reason(), RunReason::CapacityHold);
        assert_eq!(err.exit_code(), exit_code::NOT_STARTED);
        assert_eq!(fs::read_dir(layout.queue_dir()).unwrap().count(), 0);
    }

    #[test]
    fn acquire_slot_rejects_trailing_slash_symlink_state_dir() {
        let tmp = TempDir::new().unwrap();
        let target = tmp.path().join("real-state");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("symlink-state");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let trailing_slash_link = PathBuf::from(format!("{}/", link.display()));
        let req = fast_request(trailing_slash_link, 1, Duration::ZERO, "symlink-test");
        let err = acquire_slot_simple(&req).unwrap_err();
        assert!(
            matches!(
                err,
                QueueError::Io { ref source, .. } if source.kind() == io::ErrorKind::InvalidInput
            ),
            "expected Io(InvalidInput) for trailing-slash symlink state_dir, got {err:?}"
        );
    }

    #[test]
    fn head_waiter_claims_stale_run_releases_admission_lock_and_ignores_finished_without_receipt() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // 1. Stale run: phase.running + unlocked run.lock -> MUST be claimed & cleaned.
        let stale_dir = layout.try_run_dir("01STALE").unwrap();
        fs::create_dir(&stale_dir).unwrap();
        crate::state::write_initial_phase(&stale_dir).unwrap();
        fs::write(stale_dir.join("run.lock"), b"").unwrap();

        // 2. Finished run WITHOUT receipt.json -> NOT stale, MUST NOT be claimed or given a receipt!
        let missing_rec_dir = layout.try_run_dir("02FINISHED_NO_RECEIPT").unwrap();
        fs::create_dir(&missing_rec_dir).unwrap();
        fs::write(missing_rec_dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        fs::write(missing_rec_dir.join("run.lock"), b"").unwrap();

        // 3. Corrupt phase-less run directory (free run.lock) + stray file in runs/ -> quarantined to .corrupt.
        let corrupt_dir = layout.try_run_dir("03CORRUPT_NOPHASE").unwrap();
        fs::create_dir(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("run.lock"), b"").unwrap();
        let stray_file = layout.runs_dir().join("stray.txt");
        fs::write(&stray_file, b"junk").unwrap();

        let mut cleaned_ids = Vec::new();
        let mut admission_was_free_during_clean = false;
        let mut run_lock_was_held_during_clean = false;
        let mut phase_was_reaping_during_clean = false;

        let req = fast_request(state_dir.clone(), 1, Duration::from_secs(2), "head-cleaner");
        let lease = acquire_slot_with_cleanup(
            &req,
            || false,
            || CapacityDecision::Go,
            |claimed| {
                cleaned_ids.push(claimed.run_id.clone());
                // CRITICAL (section 5.3): `admission.lock` MUST be released before slow cleanup!
                // Poll briefly so any concurrent test thread's fork..execve O_CLOEXEC window
                // closes before concluding `admission.lock` is still held by this thread.
                admission_was_free_during_clean =
                    wait_for_condition(Duration::from_millis(500), || {
                        FileLock::try_lock_exclusive(&layout.admission_lock_path())
                            .unwrap()
                            .is_some()
                    });
                // `run.lock` MUST be held by `claimed.run_lock`!
                run_lock_was_held_during_clean =
                    is_locked_by_other(&claimed.run_dir.join("run.lock")).unwrap();
                // Phase MUST already be transitioned to `reaping` under `admission.lock`!
                phase_was_reaping_during_clean =
                    read_phase_in_dir(&claimed.run_dir).unwrap() == Some(RunPhase::Reaping);
                transition_phase(&claimed.run_dir, RunPhase::Reaping, RunPhase::Finished).unwrap();
                Vec::new()
            },
            |_| {},
        )
        .expect("head waiter should clean stale run and acquire slot");

        assert_eq!(cleaned_ids, vec!["01STALE".to_owned()]);
        assert!(
            admission_was_free_during_clean,
            "admission.lock must be free while slow stale cleanup runs"
        );
        assert!(
            run_lock_was_held_during_clean,
            "claimed stale run.lock must stay held during cleanup"
        );
        assert!(
            phase_was_reaping_during_clean,
            "claimed stale run phase must be reaping before admission.lock is released"
        );

        // Finished run without receipt was untouched and still has no receipt.
        assert!(!missing_rec_dir.join("receipt.json").exists());
        assert_eq!(
            read_phase_in_dir(&missing_rec_dir).unwrap(),
            Some(RunPhase::Finished)
        );

        // Corrupt phase-less directory and stray file were quarantined to `.corrupt` without blocking queue.
        assert!(!corrupt_dir.exists());
        assert!(layout.runs_dir().join("03CORRUPT_NOPHASE.corrupt").exists());
        assert!(!stray_file.exists());
        assert!(layout.runs_dir().join("stray.txt.corrupt").exists());
        assert!(
            lease.warnings.iter().any(|w| w.contains(".corrupt")),
            "expected quarantine warnings, got {:?}",
            lease.warnings
        );
    }

    #[test]
    fn slot_lease_initializes_locked_run_dir_under_admission_lock() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        let mut req1 = fast_request(state_dir.clone(), 2, Duration::from_secs(2), "01RUNA");
        req1.initial_run_record = Some(PersistedRunRecord {
            base: RunRecord::new(
                "01RUNA".to_owned(),
                "alpha".to_owned(),
                Path::new("/tmp"),
                None,
            ),
            runleash_version: "0.1.0".to_owned(),
            command: vec!["cargo".to_owned(), "test".to_owned()],
            supervisor_pid: i32::try_from(std::process::id()).unwrap_or(0),
            guardian_pid: None,
            tmp_file_id: None,
            tmp_in_memory: false,
            output_pipes: Vec::new(),
            grace_interrupt_ms: 2_000,
            grace_terminate_ms: 3_000,
            grace_kill_ms: 5_000,
            limits: None,
            queue_ms: 0,
            leader: None,
            tracked: Vec::new(),
            memory: None,
            disk_min_free_bytes: None,
            log_path: None,
            log_path_b64: None,
            log_bytes: 0,
            log_truncated: false,
            warnings: Vec::new(),
        });

        let lease1 = acquire_slot_simple(&req1).expect("first run acquires slot 0");
        assert_eq!(lease1.slot_index, 0);
        assert_eq!(lease1.run_dir(), layout.runs_dir().join("01RUNA").as_path());
        assert!(
            is_locked_by_other(&lease1.run_dir().join("run.lock")).unwrap(),
            "SlotLease must hold an exclusive lock on run.lock as soon as admission.lock is released"
        );
        assert_eq!(
            read_phase_in_dir(lease1.run_dir()).unwrap(),
            Some(RunPhase::Running),
            "phase.running must be written before admission.lock is released"
        );
        let persisted = PersistedRunRecord::read_from_dir(lease1.run_dir())
            .expect("initial run.json must be written before admission.lock is released");
        assert_eq!(persisted.base.slot, Some(0));
        assert_eq!(persisted.base.slot_count, Some(2));
        assert_eq!(persisted.command, vec!["cargo", "test"]);

        // A second concurrent run entering claim_next_stale_run under admission.lock while
        // lease1 is held must NOT claim lease1 as stale or quarantine it as `.corrupt`.
        let mut cleaned_ids = Vec::new();
        let req2 = fast_request(state_dir.clone(), 2, Duration::from_secs(2), "02RUNB");
        let lease2 = acquire_slot_with_cleanup(
            &req2,
            || false,
            || CapacityDecision::Go,
            |claimed| {
                cleaned_ids.push(claimed.run_id);
                Vec::new()
            },
            |_| {},
        )
        .expect("second run acquires slot 1");

        assert!(
            cleaned_ids.is_empty(),
            "live starting run must not be claimed as stale"
        );
        assert!(
            !layout.runs_dir().join("01RUNA.corrupt").exists(),
            "live starting run must never be quarantined as .corrupt"
        );
        assert!(lease1.run_dir().exists());
        assert_eq!(lease2.slot_index, 1);
        assert_eq!(
            read_phase_in_dir(lease2.run_dir()).unwrap(),
            Some(RunPhase::Running)
        );
        assert!(is_locked_by_other(&lease2.run_dir().join("run.lock")).unwrap());

        drop(lease2);
        drop(lease1);
    }
}
