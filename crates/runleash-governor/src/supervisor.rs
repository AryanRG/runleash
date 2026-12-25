//! Supervisor lifecycle orchestrating signal setup, FIFO slot queue, private temp
//! directory, guardian startup, workload spawn, adaptive sampling, graceful-to-hard reap,
//! output relays, disk-full-safe receipts, and clean slot release (sections 3.3, 4.5, 4.6,
//! 5.2, 5.4, and 5.5).

use core::fmt;
use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use runleash_core::capacity::{
    CheckFor, CheckPolicy, Readings, decide_capacity, resolve_max_agents, scope_pressure_level,
    smallest_scope_total,
};
use runleash_core::config::{Config, OnLogCap, OutputMode};
#[cfg(target_os = "linux")]
use runleash_core::limits::{FastEstimateContext, may_skip_full_reading};
use runleash_core::limits::{
    FullMemoryReading, LimitReason, ProbeFailures, RunPolicy, RunState, TreeSample, decide_limits,
    next_sample_interval,
};
use runleash_core::reap::{
    LINGERING_WAIT, ReapAction, ReapStage, ReapState, next_reap_step, plan_signal_targets,
};
use runleash_core::reason::{
    CheckReason, CheckVerdict, RunOutcome, RunReason, RunWarning, exit_code,
};
use runleash_core::schema::RUN_SCHEMA_V1;
use runleash_core::schema::run::{
    DiskReceipt, LogReceipt, MemoryReceipt, ProcessMemoryEntry, ReapProcessEntry, ReapReceipt,
    RunLimitsDoc, RunReceipt, WorkloadExit,
};
use runleash_core::traits::{
    MemoryProbe, PipeId, PressureLevel, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable,
    Signal, SlotCounts, SystemProbe,
};
use runleash_core::tree::{TrackedTree, TreeScanOptions, TreeUpdate};
use runleash_core::units::{format_duration, format_size};
use runleash_sys::unix::flock::FileLock;
use runleash_sys::unix::safe_fs::UnixSafeFs;
use runleash_sys::unix::signals::{SignalPipe, SignalPipeHandle};
use runleash_sys::unix::spawn::{
    ChildWaitStatus, SpawnError, WorkloadSpawnConfig, boot_id, cloexec_pipe, dup_cloexec,
    is_stdin_tty, pipe_id_for_fd, poll_readable, poll_writable, read_fd, reap_child_pid,
    set_child_subreaper, set_nonblocking, sigkill_direct_child, spawn_guardian_process,
    spawn_workload_in_session, try_wait_child_nowait, wait_child_nowait, write_fd,
};

use crate::environment::{WorkloadEnvInput, available_cpus, build_workload_env};
use crate::guardian::{ControlFrame, PersistedRunRecord, dispatch_signal_targets};
use crate::nested::REEXEC_ENV_VAR;
use crate::queue::{
    CapacityDecision, QueueError, QueueRequest, QueueWaitReason, SlotLease,
    acquire_slot_with_cleanup,
};
use crate::receipt::{
    ReceiptWriteOutcome, build_not_started_receipt, create_reserve, encode_json_path,
    format_stderr_fallback_receipt, format_utc_rfc3339, generate_run_id, normalize_memory_receipt,
    push_warning_unique, remove_reserve, validate_receipt_copy_path, write_receipt_no_replace,
};
use crate::relay::{POST_REAP_DRAIN_LIMIT, RelayConfig, RelayHandle, write_stderr_line};
use crate::state::{
    RunPhase, RunRecord, StateLayout, cleanup_claimed_stale_run, encode_path, remove_run_dir_safe,
    run_retention_if_due, transition_phase,
};
use crate::tmpdir::{
    TmpDirError, create_run_tmp_dir, is_write_blocked_error, probe_tmp_root_for_disk,
    remove_run_tmp_dir, validate_configured_tmp_root,
};

/// Timeout waiting for the guardian's 1-byte readiness signal (section 4.6: 5 s).
const GUARDIAN_READY_TIMEOUT: Duration = Duration::from_secs(5);

/// Stall duration on the guardian control pipe before emitting `GUARDIAN_STALLED` (section 4.6: 5 s).
const DEFAULT_GUARDIAN_STALL_THRESHOLD: Duration = Duration::from_secs(5);

/// Maximum time the supervisor waits for the guardian to flush `DONE` and exit cleanly
/// before sending `SIGKILL` to the uncollected guardian child (section 4.6: 5 s).
const DEFAULT_GUARDIAN_SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Interval between Rule 4 `RUNLEASH_RUN_ID` marker scans (section 4.5: 1 s).
const MARKER_SCAN_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum interval between periodic `memory` snapshots persisted to `run.json` (section 3.3.9).
const RUN_JSON_MEMORY_PERSIST_INTERVAL: Duration = Duration::from_secs(1);

/// Maximum bounded extra reap passes when post-reap Rule 4 scan discovers newly visible escapees.
const MAX_EXTRA_ESCAPEE_PASSES: usize = 4;

/// Minimum interval between repeated queue waiting progress lines (section 3.3.3: 60 s).
const WAIT_NOTICE_INTERVAL: Duration = Duration::from_secs(60);

/// Number of top processes recorded in `memory.top_at_peak`.
const TOP_AT_PEAK_COUNT: usize = 5;

/// Fallback RAM size if system memory scopes are unavailable.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Inputs required to execute a governed `runleash run` invocation.
#[derive(Clone, Debug)]
pub struct SupervisorRequest {
    pub state_dir: PathBuf,
    pub cwd: PathBuf,
    pub program: OsString,
    pub args: Vec<OsString>,
    /// Display command recorded in the receipt (truncated to program name if `!record_args`).
    pub display_command: Vec<String>,
    pub label: String,
    pub config: Config,
    pub keep_tmp: bool,
    pub json_output: bool,
    pub quiet: bool,
    pub receipt_copy_path: Option<PathBuf>,
    pub runleash_version: String,
}

/// Completed outcome returned to the CLI command handler for rendering and exit.
#[derive(Clone, Debug)]
pub struct SupervisorResult {
    pub receipt: RunReceipt,
    pub exit_code: i32,
    pub receipt_path: Option<PathBuf>,
}

/// Error classifying pre-queue usage/config failures vs internal failures.
#[derive(Debug)]
pub enum SupervisorError {
    Usage(String),
    Internal(String),
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) | Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for SupervisorError {}

/// Events delivered asynchronously to the supervisor main loop.
#[derive(Clone, Copy, Debug)]
enum SupervisorEvent {
    CancelSignal(i32),
    LeaderExited(ChildWaitStatus, Instant),
    WatchFailed,
    GuardianExited,
    GuardianStalled,
    GuardianLost,
    LogCapReached,
}

/// Keep the child's zombie reserved through reap. A failed wait or thread spawn must
/// wake the supervisor even if sampling and workload timeouts are disabled.
fn watch_child(
    pid: i32,
    name: &str,
    events: &mpsc::Sender<SupervisorEvent>,
    on_exit: fn(ChildWaitStatus) -> SupervisorEvent,
) -> Option<JoinHandle<()>> {
    let tx = events.clone();
    let builder = thread::Builder::new().name(name.to_owned());
    let watcher = builder.spawn(move || {
        let event = match wait_child_nowait(pid) {
            Ok(status) => on_exit(status),
            Err(_) => SupervisorEvent::WatchFailed,
        };
        let _ = tx.send(event);
    });
    match watcher {
        Ok(handle) => Some(handle),
        Err(_) => {
            let _ = events.send(SupervisorEvent::WatchFailed);
            None
        }
    }
}

/// Shared state for the non-blocking guardian control pipe writer thread (section 4.6).
#[derive(Debug)]
struct ControlWriterShared {
    queue: VecDeque<String>,
    pending_procs: HashSet<ProcId>,
    closing_done: bool,
    closed: bool,
}

impl ControlWriterShared {
    fn queue_pending(&mut self) {
        self.queue.extend(
            self.pending_procs
                .drain()
                .map(|id| ControlFrame::Proc(id).encode()),
        );
    }
}

#[derive(Debug)]
struct GuardianWriterHandle {
    shared: Arc<(Mutex<ControlWriterShared>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl GuardianWriterHandle {
    fn spawn(
        ctrl_write: OwnedFd,
        event_tx: mpsc::Sender<SupervisorEvent>,
        stall_threshold: Duration,
        initial_leader: Option<ProcId>,
    ) -> io::Result<Self> {
        let mut initial_queue = VecDeque::new();
        if let Some(leader) = initial_leader {
            initial_queue.push_back(ControlFrame::LeaderIdentity(leader).encode());
        }
        let shared = Arc::new((
            Mutex::new(ControlWriterShared {
                queue: initial_queue,
                pending_procs: HashSet::new(),
                closing_done: false,
                closed: false,
            }),
            Condvar::new(),
        ));
        let shared_bg = Arc::clone(&shared);
        let thread = thread::Builder::new()
            .name("runleash-guardian-io".to_owned())
            .spawn(move || {
                control_writer_loop(ctrl_write, shared_bg, event_tx, stall_threshold);
            })?;
        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// Keep both processes' identity sets in sync as workers come and go.
    fn send_procs(&self, update: &TreeUpdate) {
        let (lock, cv) = &*self.shared;
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if guard.closing_done || guard.closed {
            return;
        }
        // Coalesce unsent additions and retirements while the guardian stalls.
        // Already queued PROC frames must be followed by their exact RETIRED frame.
        for &id in &update.retired {
            if id.start.is_some() && !guard.pending_procs.remove(&id) {
                guard.queue.push_back(ControlFrame::Retired(id).encode());
            }
        }
        for &id in &update.newly_tracked {
            if id.start.is_some() {
                guard.pending_procs.insert(id);
            }
        }
        cv.notify_one();
    }

    #[cfg(feature = "test-hooks")]
    fn enqueue_noop_burst(&self, count: usize) {
        let (lock, cv) = &*self.shared;
        let Ok(mut guard) = lock.lock() else {
            return;
        };
        if guard.closing_done || guard.closed {
            return;
        }
        // 120-byte benign frame (< 128-byte max, ignored by guardian parser) to reliably
        // fill the kernel pipe buffer (64 KiB on Linux, 16 KiB on macOS) when guardian is
        // SIGSTOPped in the GUARDIAN_STALLED backpressure test.
        let pad = "x".repeat(114);
        let frame = format!("NOOP {pad}\n");
        for _ in 0..count {
            guard.queue.push_back(frame.clone());
        }
        cv.notify_one();
    }

    /// Queues `DONE\n`, waits up to `timeout` for the queue to drain, and closes the pipe.
    fn finish_with_done(mut self, timeout: Duration) {
        let (lock, cv) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            if !guard.closed {
                guard.queue_pending();
                guard.queue.push_back(ControlFrame::Done.encode());
                guard.closing_done = true;
                cv.notify_one();
                let deadline = Instant::now() + timeout;
                while !guard.closed {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let rem = deadline.saturating_duration_since(now);
                    match cv.wait_timeout(guard, rem) {
                        Ok((g, _)) => guard = g,
                        Err(poisoned) => guard = poisoned.into_inner().0,
                    }
                }
            }
        }
        if let Some(handle) = self.thread.take() {
            // The writer loop respects its own 5s DONE deadline and exits promptly.
            let _ = handle.join();
        }
    }
}

fn control_writer_loop(
    ctrl_write: OwnedFd,
    shared: Arc<(Mutex<ControlWriterShared>, Condvar)>,
    event_tx: mpsc::Sender<SupervisorEvent>,
    stall_threshold: Duration,
) {
    let (lock, cv) = &*shared;
    let mut stalled_since: Option<Instant> = None;
    let mut stall_warned = false;
    let mut done_deadline: Option<Instant> = None;

    loop {
        let (front_frame, is_closing) = {
            let Ok(mut guard) = lock.lock() else {
                break;
            };
            while guard.queue.is_empty() && guard.pending_procs.is_empty() && !guard.closing_done {
                match cv.wait_timeout(guard, Duration::from_millis(200)) {
                    Ok((g, _)) => guard = g,
                    Err(poisoned) => guard = poisoned.into_inner().0,
                }
            }
            if guard.queue.is_empty() {
                if guard.closing_done {
                    guard.closed = true;
                    cv.notify_all();
                    return;
                }
                guard.queue_pending();
            }
            (guard.queue.front().cloned(), guard.closing_done)
        };

        if is_closing && done_deadline.is_none() {
            done_deadline = Some(Instant::now() + guardian_shutdown_wait());
        }
        if let Some(dl) = done_deadline {
            if Instant::now() >= dl {
                break;
            }
        }

        let Some(frame) = front_frame else {
            continue;
        };

        // Single atomic write (<= 128 bytes < PIPE_BUF).
        match write_fd(ctrl_write.as_fd(), frame.as_bytes()) {
            Ok(_) => {
                stalled_since = None;
                if let Ok(mut guard) = lock.lock() {
                    let _ = guard.queue.pop_front();
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                // CRITICAL (section 4.6): NEVER close the guardian pipe on EAGAIN!
                let now = Instant::now();
                let start = *stalled_since.get_or_insert(now);
                if !stall_warned && now.saturating_duration_since(start) >= stall_threshold {
                    stall_warned = true;
                    let _ = event_tx.send(SupervisorEvent::GuardianStalled);
                }

                // Wait for POLLOUT (or POLLERR/POLLHUP indicating dead reader).
                let poll_ms = match done_deadline {
                    Some(dl) => {
                        let rem = dl.saturating_duration_since(Instant::now()).as_millis();
                        if rem == 0 {
                            break;
                        }
                        i32::try_from(rem).unwrap_or(100).clamp(1, 100)
                    }
                    None => 100,
                };
                match poll_writable(ctrl_write.as_fd(), poll_ms) {
                    Ok(status) if status.err || status.hup => {
                        let _ = event_tx.send(SupervisorEvent::GuardianLost);
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        let _ = event_tx.send(SupervisorEvent::GuardianLost);
                        break;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                let _ = event_tx.send(SupervisorEvent::GuardianLost);
                break;
            }
            Err(_) => {
                let _ = event_tx.send(SupervisorEvent::GuardianLost);
                break;
            }
        }
    }

    drop(ctrl_write);
    if let Ok(mut guard) = lock.lock() {
        guard.closed = true;
        cv.notify_all();
    }
}

/// Runs the complete `runleash run` supervisor lifecycle (section 3.3.2).
pub fn run_supervisor(req: SupervisorRequest) -> Result<SupervisorResult, SupervisorError> {
    #[cfg(target_os = "linux")]
    let table = runleash_sys::linux::process::LinuxProcessTable;
    #[cfg(target_os = "linux")]
    let control = runleash_sys::linux::process::LinuxProcessControl;
    #[cfg(target_os = "linux")]
    let memory_probe = runleash_sys::linux::memory::LinuxMemoryProbe;
    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;

    #[cfg(target_os = "macos")]
    let table = runleash_sys::macos::process::MacOsProcessTable;
    #[cfg(target_os = "macos")]
    let control = runleash_sys::macos::process::MacOsProcessControl;
    #[cfg(target_os = "macos")]
    let memory_probe = runleash_sys::macos::memory::MacOsMemoryProbe;
    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;

    run_supervisor_with_probes(req, &table, &control, &memory_probe, &system)
}

#[allow(clippy::too_many_lines)]
fn run_supervisor_with_probes(
    mut req: SupervisorRequest,
    table: &dyn ProcessTable,
    control: &dyn ProcessControl,
    memory_probe: &dyn MemoryProbe,
    system: &dyn SystemProbe,
) -> Result<SupervisorResult, SupervisorError> {
    // Step 1: Pre-queue validations (exit 2 without queueing).
    if let Some(copy_path) = &mut req.receipt_copy_path {
        // Resolve once against the invocation directory, even when --cwd differs.
        *copy_path = std::path::absolute(copy_path.as_path()).map_err(|err| {
            SupervisorError::Usage(format!("cannot resolve --receipt path: {err}"))
        })?;
        validate_receipt_copy_path(copy_path).map_err(SupervisorError::Usage)?;
    }
    if let Err(err) = validate_configured_tmp_root(&req.config.run.tmp_root) {
        return match err {
            TmpDirError::Config(msg) => Err(SupervisorError::Usage(msg)),
            TmpDirError::Io { path, source } => {
                Err(SupervisorError::Internal(format_write_blocked_message(
                    &format!("failed to access temp root `{}`", path.display()),
                    &path,
                    &source,
                )))
            }
        };
    }

    // Step 2: Install supervisor self-pipe signal handlers BEFORE joining the queue (section 5.4).
    let mut signal_pipe = SignalPipe::install().map_err(|err| {
        SupervisorError::Internal(format!("failed to install signal handlers: {err}"))
    })?;

    // Best-effort Linux child subreaper before starting any child (section 4.4).
    let _ = set_child_subreaper();

    let supervisor_pid = i32::try_from(std::process::id()).unwrap_or(0);
    let preexisting_children = collect_direct_children(table, supervisor_pid);

    let run_id = generate_run_id()
        .map_err(|err| SupervisorError::Internal(format!("failed to generate run ID: {err}")))?;
    let queued_at = format_utc_rfc3339(SystemTime::now());
    let queue_start = Instant::now();

    let limits_doc = RunLimitsDoc {
        memory_bytes: req.config.run.memory_bytes,
        timeout_ms: req
            .config
            .run
            .timeout
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
        disk_floor_bytes: req.config.run.disk_floor_bytes,
        log_cap_bytes: req.config.run.log_cap_bytes,
    };

    let receipt_command = if req.config.receipts.record_args {
        req.display_command.clone()
    } else {
        req.display_command.iter().take(1).cloned().collect()
    };

    // Immediate pre-queue disk floor check (section 3.3.3 step 4: fails at once with exit 122).
    let pre_watch_paths = build_watched_disk_paths(
        &req.cwd,
        &req.state_dir,
        probe_tmp_root_for_disk(&req.config.run.tmp_root).as_deref(),
    );
    if req.config.run.disk_floor_bytes > 0 {
        if let Some((path, free)) =
            check_disk_floor_violation(system, &pre_watch_paths, req.config.run.disk_floor_bytes)
        {
            if !req.quiet && !req.json_output {
                let _ = writeln!(
                    io::stderr(),
                    "runleash: disk floor reached on `{}` ({} free, floor {})",
                    path.display(),
                    format_size(free),
                    format_size(req.config.run.disk_floor_bytes),
                );
            }
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::DiskFloor,
                exit_code::DISK_FLOOR,
                queued_at,
                0,
                limits_doc,
                Vec::new(),
            ));
        }
    }

    // Step 3: Join FIFO slot queue (section 3.3.3 step 3 creates `runs/<run_id>/`,
    // locks `run.lock`, writes initial `run.json` + `phase.running`, and removes the
    // ticket all inside the `admission.lock` critical section).
    let layout = StateLayout::new(req.state_dir.clone());
    let current_boot = boot_id().ok();
    let output_mode = if req.json_output {
        OutputMode::Log
    } else {
        req.config.run.output
    };
    let write_to_log = matches!(output_mode, OutputMode::Log | OutputMode::Both);
    let planned_log_path = layout.runs_dir().join(&run_id).join("output.log");
    let (log_path_lossy, log_path_b64) = encode_json_path(&planned_log_path);

    let mut initial_base = RunRecord::new(run_id.clone(), req.label.clone(), &req.cwd, None);
    initial_base.slot_count = Some(req.config.slots.count);
    initial_base.queued_at = Some(queued_at.clone());
    initial_base.boot_id = current_boot.clone();
    initial_base.keep_tmp = req.keep_tmp;
    initial_base.memory_cap_bytes = Some(req.config.run.memory_bytes);
    initial_base.timeout_ms = limits_doc.timeout_ms;

    let mut persisted = PersistedRunRecord {
        base: initial_base,
        runleash_version: req.runleash_version.clone(),
        command: receipt_command.clone(),
        supervisor_pid,
        guardian_pid: None,
        tmp_file_id: None,
        tmp_in_memory: false,
        output_pipes: Vec::new(),
        grace_interrupt_ms: u64::try_from(req.config.run.grace.interrupt.as_millis())
            .unwrap_or(2_000),
        grace_terminate_ms: u64::try_from(req.config.run.grace.terminate.as_millis())
            .unwrap_or(3_000),
        grace_kill_ms: u64::try_from(req.config.run.grace.kill.as_millis()).unwrap_or(5_000),
        limits: Some(limits_doc.clone()),
        queue_ms: 0,
        leader: None,
        tracked: Vec::new(),
        memory: None,
        disk_min_free_bytes: None,
        log_path: write_to_log.then(|| log_path_lossy.clone()),
        log_path_b64: if write_to_log {
            log_path_b64.clone()
        } else {
            None
        },
        log_bytes: 0,
        log_truncated: false,
        warnings: Vec::new(),
    };

    let mut queue_req = QueueRequest::new(
        req.state_dir.clone(),
        req.config.slots.count,
        req.config.run.queue_timeout,
        run_id.clone(),
        req.label.clone(),
        req.cwd.clone(),
    );
    queue_req.initial_run_record = Some(persisted.clone());

    let mut queued_cancel_sig: Option<i32> = None;
    let mut printed_wait_notice = false;
    let mut last_wait_notice: Option<Instant> = None;

    let slot_lease = match acquire_slot_with_cleanup(
        &queue_req,
        || {
            if let Some(sig) = signal_pipe.try_recv() {
                queued_cancel_sig.get_or_insert(sig);
                true
            } else {
                queued_cancel_sig.is_some()
            }
        },
        || evaluate_admission_capacity(system, &pre_watch_paths, &req.config),
        |claimed| {
            let report = cleanup_claimed_stale_run(
                claimed,
                table,
                control,
                &UnixSafeFs,
                current_boot.as_deref(),
            );
            report.warnings
        },
        |update| {
            if req.quiet || req.json_output {
                return;
            }
            let now = Instant::now();
            let should_print = last_wait_notice
                .is_none_or(|prev| now.saturating_duration_since(prev) >= WAIT_NOTICE_INTERVAL);
            if should_print {
                printed_wait_notice = true;
                last_wait_notice = Some(now);
                match &update.reason {
                    QueueWaitReason::CapacityHold { message } => {
                        let _ = writeln!(
                            io::stderr(),
                            "runleash: waiting for capacity (position {}, HOLD: {message}). Do not cancel or retry.",
                            update.position
                        );
                    }
                    QueueWaitReason::QueuedBehind { .. } | QueueWaitReason::SlotsBusy { .. } => {
                        let _ = writeln!(
                            io::stderr(),
                            "runleash: waiting for a slot ({} of {} busy, position {}). Do not cancel or retry.",
                            update.active_slots,
                            update.total_slots,
                            update.position
                        );
                    }
                }
            }
        },
    ) {
        Ok(lease) => lease,
        Err(QueueError::Cancelled) => {
            let sig = queued_cancel_sig.unwrap_or(15);
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::Cancelled,
                exit_code::from_signal(sig),
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
        Err(QueueError::DiskFloor { .. }) => {
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::DiskFloor,
                exit_code::DISK_FLOOR,
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
        Err(QueueError::QueueTimeout { .. }) => {
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::QueueTimeout,
                exit_code::NOT_STARTED,
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
        Err(QueueError::CapacityHoldTimeout { .. }) => {
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::CapacityHold,
                exit_code::NOT_STARTED,
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
        Err(QueueError::FlockUnsupported { source, .. }) => {
            let _ = writeln!(io::stderr(), "runleash: {source}");
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::Internal,
                exit_code::INTERNAL,
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
        Err(QueueError::Io { context, source }) => {
            let _ = writeln!(
                io::stderr(),
                "runleash: {}",
                format_write_blocked_message(&context, &req.state_dir, &source)
            );
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::Internal,
                exit_code::INTERNAL,
                queued_at,
                u64::try_from(queue_start.elapsed().as_millis()).unwrap_or(u64::MAX),
                limits_doc,
                Vec::new(),
            ));
        }
    };

    let queue_ms = u64::try_from(slot_lease.waited.as_millis()).unwrap_or(u64::MAX);
    let run_dir = slot_lease.run_dir.clone();
    let log_path = run_dir.join("output.log");
    persisted.base.slot = Some(slot_lease.slot_index);
    persisted.queue_ms = queue_ms;

    // Emit any non-fatal queue warnings (e.g. network FS).
    if !req.quiet && !req.json_output {
        for w in &slot_lease.warnings {
            let _ = writeln!(io::stderr(), "runleash: warning: {w}");
        }
    }

    // Section 5.4: If a signal arrived between acquiring a slot and starting the workload,
    // return without starting!
    if let Some(sig) = signal_pipe.try_recv().or(queued_cancel_sig) {
        discard_unstarted_run_dir(&layout, &run_id, slot_lease);
        return Ok(finish_not_started(
            &req,
            run_id,
            receipt_command,
            RunReason::Cancelled,
            exit_code::from_signal(sig),
            queued_at,
            queue_ms,
            limits_doc,
            Vec::new(),
        ));
    }

    // Step 4: `runs/<run_id>/`, `run.lock`, initial `run.json`, and `phase.running` were
    // already created inside `admission.lock` by `acquire_slot_with_cleanup`. Preallocate
    // the 64 KiB reserve, create the private temp dir and output pipes, then atomically
    // update `run.json` with their identities.

    // Section 5.5: Preallocate 64 KiB non-zero reserve; failure exits with 122 before starting.
    if let Err(err) = create_reserve(&run_dir) {
        discard_unstarted_run_dir(&layout, &run_id, slot_lease);
        let _ = writeln!(
            io::stderr(),
            "runleash: failed to preallocate receipt reserve (disk full?): {err}"
        );
        return Ok(finish_not_started(
            &req,
            run_id,
            receipt_command,
            RunReason::DiskFloor,
            exit_code::DISK_FLOOR,
            queued_at,
            queue_ms,
            limits_doc,
            Vec::new(),
        ));
    }

    let mut warnings: Vec<RunWarning> = Vec::new();
    let run_tmp = match create_run_tmp_dir(&req.config.run.tmp_root) {
        Ok(dir) => dir,
        Err(err) => {
            remove_reserve(&run_dir);
            discard_unstarted_run_dir(&layout, &run_id, slot_lease);
            match &err {
                TmpDirError::Io { path, source } => {
                    let _ = writeln!(
                        io::stderr(),
                        "runleash: {}",
                        format_write_blocked_message(
                            &format!(
                                "failed to create private temp directory under `{}`",
                                path.display()
                            ),
                            path,
                            source,
                        )
                    );
                }
                TmpDirError::Config(_) => {
                    let _ = writeln!(io::stderr(), "runleash: {err}");
                }
            }
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::Internal,
                exit_code::INTERNAL,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
            ));
        }
    };
    if run_tmp.in_memory {
        push_warning_unique(&mut warnings, RunWarning::TmpInMemory);
    }

    let ((stdout_read, stdout_write), (stderr_read, stderr_write)) =
        match (cloexec_pipe(), cloexec_pipe()) {
            (Ok(out_p), Ok(err_p)) => (out_p, err_p),
            (Err(err), _) | (_, Err(err)) => {
                let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
                remove_reserve(&run_dir);
                discard_unstarted_run_dir(&layout, &run_id, slot_lease);
                let _ = writeln!(
                    io::stderr(),
                    "runleash: failed to create output pipes: {err}"
                );
                return Ok(finish_not_started(
                    &req,
                    run_id,
                    receipt_command,
                    RunReason::Internal,
                    exit_code::INTERNAL,
                    queued_at,
                    queue_ms,
                    limits_doc,
                    warnings,
                ));
            }
        };

    let mut output_pipes: Vec<PipeId> = Vec::new();
    if let Ok(id) = pipe_id_for_fd(&stdout_write) {
        output_pipes.push(id);
    }
    if let Ok(id) = pipe_id_for_fd(&stderr_write) {
        output_pipes.push(id);
    }

    let (tmp_lossy, tmp_bytes) = encode_path(&run_tmp.path);
    persisted.base.tmp_dir = Some(tmp_lossy);
    persisted.base.tmp_dir_bytes = tmp_bytes;
    persisted.tmp_file_id = Some(run_tmp.id);
    persisted.tmp_in_memory = run_tmp.in_memory;
    persisted.output_pipes = output_pipes;
    persisted.warnings = warnings.clone();

    if let Err(err) = persisted.write_to_dir(&run_dir) {
        let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
        remove_reserve(&run_dir);
        discard_unstarted_run_dir(&layout, &run_id, slot_lease);
        let _ = writeln!(io::stderr(), "runleash: failed to update run record: {err}");
        return Ok(finish_not_started(
            &req,
            run_id,
            receipt_command,
            RunReason::Internal,
            exit_code::INTERNAL,
            queued_at,
            queue_ms,
            limits_doc,
            warnings,
        ));
    }

    let (log_cap_tx, log_cap_rx) = mpsc::channel::<()>();
    let prepared_relays = match RelayHandle::prepare(
        &stdout_read,
        &stderr_read,
        RelayConfig {
            log_path: &log_path,
            output_mode,
            log_cap_bytes: req.config.run.log_cap_bytes,
            on_log_cap: req.config.run.on_log_cap,
            notify_cap_hit: Some(log_cap_tx),
        },
    ) {
        Ok(relays) => relays,
        Err(err) => {
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("failed to prepare output relays: {err}"),
            ));
        }
    };

    // Step 5: Start guardian in its own session and wait up to 5s for readiness byte (R4).
    let (ctrl_read, ctrl_write) = match cloexec_pipe() {
        Ok(p) => p,
        Err(err) => {
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("failed to create guardian control pipe: {err}"),
            ));
        }
    };
    let (ready_read, ready_write) = match cloexec_pipe() {
        Ok(p) => p,
        Err(err) => {
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("failed to create guardian ready pipe: {err}"),
            ));
        }
    };

    let current_exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(err) => {
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("failed to determine current executable: {err}"),
            ));
        }
    };

    let guardian_env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != OsStr::new(REEXEC_ENV_VAR))
        .collect();
    let guardian_pid = match spawn_guardian_process(
        &current_exe,
        &run_dir,
        ctrl_read.as_fd(),
        ready_write.as_fd(),
        slot_lease.lock().as_fd(),
        slot_lease.run_lock().as_fd(),
        &guardian_env,
    ) {
        Ok(pid) => pid,
        Err(err) => {
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("failed to spawn guardian: {err}"),
            ));
        }
    };

    // CRITICAL (section 4.6): Close supervisor's copies of ctrl_read and ready_write immediately.
    drop(ctrl_read);
    drop(ready_write);

    // Wait up to 5 seconds for 1 readiness byte from guardian.
    match wait_for_guardian_ready(ready_read.as_fd(), GUARDIAN_READY_TIMEOUT, &mut signal_pipe) {
        Ok(()) => {}
        Err(GuardianReadyError::Cancelled(sig)) => {
            let _ = sigkill_direct_child(guardian_pid);
            let _ = reap_child_pid(guardian_pid, false);
            drop(ctrl_write);
            drop(ready_read);
            drop(stdout_write);
            drop(stderr_write);
            drop(stdout_read);
            drop(stderr_read);
            let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
            remove_reserve(&run_dir);
            discard_unstarted_run_dir(&layout, &run_id, slot_lease);
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::Cancelled,
                exit_code::from_signal(sig),
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
            ));
        }
        Err(GuardianReadyError::Failed(err)) => {
            let _ = sigkill_direct_child(guardian_pid);
            let _ = reap_child_pid(guardian_pid, false);
            drop(ctrl_write);
            drop(ready_read);
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("guardian failed to become ready: {err}"),
            ));
        }
    }
    drop(ready_read);

    persisted.guardian_pid = Some(guardian_pid);
    let _ = persisted.write_to_dir(&run_dir);

    #[cfg(feature = "test-hooks")]
    if let Some(pid_file) = std::env::var_os("RUNLEASH_TEST_GUARDIAN_PID_FILE") {
        let _ = fs::write(pid_file, format!("{guardian_pid}\n"));
    }

    // Check cancellation one more time right before starting the workload (section 5.4).
    if let Some(sig) = signal_pipe.try_recv() {
        let _ = write_fd(
            ctrl_write.as_fd(),
            ControlFrame::SpawnFailed.encode().as_bytes(),
        );
        drop(ctrl_write);
        wait_or_kill_guardian(guardian_pid, guardian_shutdown_wait());
        let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
        remove_reserve(&run_dir);
        discard_unstarted_run_dir(&layout, &run_id, slot_lease);
        return Ok(finish_not_started(
            &req,
            run_id,
            receipt_command,
            RunReason::Cancelled,
            exit_code::from_signal(sig),
            queued_at,
            queue_ms,
            limits_doc,
            warnings,
        ));
    }

    // Print "started after ..." notice if we printed a waiting notice earlier (section 3.3.3).
    if printed_wait_notice && !req.quiet && !req.json_output {
        let timeout_str = req
            .config
            .run
            .timeout
            .map_or_else(|| "none".to_owned(), format_duration);
        let _ = writeln!(
            io::stderr(),
            "runleash: started after {} (slot {}, cap {}, timeout {timeout_str})",
            format_duration(slot_lease.waited),
            slot_lease.slot_index,
            format_size(req.config.run.memory_bytes),
        );
    }

    // Step 6: Spawn workload in a new session (single-threaded across fork!).
    let base_env: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| k != OsStr::new(REEXEC_ENV_VAR))
        .collect();
    let workload_env = build_workload_env(&WorkloadEnvInput {
        base_env: &base_env,
        threads: req.config.run.threads,
        slots: req.config.slots.count,
        available_cpus: available_cpus(),
        tmp_dir: &run_tmp.path,
        run_id: &run_id,
        overrides: &req.config.run.env,
    });

    let spawn_result = spawn_workload_in_session(&WorkloadSpawnConfig {
        program: &req.program,
        args: &req.args,
        cwd: &req.cwd,
        env: &workload_env,
        stdin_to_dev_null: is_stdin_tty(),
        stdout_write: stdout_write.as_fd(),
        stderr_write: stderr_write.as_fd(),
        guardian_ctrl_write: ctrl_write.as_fd(),
    });

    // Close supervisor's copies of workload stdout/stderr write ends immediately so EOF works.
    drop(stdout_write);
    drop(stderr_write);

    let leader_pid = match spawn_result {
        Ok(spawned) => spawned.pid,
        Err(SpawnError::Exec {
            exit_code: spawn_exit,
            source,
            pid: failed_pid,
            ..
        }) => {
            // Section 3.3.9, 4.6, and R3: Tell guardian SPAWN_FAILED, close ctrl_write, and
            // wait for guardian exit BEFORE reaping `failed_pid` so the OS cannot reuse the
            // PID while `LEADER <pid>` may still be in flight.
            let _ = write_fd(
                ctrl_write.as_fd(),
                ControlFrame::SpawnFailed.encode().as_bytes(),
            );
            drop(ctrl_write);
            wait_or_kill_guardian(guardian_pid, guardian_shutdown_wait());
            if let Some(child_pid) = failed_pid {
                let _ = reap_child_pid(child_pid, false);
            }
            drop(stdout_read);
            drop(stderr_read);
            let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
            remove_reserve(&run_dir);
            discard_unstarted_run_dir(&layout, &run_id, slot_lease);
            if !req.quiet && !req.json_output {
                let _ = writeln!(
                    io::stderr(),
                    "runleash: failed to start `{}`: {source}",
                    req.program.to_string_lossy()
                );
            }
            return Ok(finish_not_started(
                &req,
                run_id,
                receipt_command,
                RunReason::SpawnFailed,
                spawn_exit,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
            ));
        }
        Err(SpawnError::Setup {
            source: err,
            pid: failed_pid,
        }) => {
            // Keep any forked child reserved as a zombie until guardian exits (R3).
            let _ = write_fd(
                ctrl_write.as_fd(),
                ControlFrame::SpawnFailed.encode().as_bytes(),
            );
            drop(ctrl_write);
            wait_or_kill_guardian(guardian_pid, guardian_shutdown_wait());
            if let Some(child_pid) = failed_pid {
                let _ = reap_child_pid(child_pid, false);
            }
            drop(stdout_read);
            drop(stderr_read);
            return Ok(abort_setup_after_run_dir(
                &req,
                &run_dir,
                &run_tmp,
                slot_lease,
                run_id,
                receipt_command,
                queued_at,
                queue_ms,
                limits_doc,
                warnings,
                &format!("workload setup failed before exec: {err}"),
            ));
        }
    };

    let started_at = format_utc_rfc3339(SystemTime::now());
    let run_start = Instant::now();
    let workload_deadline = req
        .config
        .run
        .timeout
        .filter(|timeout| !timeout.is_zero())
        .and_then(|timeout| run_start.checked_add(timeout));

    // Leader's zombie is still reserved (we haven't called waitpid), so lookup succeeds.
    let leader_id = match table.lookup(leader_pid) {
        Ok(info) => info.id,
        Err(_) => ProcId {
            pid: leader_pid,
            start: None,
        },
    };
    persisted.base.started_at = Some(started_at.clone());
    persisted.leader = Some(leader_id);
    if leader_id.start.is_some() {
        persisted.tracked.push(leader_id);
    }
    let _ = persisted.write_to_dir(&run_dir);

    #[cfg(feature = "test-hooks")]
    if let Some(ready_file) = std::env::var_os("RUNLEASH_TEST_SUPERVISOR_READY_FILE") {
        let _ = fs::write(
            ready_file,
            format!(
                "{supervisor_pid} {leader_pid} {run_id} {}\n",
                run_tmp.path.display()
            ),
        );
    }

    // Step 7: Now that all forks are complete, set ctrl_write non-blocking and start the
    // background threads: signal listener, guardian writer, guardian exit watcher, leader
    // exit watcher, and stdout/stderr output relays.
    let (event_tx, event_rx) = mpsc::channel::<SupervisorEvent>();

    let signal_handle: SignalPipeHandle = signal_pipe.handle();
    let (sig_tx, sig_rx_bridge) = mpsc::channel::<i32>();
    let signal_thread = signal_pipe.spawn_listener(sig_tx).ok();
    let event_tx_sig = event_tx.clone();
    let sig_bridge_thread = thread::Builder::new()
        .name("runleash-sig-bridge".to_owned())
        .spawn(move || {
            for sig in sig_rx_bridge {
                if event_tx_sig
                    .send(SupervisorEvent::CancelSignal(sig))
                    .is_err()
                {
                    break;
                }
            }
        })
        .ok();

    // Retain the original descriptor through phase.finished. A writer startup
    // failure must not signal supervisor loss while we are still cleaning up.
    let guardian_writer = set_nonblocking(&ctrl_write, true)
        .and_then(|()| dup_cloexec(ctrl_write.as_fd()))
        .and_then(|fd| {
            GuardianWriterHandle::spawn(
                fd,
                event_tx.clone(),
                guardian_stall_threshold(),
                Some(leader_id),
            )
        })
        .ok();

    let guardian_watch_thread = watch_child(guardian_pid, "runleash-guard-wait", &event_tx, |_| {
        SupervisorEvent::GuardianExited
    });
    let leader_watch_thread =
        watch_child(leader_pid, "runleash-leader-wait", &event_tx, |status| {
            SupervisorEvent::LeaderExited(status, Instant::now())
        });

    let event_tx_log = event_tx.clone();
    let log_bridge_thread = thread::Builder::new()
        .name("runleash-log-bridge".to_owned())
        .spawn(move || {
            if log_cap_rx.recv().is_ok() {
                let _ = event_tx_log.send(SupervisorEvent::LogCapReached);
            }
        })
        .ok();

    // Any thread initialization failure after exec must go through the full reap,
    // receipt and slot-release path, even if the workload has already exited.
    let relay_handle = match prepared_relays.start(stdout_read, stderr_read) {
        Ok(handle) => Some(handle),
        Err(err) => {
            if !req.quiet && !req.json_output {
                write_stderr_line(format!("runleash: failed to start output relays: {err}"));
            }
            None
        }
    };
    let setup_failed = relay_handle.is_none()
        || log_bridge_thread.is_none()
        || signal_thread.is_none()
        || sig_bridge_thread.is_none()
        || guardian_writer.is_none();

    // Step 8: Main sampling & event loop.
    let excluded_pids = HashSet::from([supervisor_pid, guardian_pid]);
    let watched_disk_paths =
        build_watched_disk_paths(&req.cwd, &req.state_dir, Some(&run_tmp.path));
    let mut tree = SupervisorTree {
        processes: TrackedTree::new(leader_id),
        session_confirmed: true,
        record: persisted,
        run_dir: &run_dir,
        run_start,
        writer: guardian_writer.as_ref(),
        relay: relay_handle.as_ref(),
        dirty: false,
    };
    let mut run_state = RunState::default();
    let mut failures = ProbeFailures::default();
    let run_policy = RunPolicy {
        memory_cap_bytes: req.config.run.memory_bytes,
        timeout: req.config.run.timeout,
        disk_floor_bytes: req.config.run.disk_floor_bytes,
        log_cap_bytes: req.config.run.log_cap_bytes,
        on_log_cap: req.config.run.on_log_cap,
    };

    let mut full_samples: u64 = 0;
    let mut peak_enforced_bytes: Option<u64> = None;
    let mut peak_sum_bytes: Option<u64> = None;
    let mut peak_process_bytes: Option<u64> = None;
    let mut top_at_peak: Vec<ProcessMemoryEntry> = Vec::new();
    #[allow(unused_mut)]
    let mut probe_name = memory_probe.name().to_owned();
    let mut memory_degraded = false;

    let mut prev_full_reading: Option<FullMemoryReading> = None;
    let mut curr_full_reading: Option<FullMemoryReading> = None;
    #[cfg(target_os = "linux")]
    let mut last_full_time: Option<Instant> = None;
    #[cfg(target_os = "linux")]
    let mut last_full_duration = Duration::ZERO;
    #[cfg(target_os = "linux")]
    let mut last_full_estimate: u64 = 0;
    #[cfg(target_os = "linux")]
    let mut last_full_pids: HashSet<ProcId> = HashSet::new();

    let mut last_marker_scan = Instant::now()
        .checked_sub(MARKER_SCAN_INTERVAL)
        .unwrap_or_else(Instant::now);
    let mut last_memory_persist: Option<Instant> = None;
    let mut disk_min_free_bytes: Option<u64> = None;

    let mut leader_exit: Option<ChildWaitStatus> = None;
    let mut limit_hit = setup_failed.then_some(LimitReason {
        code: RunReason::Internal,
        immediate_kill: false,
    });
    let mut first_cancel_sig: Option<i32> = None;
    let mut second_cancel = false;
    let mut guardian_reaped = false;

    let mut next_sample_at = Instant::now(); // First sample immediately after exec (section 3.3.7).

    let mut pending_event = None;
    let timed_out = LimitReason {
        code: RunReason::Timeout,
        immediate_kill: false,
    };
    loop {
        for ev in pending_event.take().into_iter().chain(event_rx.try_iter()) {
            match ev {
                SupervisorEvent::CancelSignal(sig) => {
                    if first_cancel_sig.is_none() {
                        first_cancel_sig = Some(sig);
                    } else {
                        second_cancel = true;
                    }
                }
                SupervisorEvent::LeaderExited(status, observed_at) => {
                    leader_exit = Some(status);
                    // Compare the watcher's observation, not the end of a slow sample.
                    if first_cancel_sig.is_none()
                        && workload_deadline.is_some_and(|end| observed_at >= end)
                    {
                        limit_hit.get_or_insert(timed_out);
                    }
                }
                SupervisorEvent::WatchFailed => {
                    tree.check_leader_reservation(leader_pid);
                    if first_cancel_sig.is_none() {
                        limit_hit.get_or_insert(LimitReason {
                            code: RunReason::Internal,
                            immediate_kill: false,
                        });
                    }
                }
                SupervisorEvent::GuardianExited => {
                    if !guardian_reaped && matches!(reap_child_pid(guardian_pid, true), Ok(Some(_)))
                    {
                        guardian_reaped = true;
                        push_warning_unique(&mut warnings, RunWarning::GuardianLost);
                    }
                }
                SupervisorEvent::GuardianLost => {
                    push_warning_unique(&mut warnings, RunWarning::GuardianLost);
                }
                SupervisorEvent::GuardianStalled => {
                    push_warning_unique(&mut warnings, RunWarning::GuardianStalled);
                }
                SupervisorEvent::LogCapReached => {
                    if first_cancel_sig.is_none() && req.config.run.on_log_cap == OnLogCap::Kill {
                        limit_hit.get_or_insert(LimitReason {
                            code: RunReason::LogCap,
                            immediate_kill: false,
                        });
                    }
                }
            }
        }

        if first_cancel_sig.is_some() || limit_hit.is_some() || leader_exit.is_some() {
            break;
        }

        let now = Instant::now();
        if workload_deadline.is_some_and(|end| now >= end) {
            limit_hit = Some(timed_out);
            break;
        }
        let wake_at = workload_deadline.map_or(next_sample_at, |end| end.min(next_sample_at));
        if now < wake_at {
            match event_rx.recv_timeout(wake_at.saturating_duration_since(now)) {
                Ok(event) => pending_event = Some(event),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
            continue;
        }

        // Take a process snapshot and update tracked tree (section 4.5).
        let elapsed = run_start.elapsed();
        let scan_markers = last_marker_scan.elapsed() >= MARKER_SCAN_INTERVAL;
        if scan_markers {
            last_marker_scan = Instant::now();
        }

        let snapshot = match table.snapshot() {
            Ok(s) => s,
            Err(_) => {
                // Even when the process table cannot be read, still evaluate wall-clock
                // timeout, disk floor, log cap, and consecutive probe failures.
                let sample_disk_min = measure_min_disk_free(system, &watched_disk_paths);
                if let Some(free) = sample_disk_min {
                    disk_min_free_bytes = Some(match disk_min_free_bytes {
                        Some(prev) => prev.min(free),
                        None => free,
                    });
                }
                run_state.elapsed = elapsed;
                run_state.log_bytes = relay_handle.as_ref().map_or(0, |r| r.log_bytes());
                run_state.consecutive_probe_failures = failures.snapshot_failed();
                let degraded_sample = TreeSample {
                    sum_now_bytes: 0,
                    peak_one_bytes: None,
                    process_count: 0,
                    min_disk_free_bytes: sample_disk_min.unwrap_or(u64::MAX),
                    probe_failed: true,
                    critical_system_pressure: false,
                };
                if let Some(reason) = decide_limits(&run_state, &degraded_sample, &run_policy) {
                    limit_hit = Some(reason);
                    tree.record.disk_min_free_bytes = disk_min_free_bytes;
                    let _ = tree.persist();
                    break;
                }
                next_sample_at = Instant::now() + req.config.run.sample_interval;
                continue;
            }
        };

        let scan_opts = TreeScanOptions {
            run_id: Some(OsStr::new(&run_id)),
            scan_markers,
            session_confirmed: tree.session_confirmed,
            supervisor_pid: cfg!(target_os = "linux").then_some(supervisor_pid),
            preexisting_supervisor_children: &preexisting_children,
            excluded_pids: &excluded_pids,
        };
        tree.record.disk_min_free_bytes = disk_min_free_bytes;
        tree.record.warnings.clone_from(&warnings);
        let update = tree.update(&snapshot, table, &scan_opts);

        // On Linux, collect any adopted zombie children by specific PID (never leader or guardian).
        #[cfg(target_os = "linux")]
        reap_adopted_zombies(&update.live, supervisor_pid, leader_pid, guardian_pid);

        #[cfg(feature = "test-hooks")]
        if let Some(ref writer) = guardian_writer {
            if let Ok(n_str) = std::env::var("RUNLEASH_TEST_GUARDIAN_PIPE_FLOOD") {
                if let Ok(n) = n_str.parse::<usize>() {
                    if n > 0 && full_samples == 1 {
                        writer.enqueue_noop_burst(n);
                    }
                }
            }
        }

        // Disk floor reading across watched volumes.
        let sample_disk_min = measure_min_disk_free(system, &watched_disk_paths);
        if let Some(free) = sample_disk_min {
            disk_min_free_bytes = Some(match disk_min_free_bytes {
                Some(prev) => prev.min(free),
                None => free,
            });
        }

        // Memory sampling (zombies are already excluded from `update.live_non_zombie`).
        let mut sum_now: u64 = 0;
        let mut peak_one: Option<u64> = None;
        let mut failed_probes: HashSet<_> = update.unresolved.iter().copied().collect();
        let mut took_full_reading = true;

        // Linux cheap-estimate skip heuristic (section 4.4): only when all 4 conditions hold.
        #[cfg(target_os = "linux")]
        let skip_full = {
            let current_pids: HashSet<ProcId> =
                update.live_non_zombie.iter().map(|p| p.id).collect();
            let same_set = !current_pids.is_empty() && current_pids == last_full_pids;
            if let Some(last_t) = last_full_time {
                if last_full_duration > Duration::from_millis(25)
                    && same_set
                    && failed_probes.is_empty()
                    && !failures.needs_full_sample()
                {
                    let mut est_sum: u64 = 0;
                    let mut est_ok = true;
                    let linux_probe = runleash_sys::linux::memory::LinuxMemoryProbe;
                    for proc in &update.live_non_zombie {
                        match linux_probe.sample_fast_estimate(proc.id) {
                            Ok(bytes) => est_sum = est_sum.saturating_add(bytes),
                            Err(ProbeError::Gone) => {}
                            Err(_) => {
                                est_ok = false;
                                break;
                            }
                        }
                    }
                    est_ok
                        && may_skip_full_reading(&FastEstimateContext {
                            last_full_duration,
                            elapsed,
                            since_last_full: last_t.elapsed(),
                            estimate_bytes: est_sum,
                            last_full_estimate_bytes: last_full_estimate,
                            cap_bytes: req.config.run.memory_bytes,
                            same_process_set: true,
                        })
                } else {
                    false
                }
            } else {
                false
            }
        };
        #[cfg(not(target_os = "linux"))]
        let skip_full = false;

        if skip_full {
            took_full_reading = false;
        } else if !update.live_non_zombie.is_empty() {
            #[cfg(target_os = "linux")]
            let full_start = Instant::now();
            let mut per_proc: Vec<ProcessMemoryEntry> =
                Vec::with_capacity(update.live_non_zombie.len());
            let mut is_new_proc_peak = false;

            for proc in &update.live_non_zombie {
                if proc.id.start.is_none() {
                    // Section 4.5: tracked process with no start time counts as a denied probe.
                    failed_probes.insert(proc.id);
                    continue;
                }
                match memory_probe.sample(proc.id) {
                    Ok(sample) => {
                        sum_now = sum_now.saturating_add(sample.physical_now);
                        if let Some(lp) = sample.lifetime_peak {
                            peak_one = Some(peak_one.map_or(lp, |cur| cur.max(lp)));
                        }
                        if sample.degraded {
                            memory_degraded = true;
                            #[cfg(target_os = "linux")]
                            {
                                probe_name = runleash_sys::linux::memory::PROBE_PSS_SWAP.to_owned();
                            }
                        }
                        let proc_peak = sample.lifetime_peak.unwrap_or(sample.physical_now);
                        if peak_process_bytes.is_none_or(|cur| proc_peak > cur) {
                            is_new_proc_peak = true;
                        }
                        peak_process_bytes =
                            Some(peak_process_bytes.map_or(proc_peak, |cur| cur.max(proc_peak)));
                        per_proc.push(ProcessMemoryEntry {
                            pid: proc.id.pid,
                            name: proc.name.to_string_lossy().into_owned(),
                            bytes: sample.physical_now,
                        });
                    }
                    Err(ProbeError::Gone) => {
                        // Section 3.3.7: Gone contributes 0 and never counts toward MEMORY_PROBE.
                    }
                    Err(ProbeError::Denied | ProbeError::Other(_)) => {
                        failed_probes.insert(proc.id);
                    }
                }
            }

            #[cfg(target_os = "linux")]
            {
                last_full_duration = full_start.elapsed();
                last_full_time = Some(Instant::now());
                last_full_pids = update.live_non_zombie.iter().map(|p| p.id).collect();
                let mut est_sum = 0u64;
                let linux_probe = runleash_sys::linux::memory::LinuxMemoryProbe;
                for proc in &update.live_non_zombie {
                    if let Ok(b) = linux_probe.sample_fast_estimate(proc.id) {
                        est_sum = est_sum.saturating_add(b);
                    }
                }
                last_full_estimate = est_sum;
            }

            // Section 3.3.9: Only record a sample and peaks when at least one live process
            // was actually sampled so instant-exit workloads produce `samples == 0` and
            // `null` peaks.
            if !per_proc.is_empty() {
                full_samples = full_samples.saturating_add(1);
                let enforced = sum_now.max(peak_one.unwrap_or(0));

                let is_new_enforced_peak = peak_enforced_bytes.is_none_or(|prev| enforced > prev);
                let is_new_sum_peak = peak_sum_bytes.is_none_or(|prev| sum_now > prev);
                peak_enforced_bytes =
                    Some(peak_enforced_bytes.map_or(enforced, |prev| prev.max(enforced)));
                peak_sum_bytes = Some(peak_sum_bytes.map_or(sum_now, |prev| prev.max(sum_now)));

                if is_new_enforced_peak {
                    per_proc.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.pid.cmp(&b.pid)));
                    per_proc.truncate(TOP_AT_PEAK_COUNT);
                    top_at_peak = per_proc;
                }

                prev_full_reading = curr_full_reading;
                curr_full_reading = Some(FullMemoryReading {
                    elapsed,
                    sum_now_bytes: sum_now,
                });

                // Section 3.3.9 & 3.6: Periodically persist observed memory stats into `run.json`
                // (on peak updates or every 1 s) so `status` shows live usage and a mid-run
                // supervisor SIGKILL records real memory stats in `supervisor_lost` receipt.
                let should_persist = is_new_enforced_peak
                    || is_new_sum_peak
                    || is_new_proc_peak
                    || last_memory_persist
                        .is_none_or(|t| t.elapsed() >= RUN_JSON_MEMORY_PERSIST_INTERVAL);
                if should_persist {
                    tree.record.base.memory_now_bytes = Some(sum_now);
                    tree.record.memory = Some(normalize_memory_receipt(MemoryReceipt {
                        peak_enforced_bytes,
                        peak_sum_bytes,
                        peak_process_bytes,
                        samples: full_samples,
                        probe: probe_name.clone(),
                        degraded: memory_degraded,
                        top_at_peak: top_at_peak.clone(),
                    }));
                    tree.record.disk_min_free_bytes = disk_min_free_bytes;
                    tree.record.warnings.clone_from(&warnings);
                    if tree.persist().is_ok() {
                        last_memory_persist = Some(Instant::now());
                    }
                }
            }
        }

        // Only evaluate memory cap against full readings (never cheap estimates, section 3.3.7).
        let enforced_for_decision = if took_full_reading {
            sum_now.max(peak_one.unwrap_or(0))
        } else {
            0
        };
        let critical_pressure = if enforced_for_decision > req.config.run.memory_bytes {
            is_system_pressure_critical(system)
        } else {
            false
        };

        run_state.elapsed = elapsed;
        run_state.log_bytes = relay_handle.as_ref().map_or(0, |r| r.log_bytes());

        if took_full_reading {
            run_state.consecutive_probe_failures = failures.record(&failed_probes);
        }
        let tree_sample = TreeSample {
            sum_now_bytes: if took_full_reading { sum_now } else { 0 },
            peak_one_bytes: if took_full_reading { peak_one } else { None },
            process_count: update.live.len(),
            min_disk_free_bytes: sample_disk_min.unwrap_or(u64::MAX),
            probe_failed: !failed_probes.is_empty(),
            critical_system_pressure: critical_pressure,
        };

        if let Some(reason) = decide_limits(&run_state, &tree_sample, &run_policy) {
            limit_hit = Some(reason);
            // Persist latest memory snapshot to run.json before entering reap.
            if took_full_reading {
                tree.record.base.memory_now_bytes = Some(sum_now);
            }
            tree.record.memory = Some(normalize_memory_receipt(MemoryReceipt {
                peak_enforced_bytes,
                peak_sum_bytes,
                peak_process_bytes,
                samples: full_samples,
                probe: probe_name.clone(),
                degraded: memory_degraded,
                top_at_peak: top_at_peak.clone(),
            }));
            tree.record.disk_min_free_bytes = disk_min_free_bytes;
            let _ = tree.persist();
            break;
        }

        let enforced_for_interval = curr_full_reading
            .map_or(0, |r| r.sum_now_bytes)
            .max(peak_one.unwrap_or(0));
        let sampling = next_sample_interval(
            elapsed,
            req.config.run.memory_bytes,
            req.config.run.sample_interval,
            prev_full_reading,
            curr_full_reading,
            enforced_for_interval,
        );
        next_sample_at = Instant::now() + sampling.next_interval;
    }

    // Step 9: Reap phase (section 3.3.8).
    let mut signals_sent: Vec<Signal> = Vec::new();
    let mut lingering_entries: Vec<ReapProcessEntry> = Vec::new();
    let mut survivor_entries: Vec<ReapProcessEntry> = Vec::new();

    let need_reap = if first_cancel_sig.is_some() || limit_hit.is_some() {
        true
    } else {
        // Normal leader exit: check if any live non-zombie descendants remain; if so,
        // wait up to 500 ms before reaping them and recording `lingering` (section 3.3.8).
        let remaining = scan_live_non_zombie(
            table,
            &mut tree,
            &run_id,
            supervisor_pid,
            &preexisting_children,
            &excluded_pids,
            true,
        );
        match remaining {
            None => {
                push_warning_unique(&mut warnings, RunWarning::ReapIncomplete);
                true
            }
            Some(remaining) if remaining.is_empty() => false,
            Some(remaining) => {
                let linger_deadline = Instant::now() + LINGERING_WAIT;
                let mut after_wait = remaining;
                let mut scan_failed_during_linger = false;
                while Instant::now() < linger_deadline {
                    let rem = linger_deadline.saturating_duration_since(Instant::now());
                    match event_rx.recv_timeout(rem.min(Duration::from_millis(50))) {
                        Ok(SupervisorEvent::CancelSignal(sig)) => {
                            if first_cancel_sig.is_none() {
                                first_cancel_sig = Some(sig);
                            } else {
                                second_cancel = true;
                            }
                            break;
                        }
                        Ok(SupervisorEvent::GuardianExited) => {
                            if !guardian_reaped
                                && matches!(reap_child_pid(guardian_pid, true), Ok(Some(_)))
                            {
                                guardian_reaped = true;
                                push_warning_unique(&mut warnings, RunWarning::GuardianLost);
                            }
                        }
                        Ok(SupervisorEvent::GuardianLost) => {
                            push_warning_unique(&mut warnings, RunWarning::GuardianLost);
                        }
                        Ok(SupervisorEvent::GuardianStalled) => {
                            push_warning_unique(&mut warnings, RunWarning::GuardianStalled);
                        }
                        Ok(SupervisorEvent::WatchFailed) => {
                            tree.check_leader_reservation(leader_pid);
                            push_warning_unique(&mut warnings, RunWarning::ReapIncomplete);
                        }
                        Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    match scan_live_non_zombie(
                        table,
                        &mut tree,
                        &run_id,
                        supervisor_pid,
                        &preexisting_children,
                        &excluded_pids,
                        false,
                    ) {
                        Some(live) => {
                            after_wait = live;
                            if after_wait.is_empty() {
                                break;
                            }
                        }
                        None => {
                            scan_failed_during_linger = true;
                            push_warning_unique(&mut warnings, RunWarning::ReapIncomplete);
                            break;
                        }
                    }
                }
                if !scan_failed_during_linger && after_wait.is_empty() {
                    false
                } else {
                    // Record lingering descendants (exclude leader itself).
                    for p in &after_wait {
                        if p.id.pid != leader_pid {
                            lingering_entries.push(ReapProcessEntry {
                                pid: p.id.pid,
                                name: p.name.to_string_lossy().into_owned(),
                                status: None,
                            });
                        }
                    }
                    true
                }
            }
        }
    };

    if need_reap {
        let immediate_kill = second_cancel || limit_hit.is_some_and(|r| r.immediate_kill);
        let reap_cfg = ReapLoopConfig {
            run_id: &run_id,
            supervisor_pid,
            leader_pid,
            guardian_pid,
            preexisting_children: &preexisting_children,
            excluded_pids: &excluded_pids,
            interrupt_grace: req.config.run.grace.interrupt,
            terminate_grace: req.config.run.grace.terminate,
            kill_grace: req.config.run.grace.kill,
            immediate_kill,
        };
        let mut reap_out = ReapLoopState {
            first_cancel_sig: &mut first_cancel_sig,
            leader_exit: &mut leader_exit,
            guardian_reaped: &mut guardian_reaped,
            warnings: &mut warnings,
            signals_sent: &mut signals_sent,
            survivor_entries: &mut survivor_entries,
        };
        run_supervisor_reap_loop(
            table,
            control,
            &mut tree,
            &event_rx,
            &reap_cfg,
            &mut reap_out,
        );
    }

    // A partial process snapshot cannot prove that waitpid would return.
    // Collect only a waitable leader, even after an apparently empty final scan.
    match reap_child_pid(leader_pid, true) {
        Ok(Some(status)) => leader_exit = Some(status),
        Ok(None) | Err(_) => push_warning_unique(&mut warnings, RunWarning::ReapIncomplete),
    }
    if leader_exit.is_some() {
        if let Some(handle) = leader_watch_thread {
            let _ = handle.join();
        }
    }

    // Reap any remaining adopted subreaper zombies on Linux by specific PID.
    #[cfg(target_os = "linux")]
    if let Ok(snap) = table.snapshot() {
        reap_adopted_zombies(&snap, supervisor_pid, leader_pid, guardian_pid);
    }

    let elapsed_ms = u64::try_from(run_start.elapsed().as_millis()).unwrap_or(u64::MAX);

    // Step 10: Drain output relays (<= 2 s, section 5.2).
    let relay_summary = relay_handle
        .map(|h| h.drain_and_finish(POST_REAP_DRAIN_LIMIT))
        .unwrap_or_default();

    // The final bytes can reach the relay after the leader event. Preserve any
    // earlier limit, cancellation or initialization failure.
    if relay_summary.log_cap_hit && limit_hit.is_none() && first_cancel_sig.is_none() {
        limit_hit = Some(LimitReason {
            code: RunReason::LogCap,
            immediate_kill: false,
        });
    }

    // Fault-injection point: swap tmpdir with a new directory (different inode) and
    // self-SIGKILL before cleanup. Create the sibling BEFORE removing `run_tmp.path` so
    // Linux ext4/tmpfs cannot immediately reuse the freed inode.
    #[cfg(feature = "test-hooks")]
    if std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("replace_tmpdir_then_kill") {
        let sibling = run_tmp.path.with_extension("replacement");
        if fs::create_dir(&sibling).is_ok() {
            let _ = fs::write(sibling.join("sentinel.txt"), b"keep-me\n");
            let _ = remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id);
            let _ = fs::rename(&sibling, &run_tmp.path);
        }
        let _ = sigkill_direct_child(supervisor_pid);
    }

    // Step 11: Remove private temp directory unless `--keep-tmp` is set (section 3.3.4, R7).
    let (tmp_removed, kept_tmp_path, kept_tmp_path_b64) = if req.keep_tmp {
        let (p, b64) = encode_json_path(&run_tmp.path);
        (false, Some(p), b64)
    } else {
        match remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id) {
            Ok(()) => (true, None, None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (true, None, None),
            Err(_) => {
                push_warning_unique(&mut warnings, RunWarning::CleanupFailed);
                (false, None, None)
            }
        }
    };

    // Determine authoritative outcome, reason, and exit code (section 3.3.9 table).
    let workload_doc = leader_exit.map(|st| match st {
        ChildWaitStatus::Exited(code) => WorkloadExit {
            exit_code: Some(code),
            signal: None,
        },
        ChildWaitStatus::Signaled(sig) => WorkloadExit {
            exit_code: None,
            signal: Some(sig),
        },
    });

    let has_survivors = !survivor_entries.is_empty();
    let reap_incomplete = has_survivors || warnings.contains(&RunWarning::ReapIncomplete);
    let (outcome, reason, final_exit) = if let Some(limit) = limit_hit {
        if has_survivors {
            push_warning_unique(&mut warnings, RunWarning::ReapIncomplete);
        }
        match limit.code {
            RunReason::MemoryCap => (
                RunOutcome::Limit,
                Some(RunReason::MemoryCap),
                exit_code::MEMORY_CAP,
            ),
            RunReason::Timeout => (
                RunOutcome::Limit,
                Some(RunReason::Timeout),
                exit_code::TIMEOUT,
            ),
            RunReason::DiskFloor => (
                RunOutcome::Limit,
                Some(RunReason::DiskFloor),
                exit_code::DISK_FLOOR,
            ),
            RunReason::LogCap => (
                RunOutcome::Limit,
                Some(RunReason::LogCap),
                exit_code::LOG_CAP,
            ),
            RunReason::MemoryProbe => (
                RunOutcome::InternalError,
                Some(RunReason::MemoryProbe),
                exit_code::INTERNAL,
            ),
            other => (RunOutcome::InternalError, Some(other), exit_code::INTERNAL),
        }
    } else if let Some(sig) = first_cancel_sig {
        if has_survivors {
            push_warning_unique(&mut warnings, RunWarning::ReapIncomplete);
        }
        (
            RunOutcome::Cancelled,
            Some(RunReason::Cancelled),
            exit_code::from_signal(sig),
        )
    } else if reap_incomplete {
        (
            RunOutcome::InternalError,
            Some(RunReason::ReapIncomplete),
            exit_code::INTERNAL,
        )
    } else {
        match leader_exit {
            Some(ChildWaitStatus::Exited(0)) => (RunOutcome::Success, None, exit_code::OK),
            Some(ChildWaitStatus::Exited(code)) => (RunOutcome::Failed, None, code),
            Some(ChildWaitStatus::Signaled(sig)) => {
                (RunOutcome::Signaled, None, exit_code::from_signal(sig))
            }
            None => (
                RunOutcome::InternalError,
                Some(RunReason::Internal),
                exit_code::INTERNAL,
            ),
        }
    };

    let (cwd_lossy, cwd_b64) = encode_json_path(&req.cwd);
    let memory_doc = normalize_memory_receipt(MemoryReceipt {
        peak_enforced_bytes,
        peak_sum_bytes,
        peak_process_bytes,
        samples: full_samples,
        probe: probe_name,
        degraded: memory_degraded,
        top_at_peak,
    });
    let disk_doc = disk_min_free_bytes.map(|min_free_bytes| DiskReceipt { min_free_bytes });
    let log_doc = if write_to_log {
        Some(LogReceipt {
            path: log_path_lossy,
            path_b64: log_path_b64,
            bytes: relay_summary.bytes_written,
            truncated: relay_summary.truncated,
        })
    } else {
        None
    };
    let reap_doc = ReapReceipt {
        signals: signals_sent,
        lingering: lingering_entries,
        survivors: survivor_entries,
        tmp_removed,
        tmp_path: kept_tmp_path,
        tmp_path_b64: kept_tmp_path_b64,
    };

    let mut receipt = RunReceipt {
        schema: RUN_SCHEMA_V1.to_owned(),
        run_id,
        runleash_version: req.runleash_version,
        label: req.label,
        command: receipt_command,
        cwd: cwd_lossy,
        cwd_b64,
        outcome,
        reason,
        exit_code: Some(final_exit),
        workload: workload_doc,
        queued_at,
        started_at: Some(started_at),
        finished_at: format_utc_rfc3339(SystemTime::now()),
        queue_ms,
        elapsed_ms,
        slot: Some(slot_lease.slot_index),
        limits: limits_doc,
        memory: Some(memory_doc),
        disk: disk_doc,
        log: log_doc,
        reap: Some(reap_doc),
        warnings,
    };

    // Step 12: Write optional `--receipt` copy (supervisor only; failure adds warning, section 5.5).
    if let Some(ref copy_path) = req.receipt_copy_path {
        if write_receipt_no_replace(&UnixSafeFs, copy_path, &receipt)
            .map(|o| o != ReceiptWriteOutcome::Written)
            .unwrap_or(true)
        {
            push_warning_unique(&mut receipt.warnings, RunWarning::ReceiptCopyFailed);
        }
    }

    // Step 13: Free reserve, write `run_dir/receipt.json` (or stderr fallback on disk full, R5).
    remove_reserve(&run_dir);
    let receipt_path = run_dir.join("receipt.json");

    #[cfg(feature = "test-hooks")]
    let inject_receipt_fail =
        std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("fail_receipt_write");
    #[cfg(not(feature = "test-hooks"))]
    let inject_receipt_fail = false;

    let stored_receipt_path = if inject_receipt_fail {
        if let Ok(line) = format_stderr_fallback_receipt(&receipt) {
            write_stderr_line(line);
        }
        None
    } else {
        match write_receipt_no_replace(&UnixSafeFs, &receipt_path, &receipt) {
            Ok(_) => Some(receipt_path),
            Err(_) => {
                // Section 5.5 & R5: print single-line JSON receipt on stderr with prefix.
                if let Ok(line) = format_stderr_fallback_receipt(&receipt) {
                    write_stderr_line(line);
                }
                None
            }
        }
    };

    // Fault-injection point: kill supervisor AFTER writing receipt, BEFORE phase.finished/DONE.
    #[cfg(feature = "test-hooks")]
    if std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("kill_after_receipt_before_done") {
        let _ = sigkill_direct_child(supervisor_pid);
    }

    // Step 14: Transition phase to `finished` whether or not the receipt was stored (section 5.5).
    let _ = transition_phase(&run_dir, RunPhase::Running, RunPhase::Finished);

    // Fault-injection point: kill supervisor AFTER `phase.finished`, BEFORE sending `DONE`.
    #[cfg(feature = "test-hooks")]
    if std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("kill_after_finished_before_done") {
        let _ = sigkill_direct_child(supervisor_pid);
    }

    // Step 15: Send `DONE`, wait up to 5s for queue flush + pipe close, then wait up to 5s
    // for guardian exit (SIGKILLing uncollected guardian if still stuck, e.g. SIGSTOPped, §4.6).
    let shutdown_wait = guardian_shutdown_wait();
    if let Some(writer) = guardian_writer {
        writer.finish_with_done(shutdown_wait);
    }
    drop(ctrl_write);
    if !guardian_reaped {
        wait_or_kill_guardian(guardian_pid, shutdown_wait);
    }
    if let Some(handle) = guardian_watch_thread {
        let _ = handle.join();
    }

    // Stop signal listener and bridge threads cleanly.
    signal_handle.close();
    if let Some(handle) = signal_thread {
        let _ = handle.join();
    }
    if let Some(handle) = sig_bridge_thread {
        let _ = handle.join();
    }
    if let Some(handle) = log_bridge_thread {
        let _ = handle.join();
    }

    // Step 16: Release locks LAST so the next waiter starts on a clean machine (R2).
    // `SlotLease` drops `run.lock` before releasing the slot lock.
    drop(slot_lease);

    // Best-effort receipt and log retention (section 5.3: at most once per hour,
    // never touching active runs, outside admission.lock and slot locks).
    let _ = run_retention_if_due(
        &layout,
        &req.config.receipts,
        &UnixSafeFs,
        SystemTime::now(),
    );

    Ok(SupervisorResult {
        receipt,
        exit_code: final_exit,
        receipt_path: stored_receipt_path,
    })
}

struct ReapLoopConfig<'a> {
    run_id: &'a str,
    supervisor_pid: i32,
    leader_pid: i32,
    guardian_pid: i32,
    preexisting_children: &'a HashSet<ProcId>,
    excluded_pids: &'a HashSet<i32>,
    interrupt_grace: Duration,
    terminate_grace: Duration,
    kill_grace: Duration,
    immediate_kill: bool,
}

struct ReapLoopState<'a> {
    first_cancel_sig: &'a mut Option<i32>,
    leader_exit: &'a mut Option<ChildWaitStatus>,
    guardian_reaped: &'a mut bool,
    warnings: &'a mut Vec<RunWarning>,
    signals_sent: &'a mut Vec<Signal>,
    survivor_entries: &'a mut Vec<ReapProcessEntry>,
}

fn run_supervisor_reap_loop(
    table: &dyn ProcessTable,
    control: &dyn ProcessControl,
    tree: &mut SupervisorTree<'_>,
    event_rx: &mpsc::Receiver<SupervisorEvent>,
    cfg: &ReapLoopConfig<'_>,
    state: &mut ReapLoopState<'_>,
) {
    let mut reap_state = ReapState::new(
        cfg.interrupt_grace,
        cfg.terminate_grace,
        cfg.kill_grace,
        cfg.immediate_kill,
    );
    let mut reap_origin = Instant::now();
    let mut first_reap_scan = true;
    let mut extra_escapee_passes: usize = 0;

    loop {
        // Drain any pending signals (a second cancel signal escalates immediately to SIGKILL!).
        while let Ok(ev) = event_rx.try_recv() {
            match ev {
                SupervisorEvent::CancelSignal(sig) => {
                    if state.first_cancel_sig.is_none() {
                        *state.first_cancel_sig = Some(sig);
                    } else {
                        reap_state.escalate_to_kill();
                    }
                }
                SupervisorEvent::LeaderExited(status, _) => {
                    *state.leader_exit = Some(status);
                }
                SupervisorEvent::GuardianExited => {
                    if !*state.guardian_reaped
                        && matches!(reap_child_pid(cfg.guardian_pid, true), Ok(Some(_)))
                    {
                        *state.guardian_reaped = true;
                        push_warning_unique(state.warnings, RunWarning::GuardianLost);
                    }
                }
                SupervisorEvent::GuardianLost => {
                    push_warning_unique(state.warnings, RunWarning::GuardianLost);
                }
                SupervisorEvent::GuardianStalled => {
                    push_warning_unique(state.warnings, RunWarning::GuardianStalled);
                }
                SupervisorEvent::WatchFailed => {
                    tree.check_leader_reservation(cfg.leader_pid);
                    push_warning_unique(state.warnings, RunWarning::ReapIncomplete);
                }
                SupervisorEvent::LogCapReached => {}
            }
        }

        let scan_result = scan_live_non_zombie(
            table,
            tree,
            cfg.run_id,
            cfg.supervisor_pid,
            cfg.preexisting_children,
            cfg.excluded_pids,
            first_reap_scan,
        );
        first_reap_scan = false;

        let (live_non_zombie, alive_ids) = match scan_result {
            Some(live) => {
                let ids: Vec<ProcId> = live.iter().map(|p| p.id).collect();
                (live, ids)
            }
            None => {
                // Do not treat an unreadable process table as an empty tree: keep
                // escalating signals to the confirmed session process group and mark
                // cleanup unconfirmed so the leader wait never blocks indefinitely.
                push_warning_unique(state.warnings, RunWarning::ReapIncomplete);
                (
                    Vec::new(),
                    vec![ProcId {
                        pid: cfg.leader_pid,
                        start: None,
                    }],
                )
            }
        };
        let now = reap_origin.elapsed();

        match next_reap_step(&reap_state, &alive_ids, now) {
            ReapAction::Finished => {
                // Section 4.5: Run Rule 4 marker scan once after reap to ensure no
                // escaped process was missed.
                let Some(post_check) = scan_live_non_zombie(
                    table,
                    tree,
                    cfg.run_id,
                    cfg.supervisor_pid,
                    cfg.preexisting_children,
                    cfg.excluded_pids,
                    true,
                ) else {
                    push_warning_unique(state.warnings, RunWarning::ReapIncomplete);
                    break;
                };
                if post_check.is_empty() {
                    break;
                }
                // Found newly visible escapees: reset reap_state for a bounded number of
                // extra passes so they are actually signalled and reaped rather than
                // immediately falling out of an expired Kill stage unsignalled.
                if extra_escapee_passes >= MAX_EXTRA_ESCAPEE_PASSES {
                    for p in &post_check {
                        state.survivor_entries.push(ReapProcessEntry {
                            pid: p.id.pid,
                            name: p.name.to_string_lossy().into_owned(),
                            status: None,
                        });
                    }
                    break;
                }
                extra_escapee_passes += 1;
                let next_immediate_kill =
                    reap_state.stage == ReapStage::Kill || reap_state.immediate_kill;
                reap_state = ReapState::new(
                    cfg.interrupt_grace,
                    cfg.terminate_grace,
                    cfg.kill_grace,
                    next_immediate_kill,
                );
                reap_origin = Instant::now();
                first_reap_scan = true;
                continue;
            }
            ReapAction::Wait(dur) => match event_rx.recv_timeout(dur) {
                Ok(SupervisorEvent::CancelSignal(sig)) => {
                    if state.first_cancel_sig.is_none() {
                        *state.first_cancel_sig = Some(sig);
                    } else {
                        reap_state.escalate_to_kill();
                    }
                }
                Ok(SupervisorEvent::LeaderExited(status, _)) => {
                    *state.leader_exit = Some(status);
                }
                Ok(SupervisorEvent::GuardianExited) => {
                    if !*state.guardian_reaped
                        && matches!(reap_child_pid(cfg.guardian_pid, true), Ok(Some(_)))
                    {
                        *state.guardian_reaped = true;
                        push_warning_unique(state.warnings, RunWarning::GuardianLost);
                    }
                }
                Ok(SupervisorEvent::GuardianLost) => {
                    push_warning_unique(state.warnings, RunWarning::GuardianLost);
                }
                Ok(SupervisorEvent::GuardianStalled) => {
                    push_warning_unique(state.warnings, RunWarning::GuardianStalled);
                }
                Ok(SupervisorEvent::WatchFailed) => {
                    tree.check_leader_reservation(cfg.leader_pid);
                    push_warning_unique(state.warnings, RunWarning::ReapIncomplete);
                }
                Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {}
            },
            ReapAction::SendSignal {
                signal,
                follow_with_cont,
                stop_before_kill,
            } => {
                let targets = plan_signal_targets(
                    &live_non_zombie,
                    Some(cfg.leader_pid),
                    tree.session_confirmed,
                    cfg.excluded_pids,
                );

                if stop_before_kill {
                    record_signal_once(state.signals_sent, Signal::Stop);
                    dispatch_signal_targets(control, &targets, Signal::Stop, cfg.excluded_pids);
                    let fresh_targets = match scan_live_non_zombie(
                        table,
                        tree,
                        cfg.run_id,
                        cfg.supervisor_pid,
                        cfg.preexisting_children,
                        cfg.excluded_pids,
                        true,
                    ) {
                        Some(fresh) => plan_signal_targets(
                            &fresh,
                            Some(cfg.leader_pid),
                            tree.session_confirmed,
                            cfg.excluded_pids,
                        ),
                        None => {
                            push_warning_unique(state.warnings, RunWarning::ReapIncomplete);
                            targets.clone()
                        }
                    };
                    record_signal_once(state.signals_sent, Signal::Kill);
                    dispatch_signal_targets(
                        control,
                        &fresh_targets,
                        Signal::Kill,
                        cfg.excluded_pids,
                    );
                } else {
                    record_signal_once(state.signals_sent, signal);
                    dispatch_signal_targets(control, &targets, signal, cfg.excluded_pids);
                    if follow_with_cont {
                        record_signal_once(state.signals_sent, Signal::Continue);
                        dispatch_signal_targets(
                            control,
                            &targets,
                            Signal::Continue,
                            cfg.excluded_pids,
                        );
                    }
                }
                reap_state.record_signal_sent(signal, now);
            }
            ReapAction::Incomplete { .. } => {
                for p in &live_non_zombie {
                    state.survivor_entries.push(ReapProcessEntry {
                        pid: p.id.pid,
                        name: p.name.to_string_lossy().into_owned(),
                        status: None,
                    });
                }
                break;
            }
        }
    }
}

fn guardian_stall_threshold() -> Duration {
    #[cfg(feature = "test-hooks")]
    if let Ok(ms_str) = std::env::var("RUNLEASH_TEST_STALL_THRESHOLD_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            return Duration::from_millis(ms);
        }
    }
    DEFAULT_GUARDIAN_STALL_THRESHOLD
}

fn guardian_shutdown_wait() -> Duration {
    #[cfg(feature = "test-hooks")]
    if let Ok(ms_str) = std::env::var("RUNLEASH_TEST_GUARDIAN_WAIT_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            return Duration::from_millis(ms);
        }
    }
    DEFAULT_GUARDIAN_SHUTDOWN_WAIT
}

enum GuardianReadyError {
    Cancelled(i32),
    Failed(io::Error),
}

fn wait_for_guardian_ready(
    ready_read: std::os::fd::BorrowedFd<'_>,
    timeout: Duration,
    signal_pipe: &mut SignalPipe,
) -> Result<(), GuardianReadyError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(sig) = signal_pipe.try_recv() {
            return Err(GuardianReadyError::Cancelled(sig));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(GuardianReadyError::Failed(io::Error::new(
                io::ErrorKind::TimedOut,
                "guardian did not signal readiness within 5s",
            )));
        }
        let rem_ms = deadline.saturating_duration_since(now).as_millis();
        let slice = i32::try_from(rem_ms).unwrap_or(50).clamp(1, 50);
        let status = poll_readable(ready_read, slice).map_err(GuardianReadyError::Failed)?;
        if status.ready || status.hup || status.err {
            let mut byte = [0u8; 1];
            let n = read_fd(ready_read, &mut byte).map_err(GuardianReadyError::Failed)?;
            if n == 1 {
                return Ok(());
            }
            return Err(GuardianReadyError::Failed(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "guardian closed ready pipe before signalling ready",
            )));
        }
    }
}

fn wait_or_kill_guardian(guardian_pid: i32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        match reap_child_pid(guardian_pid, true) {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(_) => return,
        }
        if Instant::now() >= deadline {
            let _ = sigkill_direct_child(guardian_pid);
            let _ = reap_child_pid(guardian_pid, false);
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Safely removes an unstarted `runs/<run_id>` directory on early setup abort.
///
/// Acquires `admission.lock` briefly and deletes `runs/<run_id>` via descriptor-based
/// `SafeFs::remove_tree` BEFORE releasing `run.lock` (owned by `slot_lease`), so no
/// concurrent waiter or `status` reader can ever observe an unlocked or half-removed
/// run directory. If removal fails, finalizes `phase.finished` before dropping `slot_lease`.
fn discard_unstarted_run_dir(layout: &StateLayout, run_id: &str, slot_lease: SlotLease) {
    let admission_lock = acquire_short_admission_lock(layout);
    let remove_ok = remove_run_dir_safe(layout, &UnixSafeFs, run_id).is_ok();
    if !remove_ok {
        let _ = transition_phase(slot_lease.run_dir(), RunPhase::Running, RunPhase::Finished);
    }
    drop(slot_lease);
    drop(admission_lock);
}

fn acquire_short_admission_lock(layout: &StateLayout) -> Option<FileLock> {
    let path = layout.admission_lock_path();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match FileLock::try_lock_exclusive(&path) {
            Ok(Some(lock)) => return Some(lock),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn abort_setup_after_run_dir(
    req: &SupervisorRequest,
    run_dir: &Path,
    run_tmp: &crate::tmpdir::RunTmpDir,
    slot_lease: SlotLease,
    run_id: String,
    receipt_command: Vec<String>,
    queued_at: String,
    queue_ms: u64,
    limits_doc: RunLimitsDoc,
    mut warnings: Vec<RunWarning>,
    msg: &str,
) -> SupervisorResult {
    write_stderr_line(format!("runleash: {msg}"));
    if !req.keep_tmp && remove_run_tmp_dir(&UnixSafeFs, &run_tmp.path, run_tmp.id).is_err() {
        push_warning_unique(&mut warnings, RunWarning::CleanupFailed);
    }
    remove_reserve(run_dir);
    let mut receipt = build_not_started_receipt(
        run_id,
        req.runleash_version.clone(),
        req.label.clone(),
        receipt_command,
        &req.cwd,
        RunReason::Internal,
        exit_code::INTERNAL,
        queued_at,
        format_utc_rfc3339(SystemTime::now()),
        queue_ms,
        limits_doc,
        warnings,
    );
    if let Some(ref copy_path) = req.receipt_copy_path {
        if write_receipt_no_replace(&UnixSafeFs, copy_path, &receipt)
            .map(|o| o != ReceiptWriteOutcome::Written)
            .unwrap_or(true)
        {
            push_warning_unique(&mut receipt.warnings, RunWarning::ReceiptCopyFailed);
        }
    }
    let receipt_path = run_dir.join("receipt.json");
    let stored = match write_receipt_no_replace(&UnixSafeFs, &receipt_path, &receipt) {
        Ok(_) => Some(receipt_path),
        Err(_) => {
            if let Ok(line) = format_stderr_fallback_receipt(&receipt) {
                write_stderr_line(line);
            }
            None
        }
    };
    let _ = transition_phase(run_dir, RunPhase::Running, RunPhase::Finished);
    drop(slot_lease);
    SupervisorResult {
        receipt,
        exit_code: exit_code::INTERNAL,
        receipt_path: stored,
    }
}

fn format_write_blocked_message(context: &str, blocked_path: &Path, source: &io::Error) -> String {
    if is_write_blocked_error(source) {
        format!(
            "{context}: {source}\nrunleash: hint: if running inside a sandbox, allow writes to `{}` or set `hook.mode = \"observe\"` in your global config.",
            blocked_path.display()
        )
    } else {
        format!("{context}: {source}")
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_not_started(
    req: &SupervisorRequest,
    run_id: String,
    receipt_command: Vec<String>,
    reason: RunReason,
    code: i32,
    queued_at: String,
    queue_ms: u64,
    limits_doc: RunLimitsDoc,
    warnings: Vec<RunWarning>,
) -> SupervisorResult {
    let mut receipt = build_not_started_receipt(
        run_id,
        req.runleash_version.clone(),
        req.label.clone(),
        receipt_command,
        &req.cwd,
        reason,
        code,
        queued_at,
        format_utc_rfc3339(SystemTime::now()),
        queue_ms,
        limits_doc,
        warnings,
    );
    if let Some(ref copy_path) = req.receipt_copy_path {
        if write_receipt_no_replace(&UnixSafeFs, copy_path, &receipt)
            .map(|o| o != ReceiptWriteOutcome::Written)
            .unwrap_or(true)
        {
            push_warning_unique(&mut receipt.warnings, RunWarning::ReceiptCopyFailed);
        }
    }
    SupervisorResult {
        receipt,
        exit_code: code,
        receipt_path: None,
    }
}

fn collect_direct_children(table: &dyn ProcessTable, supervisor_pid: i32) -> HashSet<ProcId> {
    let Ok(snap) = table.snapshot() else {
        return HashSet::new();
    };
    snap.into_iter()
        .filter(|p| p.ppid == supervisor_pid && p.id.pid > 1)
        .map(|p| p.id)
        .collect()
}

#[cfg(target_os = "linux")]
fn reap_adopted_zombies(
    procs: &[ProcInfo],
    supervisor_pid: i32,
    leader_pid: i32,
    guardian_pid: i32,
) {
    for p in procs {
        if p.zombie
            && p.ppid == supervisor_pid
            && p.id.pid != leader_pid
            && p.id.pid != guardian_pid
            && p.id.pid > 1
        {
            let _ = reap_child_pid(p.id.pid, true);
        }
    }
}

/// Every supervisor scan, including linger and post-kill passes, goes through
/// this publisher. Neither recovery path may miss helpers first seen after exit.
struct SupervisorTree<'a> {
    processes: TrackedTree,
    session_confirmed: bool,
    record: PersistedRunRecord,
    run_dir: &'a Path,
    run_start: Instant,
    writer: Option<&'a GuardianWriterHandle>,
    relay: Option<&'a RelayHandle>,
    dirty: bool,
}

impl SupervisorTree<'_> {
    fn check_leader_reservation(&mut self, pid: i32) {
        // ECHILD means we can no longer rely on a reserved PID to signal the group.
        self.session_confirmed &= try_wait_child_nowait(pid).is_ok();
    }

    fn update(
        &mut self,
        snapshot: &[ProcInfo],
        table: &dyn ProcessTable,
        opts: &TreeScanOptions<'_>,
    ) -> TreeUpdate {
        let update = self.processes.update(snapshot, table, opts);
        if !update.newly_tracked.is_empty() || !update.retired.is_empty() {
            if let Some(writer) = self.writer {
                writer.send_procs(&update);
            }
            self.record.tracked = self
                .processes
                .tracked
                .iter()
                .copied()
                .filter(|id| id.start.is_some())
                .collect();
            self.record.tracked.sort_unstable_by_key(|id| id.pid);
            self.dirty = true;
        }
        if self.dirty {
            let _ = self.persist();
        }
        update
    }

    fn persist(&mut self) -> io::Result<()> {
        self.record.base.elapsed_ms =
            Some(u64::try_from(self.run_start.elapsed().as_millis()).unwrap_or(u64::MAX));
        if let Some(relay) = self.relay {
            self.record.log_bytes = relay.log_bytes();
            self.record.log_truncated = relay.truncated();
        }
        self.record.write_to_dir(self.run_dir)?;
        self.dirty = false;
        Ok(())
    }
}

fn scan_live_non_zombie(
    table: &dyn ProcessTable,
    tree: &mut SupervisorTree<'_>,
    run_id: &str,
    supervisor_pid: i32,
    preexisting_children: &HashSet<ProcId>,
    excluded_pids: &HashSet<i32>,
    scan_markers: bool,
) -> Option<Vec<ProcInfo>> {
    let snapshot = table.snapshot().ok()?;
    let opts = TreeScanOptions {
        run_id: Some(OsStr::new(run_id)),
        scan_markers,
        session_confirmed: tree.session_confirmed,
        supervisor_pid: cfg!(target_os = "linux").then_some(supervisor_pid),
        preexisting_supervisor_children: preexisting_children,
        excluded_pids,
    };
    let update = tree.update(&snapshot, table, &opts);
    // Keep reaping verified targets. If only unresolved identities remain, use
    // the inconclusive-scan path instead of declaring the tree empty.
    if update.live_non_zombie.is_empty() && !update.unresolved.is_empty() {
        return None;
    }
    Some(update.live_non_zombie)
}

fn build_watched_disk_paths(cwd: &Path, state_dir: &Path, tmp_path: Option<&Path>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    push_unique(cwd.to_path_buf());
    if let Some(anc) = nearest_existing_ancestor(state_dir) {
        push_unique(anc);
    }
    if let Some(tmp) = tmp_path {
        if let Some(anc) = nearest_existing_ancestor(tmp) {
            push_unique(anc);
        }
    }
    paths
}

fn nearest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if fs::metadata(p).is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn measure_min_disk_free(system: &dyn SystemProbe, paths: &[PathBuf]) -> Option<u64> {
    let mut min_free: Option<u64> = None;
    for path in paths {
        if let Ok(free) = system.disk_free(path) {
            min_free = Some(min_free.map_or(free, |cur| cur.min(free)));
        }
    }
    min_free
}

fn check_disk_floor_violation(
    system: &dyn SystemProbe,
    paths: &[PathBuf],
    floor: u64,
) -> Option<(PathBuf, u64)> {
    for path in paths {
        if let Ok(free) = system.disk_free(path) {
            if free < floor {
                return Some((path.clone(), free));
            }
        }
    }
    None
}

fn evaluate_admission_capacity(
    system: &dyn SystemProbe,
    watch_paths: &[PathBuf],
    config: &Config,
) -> CapacityDecision {
    if config.run.disk_floor_bytes > 0 {
        if let Some((path, free)) =
            check_disk_floor_violation(system, watch_paths, config.run.disk_floor_bytes)
        {
            return CapacityDecision::DiskFloor(format!(
                "free disk on `{}` is {} (floor {})",
                path.display(),
                format_size(free),
                format_size(config.run.disk_floor_bytes)
            ));
        }
    }

    let scopes = match system.memory_scopes() {
        Ok(s) => s,
        Err(err) => {
            return CapacityDecision::Hold(format!("memory scopes unavailable: {err}"));
        }
    };
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);
    let disk_free = measure_min_disk_free(system, watch_paths).unwrap_or(u64::MAX);

    let readings = Readings {
        scopes,
        disk_free_bytes: disk_free,
        slots: SlotCounts {
            active: 0,
            total: config.slots.count.max(1),
            waiting: 0,
        },
        active_agents: 0,
    };
    let policy = CheckPolicy {
        target: CheckFor::Run,
        disk_floor_bytes: config.run.disk_floor_bytes,
        max_agents: resolve_max_agents(config.check.max_agents, ram_bytes),
        max_swap: config.check.max_swap,
    };

    let verdict = decide_capacity(&readings, &policy);
    if verdict.verdict == CheckVerdict::Go {
        return CapacityDecision::Go;
    }

    for reason in &verdict.reasons {
        if reason.code == CheckReason::DiskFloor {
            return CapacityDecision::DiskFloor(reason.message.clone());
        }
    }
    let msg = verdict
        .reasons
        .first()
        .map_or_else(|| "capacity HOLD".to_owned(), |r| r.message.clone());
    CapacityDecision::Hold(msg)
}

fn is_system_pressure_critical(system: &dyn SystemProbe) -> bool {
    let Ok(scopes) = system.memory_scopes() else {
        return false;
    };
    scopes
        .iter()
        .any(|scope| scope_pressure_level(scope) == Some(PressureLevel::Critical))
}

fn record_signal_once(signals: &mut Vec<Signal>, sig: Signal) {
    if !signals.contains(&sig) {
        signals.push(sig);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::traits::{CommandLine, RunMarker};
    use std::sync::atomic::{AtomicUsize, Ordering};

    type RecordedSignal = (Option<i32>, Option<ProcId>, Signal);

    struct FakeEscapeeOs {
        run_id: OsString,
        procs: Mutex<Vec<ProcInfo>>,
        /// Queued escapees revealed one at a time once `procs` becomes empty (after a reap pass).
        pending_escapees: Mutex<VecDeque<ProcInfo>>,
        /// Signals recorded as `(pgid, individual_id, signal)`.
        signals: Mutex<Vec<RecordedSignal>>,
        /// Number of `snapshot()` calls observed.
        snapshot_calls: AtomicUsize,
        /// A live PID visible only through lookup, omitted from enumeration.
        omitted_pid: Option<i32>,
    }

    impl FakeEscapeeOs {
        fn new(run_id: &str, initial: Vec<ProcInfo>, escapees: Vec<ProcInfo>) -> Self {
            Self {
                run_id: OsString::from(run_id),
                procs: Mutex::new(initial),
                pending_escapees: Mutex::new(VecDeque::from(escapees)),
                signals: Mutex::new(Vec::new()),
                snapshot_calls: AtomicUsize::new(0),
                omitted_pid: None,
            }
        }
    }

    impl ProcessTable for FakeEscapeeOs {
        fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
            let call = self.snapshot_calls.fetch_add(1, Ordering::SeqCst);
            let mut procs = self.procs.lock().unwrap();
            // Once the first pass finishes and its empty scan triggers `post_check`, reveal the
            // next escaped process on that `post_check` scan (which happens right after an empty
            // scan when `procs.is_empty()`).
            if procs.is_empty() && call > 0 {
                // Only reveal on every second empty scan so `ReapAction::Finished` triggers
                // on the first empty scan, and `post_check` immediately sees the escapee.
                let mut pending = self.pending_escapees.lock().unwrap();
                if let Some(next_esc) = pending.front() {
                    if next_esc.ppid == -1 {
                        // Sentinel meaning: already staged on the prior empty scan; reveal now!
                        let mut revealed = pending.pop_front().unwrap();
                        revealed.ppid = 1;
                        procs.push(revealed);
                    } else {
                        // Mark ready for the very next snapshot (the post_check scan).
                        pending.front_mut().unwrap().ppid = -1;
                    }
                }
            }
            let mut snapshot = procs.clone();
            snapshot.retain(|proc| Some(proc.id.pid) != self.omitted_pid);
            Ok(snapshot)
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

        fn run_marker(&self, id: ProcId) -> RunMarker {
            let procs = self.procs.lock().unwrap();
            if procs.iter().any(|p| p.id == id) {
                RunMarker::Value(self.run_id.clone())
            } else {
                RunMarker::Unreadable
            }
        }

        fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
            Ok(false)
        }

        fn command(&self, _id: ProcId) -> Option<CommandLine> {
            None
        }
    }

    impl ProcessControl for FakeEscapeeOs {
        fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
            self.signals
                .lock()
                .unwrap()
                .push((Some(pgid), None, signal));
            if signal == Signal::Kill {
                self.procs.lock().unwrap().retain(|p| p.pgid != pgid);
            }
            Ok(())
        }

        fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError> {
            self.signals.lock().unwrap().push((None, Some(id), signal));
            if signal == Signal::Kill {
                self.procs.lock().unwrap().retain(|p| p.id != id);
            }
            Ok(())
        }
    }

    fn test_tree(leader: ProcId, dir: &Path) -> SupervisorTree<'_> {
        let record = serde_json::from_value(serde_json::json!({
            "run_id": "test",
            "cwd": "/tmp",
            "leader": leader,
            "tracked": [leader],
        }))
        .unwrap();
        SupervisorTree {
            processes: TrackedTree::new(leader),
            session_confirmed: true,
            record,
            run_dir: dir,
            run_start: Instant::now(),
            writer: None,
            relay: None,
            dirty: false,
        }
    }

    #[test]
    fn watcher_reports_wait_errors_even_without_a_timeout() {
        let (tx, rx) = mpsc::channel();
        let pid = i32::try_from(std::process::id()).unwrap();
        let handle = watch_child(pid, "wait", &tx, |_| SupervisorEvent::GuardianExited);
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(2)),
            Ok(SupervisorEvent::WatchFailed)
        ));
        handle.unwrap().join().unwrap();
    }

    #[test]
    fn r2_linger_scan_publishes_a_new_helper_to_guardian_and_run_json() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let helper = ProcId {
            pid: 501,
            start: Some(1001),
        };
        let os = FakeEscapeeOs::new(
            "test",
            vec![ProcInfo {
                id: helper,
                ppid: 1,
                pgid: leader.pid,
                sid: leader.pid,
                uid: 1000,
                name: "helper".into(),
                zombie: false,
            }],
            Vec::new(),
        );
        let (read, write) = cloexec_pipe().unwrap();
        let (tx, _rx) = mpsc::channel();
        let writer = GuardianWriterHandle::spawn(write, tx, Duration::from_secs(1), None).unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let mut tree = test_tree(leader, dir.path());
        tree.writer = Some(&writer);
        let excluded = HashSet::from([100, 101]);
        let live = scan_live_non_zombie(
            &os,
            &mut tree,
            "test",
            100,
            &HashSet::new(),
            &excluded,
            false,
        )
        .unwrap();
        assert_eq!(live[0].id, helper);
        let saved = PersistedRunRecord::read_from_dir(dir.path()).unwrap();
        assert_eq!(saved.tracked, [helper]);
        writer.finish_with_done(Duration::from_secs(1));
        let mut frames = String::new();
        io::Read::read_to_string(&mut fs::File::from(read), &mut frames).unwrap();
        assert!(frames.contains(&ControlFrame::Proc(helper).encode()));
    }

    #[test]
    fn reap_loop_signals_post_reap_rule4_escapee_discovered_after_kill_stage() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let escapee = ProcId {
            pid: 900,
            start: Some(2000),
        };
        let mut os = FakeEscapeeOs::new(
            "RUN-TEST-1",
            vec![ProcInfo {
                id: leader,
                ppid: 100,
                pgid: 500,
                sid: 500,
                uid: 1000,
                name: OsString::from("leader"),
                zombie: false,
            }],
            vec![ProcInfo {
                id: escapee,
                ppid: 1,
                pgid: 900, // Escaped into its own session/pgrp; only Rule 4 finds it!
                sid: 900,
                uid: 1000,
                name: OsString::from("escapee"),
                zombie: false,
            }],
        );
        os.omitted_pid = Some(leader.pid);

        let dir = tempfile::TempDir::new().unwrap();
        let mut tree = test_tree(leader, dir.path());
        let (_tx, rx) = mpsc::channel();
        let preexisting = HashSet::new();
        let excluded = HashSet::from([100, 101]);
        let cfg = ReapLoopConfig {
            run_id: "RUN-TEST-1",
            supervisor_pid: 100,
            leader_pid: 500,
            guardian_pid: 101,
            preexisting_children: &preexisting,
            excluded_pids: &excluded,
            interrupt_grace: Duration::from_millis(10),
            terminate_grace: Duration::from_millis(10),
            kill_grace: Duration::from_millis(20),
            immediate_kill: false,
        };
        let mut first_cancel_sig = None;
        let mut leader_exit = None;
        let mut guardian_reaped = false;
        let mut warnings = Vec::new();
        let mut signals_sent = Vec::new();
        let mut survivor_entries = Vec::new();
        let mut state = ReapLoopState {
            first_cancel_sig: &mut first_cancel_sig,
            leader_exit: &mut leader_exit,
            guardian_reaped: &mut guardian_reaped,
            warnings: &mut warnings,
            signals_sent: &mut signals_sent,
            survivor_entries: &mut survivor_entries,
        };

        run_supervisor_reap_loop(&os, &os, &mut tree, &rx, &cfg, &mut state);

        assert!(
            survivor_entries.is_empty(),
            "post-reap escapee should be signalled and reaped, not left as survivor: {survivor_entries:?}"
        );
        let recorded = os.signals.lock().unwrap();
        assert!(recorded.contains(&(Some(leader.pid), None, Signal::Kill)));
        assert!(
            recorded
                .iter()
                .any(|&(_, id, sig)| id == Some(escapee) && sig == Signal::Kill),
            "expected individual SIGKILL to post-reap escapee {escapee:?}, got: {recorded:?}"
        );
    }

    #[test]
    fn reap_loop_bounds_extra_post_reap_escapee_passes() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let escapees: Vec<ProcInfo> = (0..(MAX_EXTRA_ESCAPEE_PASSES + 2))
            .map(|i| {
                let p = 900 + i32::try_from(i).unwrap();
                ProcInfo {
                    id: ProcId {
                        pid: p,
                        start: Some(2000 + u64::try_from(i).unwrap()),
                    },
                    ppid: 1,
                    pgid: p,
                    sid: p,
                    uid: 1000,
                    name: OsString::from(format!("esc-{i}")),
                    zombie: false,
                }
            })
            .collect();

        let os = FakeEscapeeOs::new(
            "RUN-TEST-BOUND",
            vec![ProcInfo {
                id: leader,
                ppid: 100,
                pgid: 500,
                sid: 500,
                uid: 1000,
                name: OsString::from("leader"),
                zombie: false,
            }],
            escapees,
        );

        let dir = tempfile::TempDir::new().unwrap();
        let mut tree = test_tree(leader, dir.path());
        let (_tx, rx) = mpsc::channel();
        let preexisting = HashSet::new();
        let excluded = HashSet::from([100, 101]);
        let cfg = ReapLoopConfig {
            run_id: "RUN-TEST-BOUND",
            supervisor_pid: 100,
            leader_pid: 500,
            guardian_pid: 101,
            preexisting_children: &preexisting,
            excluded_pids: &excluded,
            interrupt_grace: Duration::from_millis(5),
            terminate_grace: Duration::from_millis(5),
            kill_grace: Duration::from_millis(10),
            immediate_kill: true,
        };
        let mut first_cancel_sig = None;
        let mut leader_exit = None;
        let mut guardian_reaped = false;
        let mut warnings = Vec::new();
        let mut signals_sent = Vec::new();
        let mut survivor_entries = Vec::new();
        let mut state = ReapLoopState {
            first_cancel_sig: &mut first_cancel_sig,
            leader_exit: &mut leader_exit,
            guardian_reaped: &mut guardian_reaped,
            warnings: &mut warnings,
            signals_sent: &mut signals_sent,
            survivor_entries: &mut survivor_entries,
        };

        run_supervisor_reap_loop(&os, &os, &mut tree, &rx, &cfg, &mut state);

        assert_eq!(
            survivor_entries.len(),
            1,
            "loop must stop after MAX_EXTRA_ESCAPEE_PASSES and report remaining escapee as survivor"
        );
        assert_eq!(
            survivor_entries[0].pid,
            900 + i32::try_from(MAX_EXTRA_ESCAPEE_PASSES).unwrap()
        );
    }

    #[test]
    fn write_blocked_diagnostic_adds_sandbox_hint_only_for_permission_or_readonly_errors() {
        let path = Path::new("/blocked/state");

        let perm = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
        let msg_perm = format_write_blocked_message("failed to init", path, &perm);
        assert!(msg_perm.contains("/blocked/state"));
        assert!(msg_perm.contains("hook.mode = \"observe\""));

        let ro = io::Error::new(io::ErrorKind::ReadOnlyFilesystem, "read-only");
        let msg_ro = format_write_blocked_message("failed to init", path, &ro);
        assert!(msg_ro.contains("/blocked/state"));
        assert!(msg_ro.contains("hook.mode = \"observe\""));

        let other = io::Error::new(io::ErrorKind::NotFound, "missing");
        let msg_other = format_write_blocked_message("failed to init", path, &other);
        assert!(msg_other.contains("failed to init"));
        assert!(!msg_other.contains("hook.mode = \"observe\""));
    }
}
