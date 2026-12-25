//! Read-only status snapshot collection for `runleash status` (section 3.6).
//!
//! Strictly read-only: never creates a missing state directory, lock files, or any
//! other files on disk.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use runleash_core::capacity::{
    CheckFor, CheckPolicy, Readings, build_check_report, resolve_max_agents, smallest_scope_total,
};
use runleash_core::config::Config;
use runleash_core::schema::STATUS_SCHEMA_V1;
use runleash_core::schema::run::{ReapProcessEntry, RunReceipt};
use runleash_core::schema::status::{
    ActiveRunDoc, OrphanedRunDoc, RecentRunDoc, StatusReportDoc, WaitingRunDoc,
};
use runleash_core::traits::{ProcId, ProcInfo, ProcessTable, SlotCounts, SystemProbe};
use runleash_core::tree::{SessionCheckContext, TrackedTree, boot_id_matches};
use runleash_sys::unix::flock::{is_flock_unsupported, is_locked_by_other};
use runleash_sys::unix::spawn::boot_id;

use crate::guardian::PersistedRunRecord;
use crate::live_runs::{
    acquire_shared_admission_lock_if_initialized, count_locked_slots, live_slot_limit,
    scan_live_waiters,
};
use crate::receipt::{encode_json_path, format_utc_rfc3339};
use crate::state::{
    RunPhase, StateLayout, parse_utc_rfc3339, read_phase_in_dir, read_regular_capped,
    read_run_record,
};

/// Default number of recent finished runs returned when `--recent` is omitted.
pub const DEFAULT_RECENT_LIMIT: usize = 10;

/// Maximum receipt size read while collecting recent runs (1 MiB).
const MAX_RECEIPT_BYTES: usize = 1024 * 1024;

/// Fallback RAM size (16 GiB) when no memory scope reports a positive total.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Parameters for collecting a read-only state snapshot.
#[derive(Clone, Debug)]
pub struct StatusOptions<'a> {
    pub state_dir: &'a Path,
    pub configured_slots: usize,
    pub recent_limit: usize,
    pub now: SystemTime,
    pub current_boot: Option<&'a str>,
}

/// Consistent read-only state-directory portion of `runleash status`.
#[derive(Clone, Debug)]
pub struct StateStatusSnapshot {
    pub slots: SlotCounts,
    pub active: Vec<ActiveRunDoc>,
    pub waiting: Vec<WaitingRunDoc>,
    pub recent: Vec<RecentRunDoc>,
    pub orphaned: Vec<OrphanedRunDoc>,
    pub warnings: Vec<String>,
}

/// Collects active, waiting, recent, and orphaned runs strictly read-only from `state_dir`.
///
/// - If `state_dir` does not exist yet, returns empty lists and zero active/waiting counts
///   without creating any directory or file.
/// - If `state_dir` exists and is unreadable or not a directory, returns an `io::Error`.
pub fn collect_state_status(
    opts: &StatusOptions<'_>,
    table: &dyn ProcessTable,
) -> io::Result<StateStatusSnapshot> {
    let layout = StateLayout::new(opts.state_dir.to_path_buf());

    match fs::symlink_metadata(&layout.root) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok(StateStatusSnapshot {
                slots: SlotCounts {
                    active: 0,
                    total: opts.configured_slots,
                    waiting: 0,
                },
                active: Vec::new(),
                waiting: Vec::new(),
                recent: Vec::new(),
                orphaned: Vec::new(),
                warnings: Vec::new(),
            });
        }
        Ok(meta) if !meta.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("state path `{}` is not a directory", layout.root.display()),
            ));
        }
        Ok(_) => {
            // Confirm directory is readable so `chmod 000` fails with exit 125 (section 3.2).
            let _ = fs::read_dir(&layout.root)?;
        }
        Err(err) => return Err(err),
    }

    let _shared = acquire_shared_admission_lock_if_initialized(&layout)?;
    let mut warnings = Vec::new();

    let active_slots = count_locked_slots(&layout)?;
    let total = live_slot_limit(
        &layout,
        opts.configured_slots,
        active_slots,
        &HashSet::new(),
        &mut warnings,
    )?;
    let (waiting_count, waiting_tickets) = scan_live_waiters(&layout, &mut warnings)?;

    let now_ms = opts
        .now
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let waiting: Vec<WaitingRunDoc> = waiting_tickets
        .into_iter()
        .enumerate()
        .map(|(idx, ticket_info)| {
            let cwd_path = ticket_info.record.cwd_path();
            let (cwd, cwd_b64) = encode_json_path(&cwd_path);
            WaitingRunDoc {
                position: idx + 1,
                ticket: ticket_info.ticket,
                run_id: ticket_info.record.run_id,
                label: ticket_info.record.label,
                cwd,
                cwd_b64,
                waited_ms: now_ms.saturating_sub(ticket_info.record.queued_at_ms),
            }
        })
        .collect();

    let (active, recent, orphaned) = scan_runs_for_status(
        &layout,
        opts.recent_limit,
        opts.now,
        opts.current_boot,
        table,
        &mut warnings,
    )?;

    Ok(StateStatusSnapshot {
        slots: SlotCounts {
            active: active_slots,
            total,
            waiting: waiting_count,
        },
        active,
        waiting,
        recent,
        orphaned,
        warnings,
    })
}

/// Collects a full `runleash.status/v1` document using injected probes and config.
#[allow(clippy::too_many_arguments)]
pub fn collect_status_with_probes(
    opts: &StatusOptions<'_>,
    config: &Config,
    system: &dyn SystemProbe,
    table: &dyn ProcessTable,
    watch_paths: &[PathBuf],
    active_agents: usize,
    extra_degraded: &[&str],
) -> io::Result<StatusReportDoc> {
    let state = collect_state_status(opts, table)?;
    let scopes = system.memory_scopes().unwrap_or_default();
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);

    let disk_free = if watch_paths.is_empty() {
        None
    } else {
        let mut min_free: Option<u64> = None;
        let mut failed = false;
        for path in watch_paths {
            match system.disk_free(path) {
                Ok(bytes) => {
                    min_free = Some(match min_free {
                        Some(cur) => cur.min(bytes),
                        None => bytes,
                    });
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed { None } else { min_free }
    };

    let readings = Readings {
        scopes,
        disk_free_bytes: disk_free.unwrap_or(u64::MAX),
        slots: state.slots,
        active_agents,
    };
    let policy = CheckPolicy {
        target: CheckFor::Agent,
        disk_floor_bytes: config.run.disk_floor_bytes,
        max_agents: resolve_max_agents(config.check.max_agents, ram_bytes),
        max_swap: config.check.max_swap,
    };

    let check = build_check_report(&readings, disk_free, &policy, extra_degraded);
    Ok(StatusReportDoc {
        schema: STATUS_SCHEMA_V1.to_owned(),
        system: check.readings,
        active: state.active,
        waiting: state.waiting,
        recent: state.recent,
        orphaned: state.orphaned,
        degraded: check.degraded,
    })
}

/// Convenience entry point collecting a `runleash.status/v1` document using platform
/// default probes and default machine configuration.
pub fn collect_status(state_dir: &Path, recent_limit: usize) -> io::Result<StatusReportDoc> {
    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "linux")]
    let table = runleash_sys::linux::process::LinuxProcessTable;

    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;
    #[cfg(target_os = "macos")]
    let table = runleash_sys::macos::process::MacOsProcessTable;

    let scopes = system.memory_scopes().unwrap_or_default();
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);
    let config = Config::defaults_for_ram_bytes(ram_bytes);
    let current_boot = boot_id().ok();
    let mut watch_paths = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        watch_paths.push(cwd);
    }
    if let Some(ancestor) = nearest_existing_ancestor(state_dir) {
        if !watch_paths.contains(&ancestor) {
            watch_paths.push(ancestor);
        }
    }

    let opts = StatusOptions {
        state_dir,
        configured_slots: config.slots.count,
        recent_limit,
        now: SystemTime::now(),
        current_boot: current_boot.as_deref(),
    };
    collect_status_with_probes(&opts, &config, &system, &table, &watch_paths, 0, &[])
}

type RunsStatusParts = (Vec<ActiveRunDoc>, Vec<RecentRunDoc>, Vec<OrphanedRunDoc>);

fn scan_runs_for_status(
    layout: &StateLayout,
    recent_limit: usize,
    now: SystemTime,
    current_boot: Option<&str>,
    table: &dyn ProcessTable,
    warnings: &mut Vec<String>,
) -> io::Result<RunsStatusParts> {
    let runs_dir = layout.runs_dir();
    let entries = match fs::read_dir(&runs_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        }
        Err(err) => return Err(err),
    };

    let mut active: Vec<ActiveRunDoc> = Vec::new();
    let mut recent_with_sort: Vec<(u64, String, RecentRunDoc)> = Vec::new();
    let mut orphaned_raw: Vec<(String, PathBuf, Option<RunPhase>)> = Vec::new();

    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let lossy = file_name.to_string_lossy();
        if lossy.starts_with(".tmp.") || lossy.ends_with(".corrupt") {
            continue;
        }
        let run_dir = entry.path();
        let meta = match fs::symlink_metadata(&run_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !meta.file_type().is_dir() {
            continue;
        }

        let run_id = lossy.into_owned();
        match classify_run_dir(run_id, run_dir, now, warnings)? {
            RunDirClassification::Skip => {}
            RunDirClassification::Active(doc) => active.push(doc),
            RunDirClassification::Recent(sort_ts, run_id, doc) => {
                recent_with_sort.push((sort_ts, run_id, doc));
            }
            RunDirClassification::Orphaned(run_id, run_dir, phase) => {
                orphaned_raw.push((run_id, run_dir, phase));
            }
        }
    }

    // Only take a process table snapshot if there is at least one orphaned run to inspect.
    let mut orphaned: Vec<OrphanedRunDoc> = Vec::with_capacity(orphaned_raw.len());
    if !orphaned_raw.is_empty() {
        let snapshot: Option<Vec<ProcInfo>> = table.snapshot().ok();
        for (run_id, run_dir, phase) in orphaned_raw {
            if matches!(fs::symlink_metadata(&run_dir), Err(err) if err.kind() == io::ErrorKind::NotFound)
            {
                continue;
            }
            orphaned.push(build_orphaned_run_doc(
                run_id,
                &run_dir,
                phase,
                current_boot,
                snapshot.as_deref(),
                table,
            ));
        }
    }

    active.sort_by(|a, b| a.slot.cmp(&b.slot).then_with(|| a.run_id.cmp(&b.run_id)));
    orphaned.sort_by(|a, b| a.run_id.cmp(&b.run_id));

    // Recent runs: newest first (descending finished timestamp, tie-breaking by ULID descending).
    recent_with_sort.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let recent: Vec<RecentRunDoc> = recent_with_sort
        .into_iter()
        .take(recent_limit)
        .map(|(_, _, doc)| doc)
        .collect();

    Ok((active, recent, orphaned))
}

#[derive(Debug)]
enum RunDirClassification {
    Skip,
    Active(ActiveRunDoc),
    Recent(u64, String, RecentRunDoc),
    Orphaned(String, PathBuf, Option<RunPhase>),
}

fn classify_run_dir(
    run_id: String,
    run_dir: PathBuf,
    now: SystemTime,
    warnings: &mut Vec<String>,
) -> io::Result<RunDirClassification> {
    let run_lock_path = run_dir.join("run.lock");
    let run_lock_held = match is_locked_by_other(&run_lock_path) {
        Ok(held) => held,
        Err(err) if is_flock_unsupported(&err) => return Err(err),
        Err(err) => {
            warnings.push(format!(
                "failed to probe lock for `{}`: {err}",
                run_lock_path.display()
            ));
            return Ok(RunDirClassification::Skip);
        }
    };
    let phase = match read_phase_in_dir(&run_dir) {
        Ok(p) => p,
        Err(err) => {
            warnings.push(format!(
                "failed to read phase for `{}`: {err}",
                run_dir.display()
            ));
            None
        }
    };

    match phase {
        Some(RunPhase::Finished) => {
            let (sort_ts, doc) = build_recent_run_doc(&run_id, &run_dir);
            Ok(RunDirClassification::Recent(sort_ts, run_id, doc))
        }
        Some(RunPhase::Running) if run_lock_held => {
            Ok(build_active_run_doc(&run_id, &run_dir, now, warnings)
                .map_or(RunDirClassification::Skip, RunDirClassification::Active))
        }
        Some(RunPhase::Reaping) if run_lock_held => {
            // Currently being cleaned by guardian or head waiter; neither active nor orphaned.
            Ok(RunDirClassification::Skip)
        }
        other_phase => {
            // Section 5.3: Non-finished run with free `run.lock` is stale/orphaned.
            // Section 3.3.3: A record that has disappeared entirely is skipped.
            if !run_lock_held {
                if other_phase.is_none() {
                    match fs::symlink_metadata(&run_dir) {
                        Ok(m) if m.file_type().is_dir() => {}
                        Ok(_) => return Ok(RunDirClassification::Skip),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            return Ok(RunDirClassification::Skip);
                        }
                        Err(err) => {
                            warnings.push(format!(
                                "failed to inspect run directory `{}`: {err}",
                                run_dir.display()
                            ));
                            return Ok(RunDirClassification::Skip);
                        }
                    }
                }
                return Ok(RunDirClassification::Orphaned(run_id, run_dir, other_phase));
            }
            Ok(RunDirClassification::Skip)
        }
    }
}

fn build_active_run_doc(
    run_id: &str,
    run_dir: &Path,
    now: SystemTime,
    warnings: &mut Vec<String>,
) -> Option<ActiveRunDoc> {
    if let Ok(persisted) = PersistedRunRecord::read_from_dir(run_dir) {
        let cwd_path = persisted.base.cwd_path();
        let (cwd, cwd_b64) = encode_json_path(&cwd_path);
        let elapsed_ms = persisted
            .base
            .started_at
            .as_deref()
            .and_then(parse_utc_rfc3339)
            .and_then(|start| now.duration_since(start).ok())
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .or(persisted.base.elapsed_ms)
            .unwrap_or(0);
        let memory_cap_bytes = persisted
            .limits
            .as_ref()
            .map(|l| l.memory_bytes)
            .or(persisted.base.memory_cap_bytes)
            .unwrap_or(0);
        return Some(ActiveRunDoc {
            slot: persisted.base.slot.unwrap_or(0),
            run_id: run_id.to_owned(),
            label: persisted.base.label,
            cwd,
            cwd_b64,
            elapsed_ms,
            timeout_ms: persisted.base.timeout_ms,
            memory_now_bytes: persisted.base.memory_now_bytes,
            memory_cap_bytes,
        });
    }

    let record_path = run_dir.join("run.json");
    match read_run_record(&record_path) {
        Ok(base) => {
            let cwd_path = base.cwd_path();
            let (cwd, cwd_b64) = encode_json_path(&cwd_path);
            let elapsed_ms = base
                .started_at
                .as_deref()
                .and_then(parse_utc_rfc3339)
                .and_then(|start| now.duration_since(start).ok())
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .or(base.elapsed_ms)
                .unwrap_or(0);
            Some(ActiveRunDoc {
                slot: base.slot.unwrap_or(0),
                run_id: run_id.to_owned(),
                label: base.label,
                cwd,
                cwd_b64,
                elapsed_ms,
                timeout_ms: base.timeout_ms,
                memory_now_bytes: base.memory_now_bytes,
                memory_cap_bytes: base.memory_cap_bytes.unwrap_or(0),
            })
        }
        Err(err) => {
            warnings.push(format!(
                "failed to read active run record `{}`: {err}",
                record_path.display()
            ));
            None
        }
    }
}

fn build_recent_run_doc(run_id: &str, run_dir: &Path) -> (u64, RecentRunDoc) {
    let receipt_path = run_dir.join("receipt.json");
    if let Ok(bytes) = read_regular_capped(&receipt_path, MAX_RECEIPT_BYTES) {
        if let Ok(receipt) = serde_json::from_slice::<RunReceipt>(&bytes) {
            let sort_ts = parse_utc_rfc3339(&receipt.finished_at)
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            let doc = RecentRunDoc {
                run_id: run_id.to_owned(),
                label: receipt.label,
                outcome: Some(receipt.outcome),
                reason: receipt.reason,
                receipt_missing: false,
                elapsed_ms: Some(receipt.elapsed_ms),
                peak_memory_bytes: receipt.memory.and_then(|m| m.peak_enforced_bytes),
                finished_at: Some(receipt.finished_at),
            };
            return (sort_ts, doc);
        }
    }

    // Section 5.3: A finished run without a valid receipt is NOT stale; show RECEIPT_MISSING.
    let persisted = PersistedRunRecord::read_from_dir(run_dir).ok();
    let label = persisted
        .as_ref()
        .map(|p| p.base.label.clone())
        .or_else(|| {
            read_run_record(&run_dir.join("run.json"))
                .ok()
                .map(|r| r.label)
        })
        .unwrap_or_default();
    let elapsed_ms = persisted.as_ref().and_then(|p| p.base.elapsed_ms);
    let peak_memory_bytes = persisted
        .as_ref()
        .and_then(|p| p.memory.as_ref())
        .and_then(|m| m.peak_enforced_bytes);

    let finished_mtime = fs::symlink_metadata(run_dir.join(RunPhase::Finished.file_name()))
        .ok()
        .and_then(|m| m.modified().ok());
    let sort_ts = finished_mtime
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    let finished_at = finished_mtime.map(format_utc_rfc3339);

    let doc = RecentRunDoc {
        run_id: run_id.to_owned(),
        label,
        outcome: None,
        reason: None,
        receipt_missing: true,
        elapsed_ms,
        peak_memory_bytes,
        finished_at,
    };
    (sort_ts, doc)
}

fn build_orphaned_run_doc(
    run_id: String,
    run_dir: &Path,
    phase: Option<RunPhase>,
    current_boot: Option<&str>,
    snapshot: Option<&[ProcInfo]>,
    table: &dyn ProcessTable,
) -> OrphanedRunDoc {
    let phase_str = phase.map_or("unknown", RunPhase::as_str).to_owned();
    let persisted = PersistedRunRecord::read_from_dir(run_dir).ok();
    let label = persisted
        .as_ref()
        .map(|p| p.base.label.clone())
        .or_else(|| {
            read_run_record(&run_dir.join("run.json"))
                .ok()
                .map(|r| r.label)
        })
        .unwrap_or_default();

    let mut survivors = Vec::new();
    if let (Some(record), Some(snap)) = (persisted.as_ref(), snapshot) {
        let same_boot = boot_id_matches(record.base.boot_id.as_deref(), current_boot);
        if same_boot {
            let leader = record.leader.filter(|l| l.pid > 1);
            let mut stored: HashSet<ProcId> = HashSet::new();
            for &id in &record.tracked {
                if id.pid > 1 && id.start.is_some() {
                    stored.insert(id);
                }
            }
            if let Some(l) = leader {
                if l.start.is_some() {
                    stored.insert(l);
                }
            }

            let mut excluded = HashSet::new();
            let my_pid = i32::try_from(std::process::id()).unwrap_or(0);
            if my_pid > 1 {
                excluded.insert(my_pid);
            }
            if record.supervisor_pid > 1 {
                excluded.insert(record.supervisor_pid);
            }
            if let Some(gpid) = record.guardian_pid {
                if gpid > 1 {
                    excluded.insert(gpid);
                }
            }

            let mut tree = TrackedTree::from_stored(leader, stored.iter().copied());
            let leader_for_ctx = leader.unwrap_or(ProcId {
                pid: 0,
                start: None,
            });
            let ctx = SessionCheckContext {
                leader: leader_for_ctx,
                stored: &stored,
                output_pipes: &record.output_pipes,
                run_id: Some(OsStr::new(&record.base.run_id)),
                excluded_pids: &excluded,
                same_boot: true,
            };
            let scan = tree.update_for_recovery(&ctx, snap, table, true);

            let mut seen_pids = HashSet::new();
            for p in &scan.update.live_non_zombie {
                if seen_pids.insert(p.id.pid) {
                    survivors.push(ReapProcessEntry {
                        pid: p.id.pid,
                        name: p.name.to_string_lossy().into_owned(),
                        status: None,
                    });
                }
            }
            for p in &scan.unverified_session_members {
                if seen_pids.insert(p.id.pid) {
                    survivors.push(ReapProcessEntry {
                        pid: p.id.pid,
                        name: p.name.to_string_lossy().into_owned(),
                        status: Some("unverified".to_owned()),
                    });
                }
            }
        }
    }

    OrphanedRunDoc {
        run_id,
        label,
        phase: phase_str,
        survivors,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::time::Duration;

    use runleash_core::reason::RunOutcome;
    use runleash_core::schema::RUN_SCHEMA_V1;
    use runleash_core::schema::run::{MemoryReceipt, RunLimitsDoc};
    use runleash_core::traits::{CommandLine, PipeId, ProbeError, RunMarker};
    use runleash_sys::unix::flock::FileLock;
    use tempfile::TempDir;

    use crate::state::{RunRecord, TicketRecord, write_initial_phase};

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

    #[test]
    fn status_on_missing_state_dir_is_strictly_read_only_and_returns_empty() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("never-created-state");
        let table = FakeTable::default();
        let snap = collect_state_status(
            &StatusOptions {
                state_dir: &missing,
                configured_slots: 2,
                recent_limit: 10,
                now: SystemTime::now(),
                current_boot: Some("boot-1"),
            },
            &table,
        )
        .unwrap();

        assert!(
            !missing.exists(),
            "status must never create missing state dir"
        );
        assert_eq!(snap.slots.active, 0);
        assert_eq!(snap.slots.total, 2);
        assert_eq!(snap.slots.waiting, 0);
        assert!(snap.active.is_empty());
        assert!(snap.waiting.is_empty());
        assert!(snap.recent.is_empty());
        assert!(snap.orphaned.is_empty());
    }

    #[test]
    fn status_classifies_active_waiting_recent_missing_receipt_and_orphaned_runs() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        let now = UNIX_EPOCH + Duration::from_secs(1_768_471_260); // 2026-01-15T10:01:00Z

        // 1. Active run (locked run.lock + phase.running + slot 0 locked).
        let _slot0 = FileLock::try_lock_exclusive(&layout.slot_lock_path(0))
            .unwrap()
            .unwrap();
        let active_dir = layout.try_run_dir("01ACTIVE").unwrap();
        fs::create_dir(&active_dir).unwrap();
        write_initial_phase(&active_dir).unwrap();
        let mut active_base = RunRecord::new(
            "01ACTIVE".to_owned(),
            "cargo test".to_owned(),
            Path::new("/work/app"),
            Some(0),
        );
        active_base.slot_count = Some(1);
        active_base.started_at = Some("2026-01-15T10:00:00Z".to_owned());
        active_base.memory_cap_bytes = Some(4 * 1024 * 1024 * 1024);
        active_base.memory_now_bytes = Some(512 * 1024 * 1024);
        active_base.timeout_ms = Some(1_800_000);
        layout.write_run_record(&active_dir, &active_base).unwrap();
        let _active_lock = FileLock::try_lock_exclusive(&active_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        // 2. Waiting ticket (locked ticket file).
        let ticket_path = layout.ticket_path(7);
        let ticket_json = serde_json::to_vec(&TicketRecord::new(
            7,
            "01WAIT01".to_owned(),
            std::process::id(),
            "npm test".to_owned(),
            Path::new("/work/web"),
            (1_768_471_260 - 15) * 1000,
        ))
        .unwrap();
        let _ticket_lock = FileLock::create_locked_atomic(&ticket_path, &ticket_json).unwrap();

        // 3. Finished run WITH valid receipt.
        let ok_dir = layout.try_run_dir("01DONEOK").unwrap();
        fs::create_dir(&ok_dir).unwrap();
        fs::write(ok_dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        let receipt = RunReceipt {
            schema: RUN_SCHEMA_V1.to_owned(),
            run_id: "01DONEOK".to_owned(),
            runleash_version: "0.1.0".to_owned(),
            label: "pytest".to_owned(),
            command: vec!["pytest".to_owned()],
            cwd: "/work/py".to_owned(),
            cwd_b64: None,
            outcome: RunOutcome::Success,
            reason: None,
            exit_code: Some(0),
            workload: None,
            queued_at: "2026-01-15T09:58:00Z".to_owned(),
            started_at: Some("2026-01-15T09:58:00Z".to_owned()),
            finished_at: "2026-01-15T09:59:00Z".to_owned(),
            queue_ms: 0,
            elapsed_ms: 60_000,
            slot: Some(0),
            limits: RunLimitsDoc {
                memory_bytes: 1024,
                timeout_ms: None,
                disk_floor_bytes: 0,
                log_cap_bytes: 0,
            },
            memory: Some(MemoryReceipt {
                peak_enforced_bytes: Some(256 * 1024 * 1024),
                peak_sum_bytes: Some(256 * 1024 * 1024),
                peak_process_bytes: Some(256 * 1024 * 1024),
                samples: 3,
                probe: "test".to_owned(),
                degraded: false,
                top_at_peak: Vec::new(),
            }),
            disk: None,
            log: None,
            reap: None,
            warnings: Vec::new(),
        };
        fs::write(
            ok_dir.join("receipt.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();

        // 4. Finished run WITHOUT receipt -> RECEIPT_MISSING, NOT orphaned!
        let missing_dir = layout.try_run_dir("01NORECEIPT").unwrap();
        fs::create_dir(&missing_dir).unwrap();
        fs::write(missing_dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        layout
            .write_run_record(
                &missing_dir,
                &RunRecord::new(
                    "01NORECEIPT".to_owned(),
                    "diskfull-job".to_owned(),
                    Path::new("/work/full"),
                    Some(0),
                ),
            )
            .unwrap();

        // 5. Orphaned run (unlocked run.lock + phase.running + surviving process).
        let orphan_dir = layout.try_run_dir("01ORPHAN").unwrap();
        fs::create_dir(&orphan_dir).unwrap();
        write_initial_phase(&orphan_dir).unwrap();
        fs::write(orphan_dir.join("run.lock"), b"").unwrap();
        let survivor_id = ProcId {
            pid: 4242,
            start: Some(999),
        };
        let mut orphan_base = RunRecord::new(
            "01ORPHAN".to_owned(),
            "orphan-job".to_owned(),
            Path::new("/work/orphan"),
            Some(0),
        );
        orphan_base.boot_id = Some("boot-1".to_owned());
        let orphan_persisted = PersistedRunRecord {
            base: orphan_base,
            runleash_version: "0.1.0".to_owned(),
            command: vec!["sleep".to_owned()],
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
            leader: Some(survivor_id),
            tracked: vec![survivor_id],
            memory: None,
            disk_min_free_bytes: None,
            log_path: None,
            log_path_b64: None,
            log_bytes: 0,
            log_truncated: false,
            warnings: Vec::new(),
        };
        orphan_persisted.write_to_dir(&orphan_dir).unwrap();

        let table = FakeTable {
            procs: vec![ProcInfo {
                id: survivor_id,
                ppid: 1,
                pgid: 4242,
                sid: 4242,
                uid: 1000,
                name: OsString::from("sleep"),
                zombie: false,
            }],
        };

        let snap = collect_state_status(
            &StatusOptions {
                state_dir: &state_dir,
                configured_slots: 2,
                recent_limit: 10,
                now,
                current_boot: Some("boot-1"),
            },
            &table,
        )
        .unwrap();

        assert_eq!(snap.slots.active, 1);
        assert_eq!(snap.slots.total, 1);
        assert!(snap.warnings.iter().any(|w| w.contains("slots.count")));
        assert_eq!(snap.slots.waiting, 1);

        assert_eq!(snap.active.len(), 1);
        assert_eq!(snap.active[0].run_id, "01ACTIVE");
        assert_eq!(snap.active[0].elapsed_ms, 60_000);
        assert_eq!(snap.active[0].memory_now_bytes, Some(512 * 1024 * 1024));

        assert_eq!(snap.waiting.len(), 1);
        assert_eq!(snap.waiting[0].position, 1);
        assert_eq!(snap.waiting[0].ticket, 7);
        assert_eq!(snap.waiting[0].waited_ms, 15_000);

        assert_eq!(snap.recent.len(), 2);
        let ok_rec = snap.recent.iter().find(|r| r.run_id == "01DONEOK").unwrap();
        assert!(!ok_rec.receipt_missing);
        assert_eq!(ok_rec.outcome, Some(RunOutcome::Success));
        let miss_rec = snap
            .recent
            .iter()
            .find(|r| r.run_id == "01NORECEIPT")
            .unwrap();
        assert!(miss_rec.receipt_missing);
        assert_eq!(miss_rec.outcome, None);
        assert_eq!(miss_rec.label, "diskfull-job");

        assert_eq!(snap.orphaned.len(), 1);
        assert_eq!(snap.orphaned[0].run_id, "01ORPHAN");
        assert_eq!(snap.orphaned[0].phase, "running");
        assert_eq!(snap.orphaned[0].survivors.len(), 1);
        assert_eq!(snap.orphaned[0].survivors[0].pid, 4242);
        assert_eq!(snap.orphaned[0].survivors[0].name, "sleep");
    }

    #[test]
    fn disappeared_run_dir_mid_scan_is_skipped_not_reported_as_orphaned() {
        let tmp = TempDir::new().unwrap();
        let vanished_run_dir = tmp.path().join("runs").join("01VANISHED");
        let mut warnings = Vec::new();
        let res = classify_run_dir(
            "01VANISHED".to_owned(),
            vanished_run_dir,
            SystemTime::now(),
            &mut warnings,
        )
        .unwrap();
        assert!(
            matches!(res, RunDirClassification::Skip),
            "disappeared run directory must be skipped, got {res:?}"
        );
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    }

    #[test]
    fn corrupt_run_lock_emits_warning_without_aborting_status_scan() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        // Valid finished run alongside a run whose `run.lock` is a symlink (corrupt).
        let ok_dir = layout.try_run_dir("01VALID").unwrap();
        fs::create_dir(&ok_dir).unwrap();
        fs::write(ok_dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        fs::write(ok_dir.join("run.lock"), b"").unwrap();

        let bad_dir = layout.try_run_dir("02BADLOCK").unwrap();
        fs::create_dir(&bad_dir).unwrap();
        fs::write(bad_dir.join(RunPhase::Running.file_name()), b"").unwrap();
        let target = tmp.path().join("other.lock");
        fs::write(&target, b"").unwrap();
        std::os::unix::fs::symlink(&target, bad_dir.join("run.lock")).unwrap();

        let snap = collect_state_status(
            &StatusOptions {
                state_dir: &state_dir,
                configured_slots: 2,
                recent_limit: 10,
                now: SystemTime::now(),
                current_boot: Some("boot-1"),
            },
            &FakeTable::default(),
        )
        .expect("corrupt run.lock on one entry must not abort status");

        assert_eq!(snap.recent.len(), 1);
        assert_eq!(snap.recent[0].run_id, "01VALID");
        assert!(snap.orphaned.is_empty());
        assert!(
            snap.warnings.iter().any(|w| w.contains("02BADLOCK")),
            "expected warning for corrupt run.lock, got {:?}",
            snap.warnings
        );
    }
}
