//! `runleash prune` command implementation (sections 3.5 and 3.7; Milestones 9 and 10).
//!
//! Handles dry-run scanning, `--save-plan`, `--explain`, `--json`, and full `--apply`
//! with exclusive `prune.lock`, durable append+`fsync` journal, crash recovery,
//! `--plan` narrowing, TTY confirmation, and apply receipts.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use runleash_core::capacity::smallest_scope_total;
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    Config, ConfigError, EnvOverrides, FlagOverrides, ResolvedConfig, resolve_config,
};
use runleash_core::reason::{ArtifactKind, exit_code};
use runleash_core::schema::prune::PruneReport;
use runleash_core::traits::{Journal, JournalRecord, ProcessTable, SafeFs, SystemProbe};
use runleash_core::units::{parse_duration, parse_size};
use runleash_governor::live_runs::StateLiveRuns;
use runleash_prune::apply::{
    ApplyFatalError, ApplyOptions, apply_plan_with_options, recover_unfinished,
};
use runleash_prune::git::CliGitInspector;
use runleash_prune::journal::{
    JournalIndex, encode_record, format_interrupted_warning, format_leftover_trash_warning,
};
use runleash_prune::plan::{deserialize_plan, intersect_with_plan_for_apply, serialize_plan};
use runleash_prune::scan::{
    DEFAULT_ARTIFACT_KINDS, ScanOptions, scan_roots_for_apply, scan_roots_with_options,
    validate_scan_root,
};
use runleash_sys::unix::flock::{
    FileLock, current_euid, detect_network_fs, ensure_private_file, format_flock_unsupported,
    is_flock_unsupported, network_fs_warning, open_regular_readonly, verify_and_chmod_private_dir,
};
use runleash_sys::unix::home::{
    PathResolveError, ResolvedHome, ResolvedPaths, lookup_home, resolve_paths,
};
use runleash_sys::unix::safe_fs::UnixSafeFs;

use crate::cli::{Cli, PruneArgs, PruneKindArg};
use crate::commands::config::discover_project_config;
use crate::render::prune::{
    format_confirm_prompt, format_prune_human_with_options, format_prune_json,
};

/// Fallback RAM size used only when `SystemProbe::memory_scopes` is unavailable.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Maximum JSON size accepted when reading a `--plan` file or journal file.
const MAX_PLAN_OR_JOURNAL_BYTES: usize = 64 * 1024 * 1024;

/// Private directory permission mode (`0o700`).
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Maximum retry attempts when creating/verifying a private state directory concurrently.
const MAX_ENSURE_DIR_ATTEMPTS: usize = 8;

static APPLY_ID_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
enum LoadError {
    Usage(String),
    Internal(String),
}

impl LoadError {
    fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => exit_code::USAGE,
            Self::Internal(_) => exit_code::INTERNAL,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Usage(m) | Self::Internal(m) => m,
        }
    }
}

struct LoadedPrune {
    resolved: ResolvedConfig,
    cwd: PathBuf,
    state_dir: PathBuf,
    home_dir: Option<PathBuf>,
    warnings: Vec<String>,
}

/// Durable append-only JSONL journal stored under `<state>/prune/journal/<apply_id>.jsonl`
/// (sections 3.3.3 and 3.5.7).
#[derive(Debug)]
pub struct FileJournal {
    journal_dir: PathBuf,
    file_path: PathBuf,
    writer: Option<File>,
    expected_uid: u32,
}

impl FileJournal {
    /// Creates a new `FileJournal` for `apply_id` inside `journal_dir`.
    #[must_use]
    pub fn new(journal_dir: PathBuf, apply_id: &str, expected_uid: u32) -> Self {
        let file_path = journal_dir.join(format!("{apply_id}.jsonl"));
        Self {
            journal_dir,
            file_path,
            writer: None,
            expected_uid,
        }
    }

    fn ensure_writer(&mut self) -> io::Result<&mut File> {
        if self.writer.is_none() {
            ensure_private_file(&self.file_path, self.expected_uid)?;
            let file = OpenOptions::new().append(true).open(&self.file_path)?;
            if let Ok(dir) = UnixSafeFs.open_root(&self.journal_dir) {
                let _ = UnixSafeFs.sync_dir(&dir);
            }
            self.writer = Some(file);
        }
        self.writer
            .as_mut()
            .ok_or_else(|| io::Error::other("journal writer unavailable"))
    }
}

impl Journal for FileJournal {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()> {
        let mut line = encode_record(record)?;
        line.push('\n');
        let writer = self.ensure_writer()?;
        writer.write_all(line.as_bytes())?;
        writer.sync_all()?;
        Ok(())
    }

    fn unfinished(&self) -> io::Result<Vec<JournalRecord>> {
        let entries = match fs::read_dir(&self.journal_dir) {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        let mut paths: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension() == Some(OsStr::new("jsonl")) {
                paths.push(path);
            }
        }
        paths.sort();

        let mut index = JournalIndex::new();
        for path in paths {
            let content = read_regular_utf8_capped(&path, MAX_PLAN_OR_JOURNAL_BYTES)?;
            let errs = index.ingest_jsonl(&content);
            if let Some((line_no, err)) = errs.into_iter().next() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt journal record at {}:{line_no}: {err}",
                        path.to_string_lossy()
                    ),
                ));
            }
        }

        Ok(index.unfinished())
    }
}

/// Executes `runleash prune` and returns the section 3.2 exit code.
pub fn execute(cli: &Cli, args: &PruneArgs) -> i32 {
    // Validate flag combinations and safety preconditions early.
    if args.apply && args.save_plan.is_some() {
        emit_error("`--save-plan` cannot be used with `--apply`");
        return exit_code::USAGE;
    }
    if !args.apply && args.plan.is_some() {
        emit_error("`--plan` can only be used with `--apply`");
        return exit_code::USAGE;
    }
    if args.apply && current_euid() == 0 {
        emit_error("refusing to run `prune --apply` as root");
        return exit_code::USAGE;
    }
    if args.apply && !args.yes && !io::stdin().is_terminal() {
        emit_error("`prune --apply` requires `--yes` when stdin is not a terminal");
        return exit_code::USAGE;
    }

    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "linux")]
    let handles = runleash_sys::linux::handles::LinuxHandleProbe;
    #[cfg(target_os = "linux")]
    let processes = runleash_sys::linux::process::LinuxProcessTable;

    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;
    #[cfg(target_os = "macos")]
    let handles = runleash_sys::macos::handles::MacOsHandleProbe;
    #[cfg(target_os = "macos")]
    let processes = runleash_sys::macos::process::MacOsProcessTable;

    let loaded = match load_prune_context(cli, &system) {
        Ok(ctx) => ctx,
        Err((err, warnings)) => {
            emit_warnings(cli.quiet, &warnings);
            emit_error(err.message());
            return err.exit_code();
        }
    };

    // Parse CLI overrides for `--older-than`, `--min-size`, `--kind`.
    let older_than = match &args.older_than {
        Some(raw) => match parse_duration(raw) {
            Ok(d) => d,
            Err(err) => {
                emit_error(&format!("invalid `--older-than`: {err}"));
                return exit_code::USAGE;
            }
        },
        None => loaded.resolved.config.prune.older_than,
    };

    let min_size_bytes = match &args.min_size {
        Some(raw) => match parse_size(raw) {
            Ok(s) => s,
            Err(err) => {
                emit_error(&format!("invalid `--min-size`: {err}"));
                return exit_code::USAGE;
            }
        },
        None => loaded.resolved.config.prune.min_size_bytes,
    };

    let kinds: Vec<ArtifactKind> = if args.kind.is_empty() {
        DEFAULT_ARTIFACT_KINDS.to_vec()
    } else {
        let mut selected = Vec::new();
        for &k in &args.kind {
            let mapped = map_kind_arg(k);
            if !selected.contains(&mapped) {
                selected.push(mapped);
            }
        }
        selected
    };

    // Prepare scan roots (defaulting to cwd) and validate every root before scanning.
    let raw_roots: Vec<PathBuf> = if args.paths.is_empty() {
        vec![loaded.cwd.clone()]
    } else {
        args.paths
            .iter()
            .map(|p| expand_cli_path(p, &loaded.cwd, loaded.home_dir.as_deref()))
            .collect()
    };

    let fs = UnixSafeFs;
    for root in &raw_roots {
        if let Err(msg) = validate_scan_root(&fs, root, loaded.home_dir.as_deref()) {
            emit_error(&msg);
            return exit_code::USAGE;
        }
    }

    // Combine config `[prune] keep` with CLI `--keep` paths.
    let mut keep_paths = loaded.resolved.config.prune.keep.clone();
    for k in &args.keep {
        keep_paths.push(expand_cli_path(k, &loaded.cwd, loaded.home_dir.as_deref()));
    }
    let consumer_roots = loaded.resolved.config.prune.consumer_roots.clone();

    // Section 3.7.1: A `keep` or `consumer_roots` path that does not exist makes
    // `prune --apply` stop with a config error (a mistyped keep path would protect nothing).
    if args.apply {
        for kp in &keep_paths {
            if let Err(msg) = verify_existing_config_path(&fs, kp, "keep") {
                emit_error(&msg);
                return exit_code::USAGE;
            }
        }
        for cr in &consumer_roots {
            if let Err(msg) = verify_existing_config_path(&fs, cr, "consumer_roots") {
                emit_error(&msg);
                return exit_code::USAGE;
            }
        }
    }

    // Load `--plan FILE` early if specified (for `--apply`).
    let saved_plan: Option<PruneReport> = match &args.plan {
        Some(p) => {
            let plan_path = expand_cli_path(p, &loaded.cwd, loaded.home_dir.as_deref());
            match load_saved_plan(&plan_path) {
                Ok(plan) => Some(plan),
                Err(err) => {
                    emit_error(err.message());
                    return err.exit_code();
                }
            }
        }
        None => None,
    };

    // Fail fast if `--save-plan` target already exists or has no existing parent directory.
    let save_plan_target = match &args.save_plan {
        Some(p) => {
            let abs = expand_cli_path(p, &loaded.cwd, loaded.home_dir.as_deref());
            if let Err(err) = precheck_save_plan_target(&abs) {
                emit_error(err.message());
                return err.exit_code();
            }
            Some(abs)
        }
        None => None,
    };

    // Collect caller ancestor PIDs (section 3.5.3) and full exe names for unreadable procs (section 5.8).
    let (caller_ancestors, unreadable_exe_names) = collect_process_context(&processes);

    let now_utc_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
        .unwrap_or(0);

    let euid = current_euid();
    let git = CliGitInspector::new(UnixSafeFs, euid);
    let live_runs = StateLiveRuns::new(loaded.state_dir.clone());

    if !args.apply {
        // Dry-run path: strictly read-only, NEVER creates state dir, NEVER acquires prune.lock (P1).
        let mut interrupted_warnings = read_interrupted_journal_warnings(&loaded.state_dir);
        interrupted_warnings.extend(loaded.warnings.clone());

        let scan_options = ScanOptions {
            kinds,
            older_than,
            min_size_bytes,
            keep: keep_paths,
            recovery_keep: Vec::new(),
            approved_activity: None,
            consumer_roots,
            agent_names: loaded.resolved.config.check.agent_names.clone(),
            current_uid: euid,
            now_utc_ns,
            home_dir: loaded.home_dir.clone(),
            caller_ancestors,
            unreadable_exe_names,
            interrupted_warnings,
        };

        let report = match scan_roots_with_options(
            &fs,
            &handles,
            &git,
            &live_runs,
            &raw_roots,
            &scan_options,
        ) {
            Ok(report) => report,
            Err(err) => {
                emit_error(&format!("prune scan failed: {err}"));
                return if err.kind() == io::ErrorKind::InvalidInput {
                    exit_code::USAGE
                } else {
                    exit_code::INTERNAL
                };
            }
        };

        if let Some(target_path) = save_plan_target {
            if let Err(err) = write_plan_atomic_exclusive(&fs, &target_path, &report) {
                emit_error(err.message());
                return err.exit_code();
            }
        }

        return write_report_stdout(&report, args.json, args.explain, exit_code::OK);
    }

    // Apply path (sections 3.5.7 and 3.5.8).
    // 1. Create private state directories (`0o700`) and acquire exclusive `prune.lock`.
    if let Err(err) = ensure_prune_state_dirs(&loaded.state_dir, euid) {
        emit_error(&format!(
            "failed to prepare state directory `{}`: {err}",
            loaded.state_dir.to_string_lossy()
        ));
        return exit_code::INTERNAL;
    }

    let mut extra_warnings = loaded.warnings.clone();
    if let Ok(Some(net_info)) = detect_network_fs(&loaded.state_dir) {
        extra_warnings.push(network_fs_warning(&loaded.state_dir, &net_info));
    }

    let prune_lock_path = loaded.state_dir.join("prune.lock");
    let _prune_lock = match FileLock::try_lock_exclusive(&prune_lock_path) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            emit_error("another `prune --apply` is currently active");
            return exit_code::HOLD_OR_PARTIAL;
        }
        Err(err) => {
            let formatted = if is_flock_unsupported(&err) {
                format_flock_unsupported(&loaded.state_dir, &err)
            } else {
                err
            };
            emit_error(&format!("failed to acquire prune.lock: {formatted}"));
            return exit_code::INTERNAL;
        }
    };

    #[cfg(feature = "test-hooks")]
    maybe_sync_lock_test_hook();

    // 2. Open durable journal and run crash recovery BEFORE scanning (section 3.5.7).
    let apply_id = generate_apply_id();
    let journal_dir = loaded.state_dir.join("prune").join("journal");
    let mut journal = FileJournal::new(journal_dir, &apply_id, euid);

    let recovery = match recover_unfinished(
        &fs,
        &git,
        &mut journal,
        &raw_roots,
        loaded.home_dir.as_deref(),
        euid,
    ) {
        Ok(rec) => rec,
        Err(ApplyFatalError::JournalWriteFailed(err)) => {
            emit_error(&format!(
                "stopping apply immediately: failed to write final journal record during recovery: {err}"
            ));
            return exit_code::HOLD_OR_PARTIAL;
        }
        Err(ApplyFatalError::InvalidRoot(msg)) => {
            emit_error(&msg);
            return exit_code::USAGE;
        }
        Err(err) => {
            emit_error(&format!("crash recovery failed: {err}"));
            return exit_code::INTERNAL;
        }
    };

    extra_warnings.extend(recovery.warnings.clone());
    // Re-read remaining journal warnings (untouched out-of-roots items and leftover trash dirs).
    extra_warnings.extend(read_interrupted_journal_warnings(&loaded.state_dir));

    // 3. Always scan fresh after recovery.
    let has_worktrees_kind = kinds.contains(&ArtifactKind::Worktree);
    let mut scan_options = ScanOptions {
        kinds,
        older_than,
        min_size_bytes,
        keep: keep_paths,
        recovery_keep: recovery.protected_paths,
        approved_activity: None,
        consumer_roots,
        agent_names: loaded.resolved.config.check.agent_names.clone(),
        current_uid: euid,
        now_utc_ns,
        home_dir: loaded.home_dir.clone(),
        caller_ancestors,
        unreadable_exe_names,
        interrupted_warnings: extra_warnings,
    };

    let fresh_report = match scan_roots_for_apply(
        &fs,
        &handles,
        &git,
        &live_runs,
        &raw_roots,
        &mut scan_options,
    ) {
        Ok(report) => report,
        Err(err) => {
            emit_error(&format!("prune scan failed: {err}"));
            return if err.kind() == io::ErrorKind::InvalidInput {
                exit_code::USAGE
            } else {
                exit_code::INTERNAL
            };
        }
    };

    // 4. If `--plan FILE` was provided, intersect fresh scan with saved plan (invariant P5).
    let effective_plan = match saved_plan {
        Some(ref saved) => match intersect_with_plan_for_apply(&fresh_report, saved) {
            Ok(narrowed) => narrowed.report,
            Err(err) => {
                emit_error(&format!("failed to apply saved plan: {err}"));
                return exit_code::USAGE;
            }
        },
        None => fresh_report,
    };

    // 5. Interactive TTY confirmation when `--yes` is not set (sections 3.5.1 and 3.5.8).
    if !args.yes && effective_plan.totals.remove_count > 0 {
        let prompt = format_confirm_prompt(&effective_plan, has_worktrees_kind);
        let mut stderr = io::stderr();
        if stderr.write_all(prompt.as_bytes()).is_err() || stderr.flush().is_err() {
            return exit_code::INTERNAL;
        }
        let mut answer = String::new();
        let stdin = io::stdin();
        let mut locked = stdin.lock();
        if locked.read_line(&mut answer).is_err() {
            emit_error("aborted; nothing deleted");
            return exit_code::OK;
        }
        let trimmed = answer.trim().to_ascii_lowercase();
        if trimmed != "y" && trimmed != "yes" {
            emit_error("aborted; nothing deleted");
            return if recovery.any_failed {
                exit_code::HOLD_OR_PARTIAL
            } else {
                exit_code::OK
            };
        }
    }

    // 6. Measure free space before deletion (deduplicating roots on the same filesystem).
    let volume_roots = distinct_volume_roots(&fs, &raw_roots);
    let free_before = sum_disk_free(&system, &volume_roots);

    // 7. Execute journaled apply.
    let apply_options = ApplyOptions {
        apply_id: apply_id.clone(),
        roots: raw_roots.clone(),
        scan_options,
    };

    let apply_result = run_apply(
        &fs,
        &handles,
        &git,
        &live_runs,
        &mut journal,
        &effective_plan,
        &apply_options,
    );

    let mut outcome = match apply_result {
        Ok(outcome) => outcome,
        Err(ApplyFatalError::JournalWriteFailed(err)) => {
            emit_error(&format!(
                "stopping apply immediately: failed to write journal record: {err}"
            ));
            return exit_code::HOLD_OR_PARTIAL;
        }
        Err(ApplyFatalError::InvalidRoot(msg)) => {
            emit_error(&msg);
            return exit_code::USAGE;
        }
        #[cfg(feature = "test-hooks")]
        Err(ApplyFatalError::InjectedCrash) => {
            emit_error("injected test crash during prune --apply");
            return 101;
        }
        Err(err) => {
            emit_error(&format!("prune apply failed: {err}"));
            return exit_code::INTERNAL;
        }
    };

    // 8. Measure free space after deletion and compute delta.
    let free_after = sum_disk_free(&system, &volume_roots);
    if let (Some(before), Some(after)) = (free_before, free_after) {
        let delta = i128::from(after) - i128::from(before);
        let clamped = i64::try_from(delta).unwrap_or(if delta < 0 { i64::MIN } else { i64::MAX });
        outcome.report.totals.measured_freed_bytes = Some(clamped);
    }

    // 9. Persist apply receipt atomically under `<state>/prune/receipts/<apply_id>.json`.
    let receipt_path = loaded
        .state_dir
        .join("prune")
        .join("receipts")
        .join(format!("{apply_id}.json"));
    if let Err(err) = write_plan_atomic_exclusive(&fs, &receipt_path, &outcome.report) {
        outcome.report.warnings.push(format!(
            "failed to store apply receipt `{}`: {}",
            receipt_path.to_string_lossy(),
            err.message()
        ));
    }

    let final_exit = if outcome.any_issue || recovery.any_failed {
        exit_code::HOLD_OR_PARTIAL
    } else {
        exit_code::OK
    };

    write_report_stdout(&outcome.report, args.json, args.explain, final_exit)
}

#[cfg(not(feature = "test-hooks"))]
#[allow(clippy::too_many_arguments)]
fn run_apply<H, L>(
    fs: &UnixSafeFs,
    handles: &H,
    git: &CliGitInspector<UnixSafeFs>,
    live_runs: &L,
    journal: &mut FileJournal,
    plan: &PruneReport,
    options: &ApplyOptions,
) -> Result<runleash_prune::apply::ApplyOutcome, ApplyFatalError>
where
    H: runleash_core::traits::HandleProbe,
    L: runleash_core::traits::LiveRuns,
{
    apply_plan_with_options(fs, handles, git, live_runs, journal, plan, options)
}

#[cfg(feature = "test-hooks")]
#[allow(clippy::too_many_arguments)]
fn run_apply<H, L>(
    fs: &UnixSafeFs,
    handles: &H,
    git: &CliGitInspector<UnixSafeFs>,
    live_runs: &L,
    journal: &mut FileJournal,
    plan: &PruneReport,
    options: &ApplyOptions,
) -> Result<runleash_prune::apply::ApplyOutcome, ApplyFatalError>
where
    H: runleash_core::traits::HandleProbe,
    L: runleash_core::traits::LiveRuns,
{
    use runleash_prune::apply::{ApplyFaultPoint, FaultAction, apply_plan_with_hooks};

    let fault_spec = std::env::var("RUNLEASH_TEST_PRUNE_CRASH").ok();
    let Some(spec) = fault_spec else {
        return apply_plan_with_options(fs, handles, git, live_runs, journal, plan, options);
    };

    let mut hook = |pt: ApplyFaultPoint<'_>| match (spec.as_str(), pt) {
        ("after_renaming", ApplyFaultPoint::AfterRenamingRecord { .. })
        | ("after_rename_to_trash", ApplyFaultPoint::AfterRenameToTrash { .. })
        | ("after_deleting", ApplyFaultPoint::AfterDeletingRecord { .. })
        | ("before_remove_dir_1", ApplyFaultPoint::BeforeRemoveDir { dir_index: 1, .. })
        | ("after_worktree_record", ApplyFaultPoint::AfterWorktreeRecord { .. })
        | ("after_worktree_remove", ApplyFaultPoint::AfterWorktreeRemove { .. }) => {
            FaultAction::Crash
        }
        ("recreate_orig_and_crash", ApplyFaultPoint::AfterRenameToTrash { original_path, .. }) => {
            let _ = fs::create_dir_all(original_path);
            FaultAction::Crash
        }
        _ => FaultAction::Continue,
    };
    apply_plan_with_hooks(
        fs, handles, git, live_runs, journal, plan, options, &mut hook,
    )
}

#[cfg(feature = "test-hooks")]
fn maybe_sync_lock_test_hook() {
    use std::time::{Duration, Instant};

    let Ok(ready_path) = std::env::var("RUNLEASH_TEST_PRUNE_LOCK_READY") else {
        return;
    };
    let _ = fs::write(&ready_path, b"locked\n");
    if let Ok(release_path) = std::env::var("RUNLEASH_TEST_PRUNE_LOCK_RELEASE") {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !Path::new(&release_path).exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn write_report_stdout(report: &PruneReport, as_json: bool, explain: bool, code: i32) -> i32 {
    let rendered = if as_json {
        match format_prune_json(report) {
            Ok(mut text) => {
                text.push('\n');
                text
            }
            Err(err) => {
                emit_error(&format!("failed to render JSON: {err}"));
                return exit_code::INTERNAL;
            }
        }
    } else {
        format_prune_human_with_options(report, explain)
    };

    if let Err(err) = io::stdout().write_all(rendered.as_bytes()) {
        emit_error(&format!("failed to write output: {err}"));
        return exit_code::INTERNAL;
    }

    code
}

fn generate_apply_id() -> String {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = APPLY_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{now_ms:013}-{pid}-{seq}")
}

fn verify_existing_config_path(fs: &UnixSafeFs, path: &Path, label: &str) -> Result<(), String> {
    match fs.resolve(path) {
        Ok(res) if res.ids.len() == res.path.components().count() => Ok(()),
        Ok(_) => Err(format!(
            "configured `{label}` path `{}` does not exist (refusing `prune --apply`)",
            path.to_string_lossy()
        )),
        Err(err) => Err(format!(
            "configured `{label}` path `{}` does not exist or is unreadable ({err}); refusing `prune --apply`",
            path.to_string_lossy()
        )),
    }
}

fn load_saved_plan(path: &Path) -> Result<PruneReport, LoadError> {
    let text = read_regular_utf8_capped(path, MAX_PLAN_OR_JOURNAL_BYTES).map_err(|err| {
        LoadError::Usage(format!(
            "failed to read `--plan` file `{}`: {err}",
            path.to_string_lossy()
        ))
    })?;
    deserialize_plan(&text).map_err(|err| {
        LoadError::Usage(format!(
            "invalid `--plan` file `{}`: {err}",
            path.to_string_lossy()
        ))
    })
}

fn read_regular_utf8_capped(path: &Path, max_bytes: usize) -> io::Result<String> {
    let file = open_regular_readonly(path)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte cap"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {err}")))
}

fn ensure_prune_state_dirs(state_dir: &Path, expected_uid: u32) -> io::Result<()> {
    if let Some(parent) = state_dir.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let prune_dir = state_dir.join("prune");
    let journal_dir = prune_dir.join("journal");
    let receipts_dir = prune_dir.join("receipts");
    for dir in [
        state_dir,
        prune_dir.as_path(),
        journal_dir.as_path(),
        receipts_dir.as_path(),
    ] {
        ensure_private_dir(dir, expected_uid)?;
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path, expected_uid: u32) -> io::Result<()> {
    for _ in 0..MAX_ENSURE_DIR_ATTEMPTS {
        match verify_and_chmod_private_dir(dir, expected_uid) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
                    Ok(()) => match verify_and_chmod_private_dir(dir, expected_uid) {
                        Ok(()) => return Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err),
                    },
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::other(format!(
        "state directory `{}` kept changing during setup",
        dir.display()
    )))
}

fn distinct_volume_roots(fs: &UnixSafeFs, roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut seen_devs = HashSet::new();
    let mut out = Vec::new();
    for root in roots {
        if let Ok(dir) = fs.open_root(root) {
            if let Ok(id) = fs.identity(&dir) {
                if seen_devs.insert(id.device) {
                    out.push(root.clone());
                }
            }
        }
    }
    out
}

fn sum_disk_free(system: &dyn SystemProbe, volume_roots: &[PathBuf]) -> Option<u64> {
    if volume_roots.is_empty() {
        return None;
    }
    let mut total = 0u64;
    for root in volume_roots {
        let free = system.disk_free(root).ok()?;
        total = total.saturating_add(free);
    }
    Some(total)
}

fn map_kind_arg(arg: PruneKindArg) -> ArtifactKind {
    match arg {
        PruneKindArg::Venv => ArtifactKind::Venv,
        PruneKindArg::NodeModules => ArtifactKind::NodeModules,
        PruneKindArg::CargoTarget => ArtifactKind::CargoTarget,
        PruneKindArg::Cache => ArtifactKind::Cache,
        PruneKindArg::Worktree => ArtifactKind::Worktree,
    }
}

fn expand_cli_path(path: &Path, cwd: &Path, home_dir: Option<&Path>) -> PathBuf {
    if let Some(s) = path.to_str() {
        if let Some(home) = home_dir {
            if s == "~" {
                return home.to_path_buf();
            }
            if let Some(rest) = s.strip_prefix("~/") {
                return home.join(rest);
            }
        }
    }
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// Validates `--save-plan` path before scanning (must not exist, parent must exist).
fn precheck_save_plan_target(path: &Path) -> Result<(), LoadError> {
    let Some(parent) = path.parent() else {
        return Err(LoadError::Usage(format!(
            "invalid `--save-plan` path `{}`: no parent directory",
            path.to_string_lossy()
        )));
    };
    let Some(name) = path.file_name() else {
        return Err(LoadError::Usage(format!(
            "invalid `--save-plan` path `{}`: no file name",
            path.to_string_lossy()
        )));
    };
    if name == OsStr::new(".") || name == OsStr::new("..") {
        return Err(LoadError::Usage(format!(
            "invalid `--save-plan` file name `{}`",
            path.to_string_lossy()
        )));
    }
    match fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(LoadError::Usage(format!(
                "`--save-plan` parent `{}` is not a directory",
                parent.to_string_lossy()
            )));
        }
        Err(err) => {
            return Err(LoadError::Usage(format!(
                "`--save-plan` parent `{}` does not exist or is unreadable: {err}",
                parent.to_string_lossy()
            )));
        }
    }
    match fs::symlink_metadata(path) {
        Ok(_) => Err(LoadError::Usage(format!(
            "`--save-plan` target `{}` already exists",
            path.to_string_lossy()
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(LoadError::Internal(format!(
            "failed to inspect `--save-plan` path `{}`: {err}",
            path.to_string_lossy()
        ))),
    }
}

/// Atomically writes a `runleash.prune/v1` plan or receipt to `target` without overwriting
/// any existing file or following a symlink (`O_CREAT | O_EXCL` + `rename_exclusive`).
fn write_plan_atomic_exclusive(
    fs_impl: &UnixSafeFs,
    target: &Path,
    report: &PruneReport,
) -> Result<(), LoadError> {
    let mut json = serialize_plan(report)
        .map_err(|err| LoadError::Internal(format!("failed to serialize plan: {err}")))?;
    json.push('\n');

    let parent = target.parent().ok_or_else(|| {
        LoadError::Usage(format!(
            "invalid target path `{}`: no parent directory",
            target.to_string_lossy()
        ))
    })?;
    let target_name = target.file_name().ok_or_else(|| {
        LoadError::Usage(format!(
            "invalid target path `{}`: no file name",
            target.to_string_lossy()
        ))
    })?;

    let parent_dir = fs_impl.open_root(parent).map_err(|err| {
        LoadError::Internal(format!(
            "failed to open parent directory `{}`: {err}",
            parent.to_string_lossy()
        ))
    })?;

    // Create a unique temporary sibling file using `O_CREAT | O_EXCL` (mode 0600).
    let pid = std::process::id();
    let mut tmp_name = None;
    let mut tmp_file = None;
    for attempt in 0u32..32 {
        let candidate_name = format!(".runleash-plan.tmp.{pid}.{attempt}");
        let candidate_path = parent.join(&candidate_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate_path)
        {
            Ok(file) => {
                tmp_name = Some(candidate_name);
                tmp_file = Some(file);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(LoadError::Internal(format!(
                    "failed to create temporary file in `{}`: {err}",
                    parent.to_string_lossy()
                )));
            }
        }
    }

    let (Some(tmp_name), Some(mut file)) = (tmp_name, tmp_file) else {
        return Err(LoadError::Internal(
            "failed to allocate unique temporary file".to_owned(),
        ));
    };
    let tmp_path = parent.join(&tmp_name);

    if let Err(err) = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(LoadError::Internal(format!(
            "failed to write `{}`: {err}",
            target.to_string_lossy()
        )));
    }
    drop(file);

    if let Err(err) = fs_impl.rename_exclusive(&parent_dir, OsStr::new(&tmp_name), target_name) {
        let _ = fs::remove_file(&tmp_path);
        return if err.kind() == io::ErrorKind::AlreadyExists {
            Err(LoadError::Usage(format!(
                "target `{}` already exists",
                target.to_string_lossy()
            )))
        } else {
            Err(LoadError::Internal(format!(
                "failed to publish `{}`: {err}",
                target.to_string_lossy()
            )))
        };
    }

    let _ = fs_impl.sync_dir(&parent_dir);
    Ok(())
}

/// Computes caller ancestor PIDs (self + parent chain) and full executable paths for
/// current-user processes whose short `comm` name may be truncated (section 5.8).
fn collect_process_context(table: &dyn ProcessTable) -> (HashSet<i32>, HashMap<i32, OsString>) {
    let mut ancestors = HashSet::new();
    let mut exe_names = HashMap::new();

    let self_pid = i32::try_from(std::process::id()).unwrap_or(0);
    if self_pid > 0 {
        ancestors.insert(self_pid);
    }

    let Ok(snapshot) = table.snapshot() else {
        return (ancestors, exe_names);
    };

    let mut ppid_map: HashMap<i32, i32> = HashMap::with_capacity(snapshot.len());
    let my_uid = current_euid();

    for proc_info in &snapshot {
        ppid_map.insert(proc_info.id.pid, proc_info.ppid);
        if proc_info.uid == my_uid {
            if let Some(cmd) = table.command(proc_info.id) {
                if let Some(exe) = cmd.exe {
                    exe_names.insert(proc_info.id.pid, exe.into_os_string());
                }
            }
        }
    }

    let mut cur = self_pid;
    while let Some(&ppid) = ppid_map.get(&cur) {
        if ppid <= 0 || ppid == cur || !ancestors.insert(ppid) {
            break;
        }
        cur = ppid;
    }

    (ancestors, exe_names)
}

/// Performs a strictly read-only inspection of `<state_dir>/prune/journal/*.jsonl`
/// using [`JournalIndex`] and formats warnings for any interrupted items or leftover
/// failed/restore-blocked trash directories (section 3.5.7).
fn read_interrupted_journal_warnings(state_dir: &Path) -> Vec<String> {
    let journal_dir = state_dir.join("prune").join("journal");
    let entries = match fs::read_dir(&journal_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };

    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension() == Some(OsStr::new("jsonl")))
        .collect();
    paths.sort();

    let mut index = JournalIndex::new();
    let mut warnings = Vec::new();

    for path in paths {
        let Ok(content) = read_regular_utf8_capped(&path, MAX_PLAN_OR_JOURNAL_BYTES) else {
            warnings.push(format!(
                "could not read prune journal `{}`",
                path.to_string_lossy()
            ));
            continue;
        };
        for (line_no, err) in index.ingest_jsonl(&content) {
            warnings.push(format!(
                "corrupt journal line in `{}:{line_no}`: {err}",
                path.to_string_lossy()
            ));
        }
    }

    for rec in index.unfinished() {
        warnings.push(format_interrupted_warning(&rec));
    }

    for rec in index.leftover_trash_records() {
        for d in &rec.directories {
            if let Some(trash) = &d.trash_path {
                if fs::symlink_metadata(trash).is_ok() {
                    if let Some(msg) = format_leftover_trash_warning(rec, d) {
                        warnings.push(msg);
                    }
                }
            }
        }
    }

    warnings
}

fn load_prune_context(
    cli: &Cli,
    system: &dyn SystemProbe,
) -> Result<LoadedPrune, (LoadError, Vec<String>)> {
    let env_state_dir = std::env::var_os("RUNLEASH_STATE_DIR");
    let env_config = std::env::var_os("RUNLEASH_CONFIG");

    let resolved_paths: ResolvedPaths = resolve_paths(
        cli.config.as_deref(),
        cli.no_global_config,
        env_state_dir.as_deref(),
        env_config.as_deref(),
        lookup_home_for_command,
    )
    .map_err(|err| (map_path_resolve_error(err), Vec::new()))?;

    let mut warnings = resolved_paths.warnings.clone();
    let mut home = resolved_paths.home;

    // Resolve password-database home directory even when both RUNLEASH_STATE_DIR and
    // RUNLEASH_CONFIG are set, so home-directory root refusal and `~` expansion always
    // use the password-DB home (sections 3.7.1, 3.7.3).
    if home.is_none() {
        if let Ok(resolved_home) = lookup_home_for_command() {
            home = Some(resolved_home);
        }
    }

    let cwd = std::env::current_dir().map_err(|err| {
        (
            LoadError::Internal(format!("failed to determine current directory: {err}")),
            warnings.clone(),
        )
    })?;

    let project_config = if cli.no_project_config {
        None
    } else {
        discover_project_config(&cwd, resolved_paths.global_config.as_deref())
    };

    let raw_global: Option<(PathBuf, RawGlobalConfig)> = match &resolved_paths.global_config {
        Some(path) => {
            match read_config_file(path, resolved_paths.global_config_source.is_explicit()) {
                Ok(Some(content)) => match parse_global_toml(&content) {
                    Ok(parsed) => Some((path.clone(), parsed)),
                    Err(err) => {
                        return Err((
                            LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                            warnings,
                        ));
                    }
                },
                Ok(None) => None,
                Err(err) => return Err((err, warnings)),
            }
        }
        None => None,
    };

    let raw_project: Option<(PathBuf, RawProjectConfig)> = match &project_config {
        Some(path) => match read_config_file(path, true) {
            Ok(Some(content)) => match parse_project_toml(&content) {
                Ok(parsed) => Some((path.clone(), parsed)),
                Err(err) => {
                    return Err((
                        LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                        warnings,
                    ));
                }
            },
            Ok(None) => None,
            Err(err) => return Err((err, warnings)),
        },
        None => None,
    };

    let scopes = system.memory_scopes().unwrap_or_default();
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);
    let defaults = Config::defaults_for_ram_bytes(ram_bytes);

    let resolved = resolve_config(
        &defaults,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        raw_project.as_ref().map(|(p, c)| (p.as_path(), c)),
        &EnvOverrides::default(),
        &FlagOverrides::default(),
        home.as_ref().map(|h| h.path.as_path()),
    )
    .map_err(|err| (config_error_to_load_error(&err), warnings.clone()))?;

    for warn in &resolved.warnings {
        warnings.push(warn.to_string());
    }

    Ok(LoadedPrune {
        resolved,
        cwd,
        state_dir: resolved_paths.state_dir,
        home_dir: home.map(|h| h.path),
        warnings,
    })
}

fn map_path_resolve_error(err: PathResolveError) -> LoadError {
    match err {
        PathResolveError::ConflictingConfigFlags | PathResolveError::RelativeStateDir(_) => {
            LoadError::Usage(err.to_string())
        }
        PathResolveError::HomeUnavailable(msg) => LoadError::Internal(msg),
    }
}

fn config_error_to_load_error(err: &ConfigError) -> LoadError {
    match err {
        ConfigError::Unsupported => LoadError::Internal(err.to_string()),
        ConfigError::Parse(_)
        | ConfigError::UnknownKey { .. }
        | ConfigError::InvalidValue { .. }
        | ConfigError::DisallowedProjectKey { .. }
        | ConfigError::CeilingExceeded { .. } => LoadError::Usage(err.to_string()),
    }
}

fn read_config_file(path: &Path, must_exist: bool) -> Result<Option<String>, LoadError> {
    if path.as_os_str().is_empty() {
        return Err(LoadError::Usage("config path must not be empty".to_owned()));
    }
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if must_exist {
                Err(LoadError::Usage(format!(
                    "config file not found: {}",
                    path.to_string_lossy()
                )))
            } else {
                Ok(None)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => Err(LoadError::Usage(format!(
            "config file `{}` is not valid UTF-8",
            path.to_string_lossy()
        ))),
        Err(err) if err.kind() == io::ErrorKind::IsADirectory || path.is_dir() => {
            Err(LoadError::Usage(format!(
                "config path `{}` is a directory, expected a file",
                path.to_string_lossy()
            )))
        }
        Err(err) => Err(LoadError::Internal(format!(
            "failed to read config file `{}`: {err}",
            path.to_string_lossy()
        ))),
    }
}

fn lookup_home_for_command() -> io::Result<ResolvedHome> {
    lookup_home()
}

fn emit_warnings(quiet: bool, warnings: &[String]) {
    if quiet {
        return;
    }
    let mut stderr = io::stderr();
    for warn in warnings {
        let _ = writeln!(stderr, "runleash: warning: {warn}");
    }
}

fn emit_error(msg: &str) {
    let _ = writeln!(io::stderr(), "runleash: {msg}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::traits::{FileId, JournalDirEntry, JournalRecordKind};

    #[test]
    fn file_journal_persists_and_closes_across_apply_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let jdir = dir.path().join("journal");
        ensure_private_dir(&jdir, current_euid()).unwrap();

        let entry = JournalDirEntry {
            original_path: PathBuf::from("/work/a/.venv"),
            trash_path: Some(PathBuf::from("/work/a/.runleash-trash-1")),
            id: FileId {
                device: 1,
                inode: 42,
            },
        };

        let mut j1 = FileJournal::new(jdir.clone(), "0001-apply", current_euid());
        j1.append(&JournalRecord {
            apply_id: "0001-apply".to_owned(),
            item_id: "item-a".to_owned(),
            kind: JournalRecordKind::Renaming,
            timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
            directories: vec![entry.clone()],
            worktree_branch: None,
            worktree_git_dir: None,
            message: None,
        })
        .unwrap();

        assert_eq!(j1.unfinished().unwrap().len(), 1);

        let mut j2 = FileJournal::new(jdir, "0002-apply", current_euid());
        j2.append(&JournalRecord {
            apply_id: "0001-apply".to_owned(),
            item_id: "item-a".to_owned(),
            kind: JournalRecordKind::Restored,
            timestamp_utc: "2026-01-01T00:01:00Z".to_owned(),
            directories: vec![entry],
            worktree_branch: None,
            worktree_git_dir: None,
            message: Some("restored".to_owned()),
        })
        .unwrap();

        assert!(j2.unfinished().unwrap().is_empty());
    }
}
