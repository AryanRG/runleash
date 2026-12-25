//! `runleash prune` command implementation (sections 3.5 and 3.7; Milestone 9 dry run).
//!
//! Milestone 9 wires the complete dry-run scanner, `--save-plan`, `--explain`, and `--json`.
//! `--apply` remains deferred to Milestone 10 and exits with 125.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use runleash_core::capacity::smallest_scope_total;
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    Config, ConfigError, EnvOverrides, FlagOverrides, ResolvedConfig, resolve_config,
};
use runleash_core::reason::{ArtifactKind, exit_code};
use runleash_core::traits::{JournalRecord, JournalRecordKind, ProcessTable, SafeFs, SystemProbe};
use runleash_core::units::{parse_duration, parse_size};
use runleash_governor::live_runs::StateLiveRuns;
use runleash_prune::git::CliGitInspector;
use runleash_prune::journal::decode_record;
use runleash_prune::plan::serialize_plan;
use runleash_prune::scan::{
    DEFAULT_ARTIFACT_KINDS, ScanOptions, scan_roots_with_options, validate_scan_root,
};
use runleash_sys::unix::flock::current_euid;
use runleash_sys::unix::home::{
    PathResolveError, ResolvedHome, ResolvedPaths, lookup_home, resolve_paths,
};
use runleash_sys::unix::safe_fs::UnixSafeFs;

use crate::cli::{Cli, PruneArgs, PruneKindArg};
use crate::commands::config::discover_project_config;
use crate::render::prune::{format_prune_human_with_options, format_prune_json};

/// Fallback RAM size used only when `SystemProbe::memory_scopes` is unavailable.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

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

/// Executes `runleash prune` and returns the section 3.2 exit code.
pub fn execute(cli: &Cli, args: &PruneArgs) -> i32 {
    // Validate flag combinations early.
    if args.apply && args.save_plan.is_some() {
        emit_error("`--save-plan` cannot be used with `--apply`");
        return exit_code::USAGE;
    }
    if !args.apply && args.plan.is_some() {
        emit_error("`--plan` can only be used with `--apply`");
        return exit_code::USAGE;
    }
    if args.apply {
        emit_error("`prune --apply` is not yet implemented");
        return exit_code::INTERNAL;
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

    // Combine config `[prune] keep` with CLI `--keep` paths.
    let mut keep_paths = loaded.resolved.config.prune.keep.clone();
    for k in &args.keep {
        keep_paths.push(expand_cli_path(k, &loaded.cwd, loaded.home_dir.as_deref()));
    }

    // Collect caller ancestor PIDs (section 3.5.3) and full exe names for unreadable procs (section 5.8).
    let (caller_ancestors, unreadable_exe_names) = collect_process_context(&processes);

    // Read-only inspection of any interrupted journal items from previous applies (section 3.5.7).
    let mut interrupted_warnings = read_interrupted_journal_warnings(&loaded.state_dir);
    interrupted_warnings.extend(loaded.warnings.clone());

    let now_utc_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
        .unwrap_or(0);

    let scan_options = ScanOptions {
        kinds,
        older_than,
        min_size_bytes,
        keep: keep_paths,
        consumer_roots: loaded.resolved.config.prune.consumer_roots.clone(),
        agent_names: loaded.resolved.config.check.agent_names.clone(),
        current_uid: current_euid(),
        now_utc_ns,
        home_dir: loaded.home_dir.clone(),
        caller_ancestors,
        unreadable_exe_names,
        interrupted_warnings,
    };

    let git = CliGitInspector::new(UnixSafeFs, current_euid());
    let live_runs = StateLiveRuns::new(loaded.state_dir.clone());

    let report =
        match scan_roots_with_options(&fs, &handles, &git, &live_runs, &raw_roots, &scan_options) {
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

    let rendered = if args.json {
        match format_prune_json(&report) {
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
        format_prune_human_with_options(&report, args.explain)
    };

    if let Err(err) = io::stdout().write_all(rendered.as_bytes()) {
        emit_error(&format!("failed to write output: {err}"));
        return exit_code::INTERNAL;
    }

    exit_code::OK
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

/// Atomically writes a saved `runleash.prune/v1` plan to `target` without overwriting
/// any existing file or following a symlink (`O_CREAT | O_EXCL` + `rename_exclusive`).
fn write_plan_atomic_exclusive(
    fs_impl: &UnixSafeFs,
    target: &Path,
    report: &runleash_core::schema::prune::PruneReport,
) -> Result<(), LoadError> {
    let mut json = serialize_plan(report)
        .map_err(|err| LoadError::Internal(format!("failed to serialize plan: {err}")))?;
    json.push('\n');

    let parent = target.parent().ok_or_else(|| {
        LoadError::Usage(format!(
            "invalid `--save-plan` path `{}`: no parent directory",
            target.to_string_lossy()
        ))
    })?;
    let target_name = target.file_name().ok_or_else(|| {
        LoadError::Usage(format!(
            "invalid `--save-plan` path `{}`: no file name",
            target.to_string_lossy()
        ))
    })?;

    let parent_dir = fs_impl.open_root(parent).map_err(|err| {
        LoadError::Internal(format!(
            "failed to open `--save-plan` parent directory `{}`: {err}",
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
                    "failed to create temporary plan file in `{}`: {err}",
                    parent.to_string_lossy()
                )));
            }
        }
    }

    let (Some(tmp_name), Some(mut file)) = (tmp_name, tmp_file) else {
        return Err(LoadError::Internal(
            "failed to allocate unique temporary plan file".to_owned(),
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
            "failed to write plan file `{}`: {err}",
            target.to_string_lossy()
        )));
    }
    drop(file);

    if let Err(err) = fs_impl.rename_exclusive(&parent_dir, OsStr::new(&tmp_name), target_name) {
        let _ = fs::remove_file(&tmp_path);
        return if err.kind() == io::ErrorKind::AlreadyExists {
            Err(LoadError::Usage(format!(
                "`--save-plan` target `{}` already exists",
                target.to_string_lossy()
            )))
        } else {
            Err(LoadError::Internal(format!(
                "failed to publish plan file `{}`: {err}",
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
/// and formats warnings for any interrupted items or leftover failed/restore-blocked
/// trash directories (section 3.5.7).
fn read_interrupted_journal_warnings(state_dir: &Path) -> Vec<String> {
    let journal_dir = state_dir.join("prune").join("journal");
    let entries = match fs::read_dir(&journal_dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };

    let mut latest: BTreeMap<(String, String), JournalRecord> = BTreeMap::new();
    let mut warnings = Vec::new();

    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension() != Some(OsStr::new("jsonl")) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            warnings.push(format!(
                "could not read prune journal `{}`",
                path.to_string_lossy()
            ));
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match decode_record(trimmed) {
                Ok(rec) => {
                    latest.insert((rec.apply_id.clone(), rec.item_id.clone()), rec);
                }
                Err(err) => {
                    warnings.push(format!(
                        "corrupt journal line in `{}`: {err}",
                        path.to_string_lossy()
                    ));
                }
            }
        }
    }

    for rec in latest.into_values() {
        if !rec.kind.is_final() {
            let paths: Vec<String> = rec
                .directories
                .iter()
                .map(|d| d.original_path.to_string_lossy().into_owned())
                .collect();
            warnings.push(format!(
                "interrupted prune apply `{}` item `{}` (state {:?}): {} (run `prune --apply` over all affected roots to recover)",
                rec.apply_id,
                rec.item_id,
                rec.kind,
                paths.join(", ")
            ));
        } else if matches!(
            rec.kind,
            JournalRecordKind::RestoreBlocked | JournalRecordKind::Failed
        ) {
            for d in &rec.directories {
                if let Some(trash) = &d.trash_path {
                    if fs::symlink_metadata(trash).is_ok() {
                        warnings.push(format!(
                            "remaining trash directory `{}` (original `{}`) from {:?} apply `{}`",
                            trash.to_string_lossy(),
                            d.original_path.to_string_lossy(),
                            rec.kind,
                            rec.apply_id
                        ));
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
