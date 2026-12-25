//! `runleash status` command implementation (section 3.6).
//!
//! Strictly read-only: never creates a missing state directory or lock files.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use runleash_core::capacity::{CheckFor, smallest_scope_total};
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    Config, ConfigError, EnvOverrides, FlagOverrides, ResolvedConfig, TmpRoot, resolve_config,
};
use runleash_core::reason::exit_code;
use runleash_core::schema::STATUS_SCHEMA_V1;
use runleash_core::schema::status::StatusReportDoc;
use runleash_core::traits::{MemoryScope, SlotCounts, SlotProbe, SystemProbe};
use runleash_governor::live_runs::SlotReader;
use runleash_governor::{DEFAULT_RECENT_LIMIT, StatusOptions, collect_state_status};
use runleash_sys::unix::home::{
    PathResolveError, ResolvedHome, ResolvedPaths, lookup_home, resolve_paths,
};
use runleash_sys::unix::spawn::boot_id;

use crate::cli::{Cli, StatusArgs};
use crate::commands::check::run_check_with_probes;
use crate::commands::config::discover_project_config;
use crate::render::status::{escape_terminal_control, format_status_human, format_status_json};

/// Fallback RAM size (16 GiB) used only when no memory scope reports a positive total.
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

struct LoadFailure {
    err: LoadError,
    warnings: Vec<String>,
}

struct LoadedStatusContext {
    resolved: ResolvedConfig,
    cwd: PathBuf,
    state_dir: PathBuf,
    scopes: Vec<MemoryScope>,
    degraded: Vec<&'static str>,
    warnings: Vec<String>,
}

/// Fixed slot probe passing the single-snapshot slot counts collected by `collect_state_status`
/// into `run_check_with_probes` so `system.slots`, `active`, and `waiting` stay consistent.
struct FixedSlotProbe(SlotCounts);

impl SlotProbe for FixedSlotProbe {
    fn slot_counts(&self, _configured_slots: usize) -> io::Result<SlotCounts> {
        Ok(self.0)
    }
}

/// Runs `runleash status` and returns the section 3.2 exit code.
pub fn execute(cli: &Cli, args: &StatusArgs) -> i32 {
    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "linux")]
    let processes = runleash_sys::linux::process::LinuxProcessTable;

    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;
    #[cfg(target_os = "macos")]
    let processes = runleash_sys::macos::process::MacOsProcessTable;

    let loaded = match load_status_context(cli, &system) {
        Ok(loaded) => loaded,
        Err(failure) => {
            emit_warnings(cli.quiet || args.json, &failure.warnings);
            emit_error(failure.err.message());
            return failure.err.exit_code();
        }
    };

    emit_warnings(cli.quiet || args.json, &loaded.warnings);

    let slot_reader = SlotReader::new(loaded.state_dir.clone());
    let state_health = slot_reader.check_health();
    emit_warnings(cli.quiet || args.json, &state_health.warnings);

    let current_boot = boot_id().ok();
    let recent_limit = args.recent.unwrap_or(DEFAULT_RECENT_LIMIT);
    let state_snapshot = match collect_state_status(
        &StatusOptions {
            state_dir: &loaded.state_dir,
            configured_slots: loaded.resolved.config.slots.count,
            recent_limit,
            now: SystemTime::now(),
            current_boot: current_boot.as_deref(),
        },
        &processes,
    ) {
        Ok(snap) => snap,
        Err(err) => {
            emit_error(&format!(
                "failed to inspect state directory `{}`: {err}",
                loaded.state_dir.display()
            ));
            return exit_code::INTERNAL;
        }
    };

    emit_warnings(cli.quiet || args.json, &state_snapshot.warnings);

    let mut watch_paths = vec![loaded.cwd.clone()];
    if let Some(ancestor) = nearest_existing_ancestor(&loaded.state_dir) {
        if ancestor != loaded.cwd {
            watch_paths.push(ancestor);
        }
    }

    let mut extra_degraded: Vec<&str> = loaded.degraded.to_vec();
    for tag in state_health.degraded {
        if !extra_degraded.contains(&tag) {
            extra_degraded.push(tag);
        }
    }

    let fixed_slots = FixedSlotProbe(state_snapshot.slots);
    let check_report = match run_check_with_probes(
        loaded.scopes,
        &system,
        &fixed_slots,
        &processes,
        &loaded.resolved.config,
        CheckFor::Agent,
        &watch_paths,
        &extra_degraded,
    ) {
        Ok(report) => report,
        Err(err) => {
            emit_error(&format!("failed to collect system readings: {err}"));
            return exit_code::INTERNAL;
        }
    };

    let report = StatusReportDoc {
        schema: STATUS_SCHEMA_V1.to_owned(),
        system: check_report.readings,
        active: state_snapshot.active,
        waiting: state_snapshot.waiting,
        recent: state_snapshot.recent,
        orphaned: state_snapshot.orphaned,
        degraded: check_report.degraded,
    };

    let (rendered, trailing_newline) = if args.json {
        match format_status_json(&report) {
            Ok(text) => (text, true),
            Err(err) => {
                emit_error(&format!("failed to render JSON: {err}"));
                return exit_code::INTERNAL;
            }
        }
    } else {
        (format_status_human(&report), false)
    };

    if let Err(err) = write_stdout_raw(&rendered, trailing_newline) {
        emit_error(&format!("failed to write output: {err}"));
        return exit_code::INTERNAL;
    }

    exit_code::OK
}

fn load_status_context(
    cli: &Cli,
    system: &dyn SystemProbe,
) -> Result<LoadedStatusContext, Box<LoadFailure>> {
    let env_state_dir = std::env::var_os("RUNLEASH_STATE_DIR");
    let env_config = std::env::var_os("RUNLEASH_CONFIG");

    let resolved_paths: ResolvedPaths = resolve_paths(
        cli.config.as_deref(),
        cli.no_global_config,
        env_state_dir.as_deref(),
        env_config.as_deref(),
        lookup_home_for_command,
    )
    .map_err(|err| {
        Box::new(LoadFailure {
            err: map_path_resolve_error(err),
            warnings: Vec::new(),
        })
    })?;

    let mut warnings = resolved_paths.warnings.clone();
    let mut degraded: Vec<&'static str> = resolved_paths.degraded.clone();
    let mut home = resolved_paths.home;

    let cwd = std::env::current_dir().map_err(|err| {
        Box::new(LoadFailure {
            err: LoadError::Internal(format!("failed to determine current directory: {err}")),
            warnings: warnings.clone(),
        })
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
                        return Err(Box::new(LoadFailure {
                            err: LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                            warnings,
                        }));
                    }
                },
                Ok(None) => None,
                Err(err) => return Err(Box::new(LoadFailure { err, warnings })),
            }
        }
        None => None,
    };

    let raw_project: Option<(PathBuf, RawProjectConfig)> = match &project_config {
        Some(path) => match read_config_file(path, true) {
            Ok(Some(content)) => match parse_project_toml(&content) {
                Ok(parsed) => Some((path.clone(), parsed)),
                Err(err) => {
                    return Err(Box::new(LoadFailure {
                        err: LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                        warnings,
                    }));
                }
            },
            Ok(None) => None,
            Err(err) => return Err(Box::new(LoadFailure { err, warnings })),
        },
        None => None,
    };

    let env_overrides = match read_env_overrides() {
        Ok(env) => env,
        Err(err) => return Err(Box::new(LoadFailure { err, warnings })),
    };

    let needs_tilde = raw_global
        .as_ref()
        .is_some_and(|(_, g)| global_uses_tilde(g))
        || raw_project
            .as_ref()
            .is_some_and(|(_, p)| project_uses_tilde(p));

    if needs_tilde && home.is_none() {
        if let Ok(resolved_home) = lookup_home_for_command() {
            home = Some(resolved_home);
        }
    }

    let scopes = match system.memory_scopes() {
        Ok(scopes) => scopes,
        Err(_) => {
            degraded.push("memory_probe_unavailable");
            Vec::new()
        }
    };
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);
    let defaults = Config::defaults_for_ram_bytes(ram_bytes);

    let resolved = match resolve_config(
        &defaults,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        raw_project.as_ref().map(|(p, c)| (p.as_path(), c)),
        &env_overrides,
        &FlagOverrides::default(),
        home.as_ref().map(|h| h.path.as_path()),
    ) {
        Ok(r) => r,
        Err(err) => {
            return Err(Box::new(LoadFailure {
                err: config_error_to_load_error(&err),
                warnings,
            }));
        }
    };

    for warn in &resolved.warnings {
        warnings.push(warn.to_string());
    }

    Ok(LoadedStatusContext {
        resolved,
        cwd,
        state_dir: resolved_paths.state_dir,
        scopes,
        degraded,
        warnings,
    })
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

fn read_env_overrides() -> Result<EnvOverrides, LoadError> {
    Ok(EnvOverrides {
        memory: read_env_utf8("RUNLEASH_MEMORY")?,
        timeout: read_env_utf8("RUNLEASH_TIMEOUT")?,
        queue_timeout: read_env_utf8("RUNLEASH_QUEUE_TIMEOUT")?,
        disk_floor: read_env_utf8("RUNLEASH_DISK_FLOOR")?,
        threads: read_env_utf8("RUNLEASH_THREADS")?,
    })
}

fn read_env_utf8(name: &str) -> Result<Option<String>, LoadError> {
    match std::env::var_os(name) {
        None => Ok(None),
        Some(raw) => match raw.into_string() {
            Ok(s) => Ok(Some(s)),
            Err(_) => Err(LoadError::Usage(format!(
                "environment variable `{name}` is not valid UTF-8"
            ))),
        },
    }
}

fn path_starts_with_tilde(path: &Path) -> bool {
    path.strip_prefix("~").is_ok()
}

fn global_uses_tilde(raw: &RawGlobalConfig) -> bool {
    if let Some(run) = &raw.run {
        if let Some(TmpRoot::Path(p)) = &run.tmp_root {
            if path_starts_with_tilde(p) {
                return true;
            }
        }
    }
    if let Some(prune) = &raw.prune {
        if prune
            .keep
            .as_ref()
            .is_some_and(|ks| ks.iter().any(|p| path_starts_with_tilde(p)))
        {
            return true;
        }
        if prune
            .consumer_roots
            .as_ref()
            .is_some_and(|rs| rs.iter().any(|p| path_starts_with_tilde(p)))
        {
            return true;
        }
    }
    false
}

fn project_uses_tilde(raw: &RawProjectConfig) -> bool {
    if let Some(run) = &raw.run {
        if let Some(TmpRoot::Path(p)) = &run.tmp_root {
            if path_starts_with_tilde(p) {
                return true;
            }
        }
    }
    raw.prune.as_ref().is_some_and(|prune| {
        prune
            .keep
            .as_ref()
            .is_some_and(|ks| ks.iter().any(|p| path_starts_with_tilde(p)))
    })
}

fn lookup_home_for_command() -> io::Result<ResolvedHome> {
    lookup_home()
}

fn emit_warnings(suppress: bool, warnings: &[String]) {
    if suppress {
        return;
    }
    let mut stderr = io::stderr().lock();
    for warning in warnings {
        let safe = escape_terminal_control(warning);
        let _ = writeln!(stderr, "runleash: warning: {safe}");
    }
}

fn emit_error(message: &str) {
    let _ = writeln!(io::stderr(), "runleash: {message}");
}

fn write_stdout_raw(text: &str, trailing_newline: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(text.as_bytes())?;
    if trailing_newline {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()
}
