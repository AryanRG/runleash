//! `runleash run` command entry point (sections 3.3 and 5.9).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use runleash_core::capacity::smallest_scope_total;
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    Config, ConfigError, EnvOverrides, FlagOverrides, OnLogCap, OutputMode, ResolvedConfig,
    TmpRoot, resolve_config,
};
use runleash_core::reason::exit_code;
use runleash_core::traits::SystemProbe;
use runleash_governor::{SupervisorError, SupervisorRequest, run_supervisor};
use runleash_sys::unix::flock::current_euid;
use runleash_sys::unix::home::{
    PathResolveError, ResolvedHome, ResolvedPaths, lookup_home, resolve_paths,
};
use runleash_sys::unix::spawn::resolve_default_shell;

use crate::cli::{Cli, OnLogCapArg, OutputModeArg, RunArgs};
use crate::commands::config::discover_project_config;
use crate::render::run::{format_run_human_diagnostics, format_run_json};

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

struct LoadedRunContext {
    resolved: ResolvedConfig,
    cwd: PathBuf,
    state_dir: PathBuf,
    warnings: Vec<String>,
}

/// Runs `runleash run` and returns the section 3.2 exit code.
pub fn execute(cli: &Cli, args: &RunArgs) -> i32 {
    if current_euid() == 0 && !cli.quiet && !args.json {
        let _ = writeln!(io::stderr(), "runleash: warning: running as root");
    }

    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;

    let loaded = match load_run_context(cli, args, &system) {
        Ok(loaded) => loaded,
        Err(failure) => {
            if !cli.quiet && !args.json {
                for w in &failure.warnings {
                    let _ = writeln!(io::stderr(), "runleash: warning: {w}");
                }
            }
            let _ = writeln!(io::stderr(), "runleash: {}", failure.err.message());
            return failure.err.exit_code();
        }
    };

    if !cli.quiet && !args.json {
        for w in &loaded.warnings {
            let _ = writeln!(io::stderr(), "runleash: warning: {w}");
        }
    }

    // Resolve command vs `--shell[=PATH]` (section 3.3.1).
    let (program, cmd_args, display_command, default_label) = match resolve_command(args) {
        Ok(parts) => parts,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "runleash: {msg}");
            return exit_code::USAGE;
        }
    };

    let label = args.label.clone().unwrap_or(default_label);

    let req = SupervisorRequest {
        state_dir: loaded.state_dir,
        cwd: loaded.cwd,
        program,
        args: cmd_args,
        display_command,
        label,
        config: loaded.resolved.config,
        keep_tmp: args.keep_tmp,
        json_output: args.json,
        quiet: cli.quiet,
        receipt_copy_path: args.receipt.clone(),
        runleash_version: env!("CARGO_PKG_VERSION").to_owned(),
    };

    match run_supervisor(req) {
        Ok(result) => {
            if args.json {
                match format_run_json(&result.receipt) {
                    Ok(json) => {
                        let mut out = io::stdout().lock();
                        let _ = writeln!(out, "{json}");
                        let _ = out.flush();
                    }
                    Err(err) => {
                        let _ = writeln!(io::stderr(), "runleash: {err}");
                        return exit_code::INTERNAL;
                    }
                }
            } else if !cli.quiet {
                let diag =
                    format_run_human_diagnostics(&result.receipt, result.receipt_path.as_deref());
                if !diag.is_empty() {
                    let _ = write!(io::stderr(), "{diag}");
                }
            }
            result.exit_code
        }
        Err(SupervisorError::Usage(msg)) => {
            let _ = writeln!(io::stderr(), "runleash: {msg}");
            exit_code::USAGE
        }
        Err(SupervisorError::Internal(msg)) => {
            let _ = writeln!(io::stderr(), "runleash: {msg}");
            exit_code::INTERNAL
        }
    }
}

type ResolvedCommand = (OsString, Vec<OsString>, Vec<String>, String);

fn resolve_command(args: &RunArgs) -> Result<ResolvedCommand, String> {
    if args.command.is_empty() {
        return Err("missing command to run".to_owned());
    }

    if let Some(ref shell_opt) = args.shell {
        if args.command.len() != 1 {
            return Err("`--shell` accepts exactly one command string".to_owned());
        }
        let shell_path = if shell_opt.is_empty() {
            resolve_default_shell(std::env::var_os("PATH").as_deref())
        } else {
            PathBuf::from(shell_opt)
        };
        let program = shell_path.into_os_string();
        let script = args.command[0].clone();
        let display_command = vec![
            program.to_string_lossy().into_owned(),
            "-c".to_owned(),
            script.to_string_lossy().into_owned(),
        ];
        let default_label = Path::new(&program).file_name().map_or_else(
            || program.to_string_lossy().into_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        return Ok((
            program,
            vec![OsString::from("-c"), script],
            display_command,
            default_label,
        ));
    }

    let program = args.command[0].clone();
    let cmd_args = args.command[1..].to_vec();
    let display_command: Vec<String> = args
        .command
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let default_label = Path::new(&program).file_name().map_or_else(
        || program.to_string_lossy().into_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    Ok((program, cmd_args, display_command, default_label))
}

fn load_run_context(
    cli: &Cli,
    args: &RunArgs,
    system: &dyn SystemProbe,
) -> Result<LoadedRunContext, Box<LoadFailure>> {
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
    let mut home = resolved_paths.home;

    let cwd = if let Some(ref explicit_cwd) = args.cwd {
        match fs::metadata(explicit_cwd) {
            Ok(meta) if meta.is_dir() => {
                fs::canonicalize(explicit_cwd).unwrap_or_else(|_| explicit_cwd.clone())
            }
            Ok(_) => {
                return Err(Box::new(LoadFailure {
                    err: LoadError::Usage(format!(
                        "`--cwd` path `{}` is not a directory",
                        explicit_cwd.to_string_lossy()
                    )),
                    warnings,
                }));
            }
            Err(err) => {
                return Err(Box::new(LoadFailure {
                    err: LoadError::Usage(format!(
                        "`--cwd` path `{}` is not accessible: {err}",
                        explicit_cwd.to_string_lossy()
                    )),
                    warnings,
                }));
            }
        }
    } else {
        std::env::current_dir().map_err(|err| {
            Box::new(LoadFailure {
                err: LoadError::Internal(format!("failed to determine current directory: {err}")),
                warnings: warnings.clone(),
            })
        })?
    };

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

    let flag_overrides = FlagOverrides {
        memory: args.memory.clone(),
        timeout: args.timeout.clone(),
        queue_timeout: args.queue_timeout.clone(),
        disk_floor: args.disk_floor.clone(),
        log_cap: args.log_cap.clone(),
        on_log_cap: args.on_log_cap.map(|v| match v {
            OnLogCapArg::Truncate => OnLogCap::Truncate,
            OnLogCapArg::Kill => OnLogCap::Kill,
        }),
        threads: args.threads.clone(),
        output: if args.json {
            Some(OutputMode::Log)
        } else {
            args.output.map(|v| match v {
                OutputModeArg::Stream => OutputMode::Stream,
                OutputModeArg::Log => OutputMode::Log,
                OutputModeArg::Both => OutputMode::Both,
            })
        },
        env_overrides: args.env_overrides.clone(),
        older_than: None,
        min_size: None,
        keep: Vec::new(),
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

    let scopes = system.memory_scopes().unwrap_or_default();
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);
    let defaults = Config::defaults_for_ram_bytes(ram_bytes);

    let resolved = match resolve_config(
        &defaults,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        raw_project.as_ref().map(|(p, c)| (p.as_path(), c)),
        &env_overrides,
        &flag_overrides,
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

    Ok(LoadedRunContext {
        resolved,
        cwd,
        state_dir: resolved_paths.state_dir,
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
