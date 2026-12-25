//! `runleash run` command entry point (sections 3.3 and 5.9).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use runleash_core::capacity::smallest_scope_total;
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_env_override_pair, parse_global_toml,
    parse_project_toml,
};
use runleash_core::config::{
    ConfigError, EnvOverrides, FlagOverrides, OnLogCap, OutputMode, ResolvedConfig, TmpRoot,
    resolve_config_for_ram,
};
use runleash_core::reason::exit_code;
use runleash_core::traits::SystemProbe;
use runleash_core::tree::RUN_ID_ENV_VAR;
use runleash_governor::{
    NestedMode, REEXEC_ENV_VAR, SupervisorError, SupervisorRequest, detect_nested_mode,
    run_supervisor,
};
use runleash_sys::unix::flock::current_euid;
use runleash_sys::unix::home::{PathResolveError, ResolvedPaths, resolve_paths};
use runleash_sys::unix::spawn::{poll_writable, resolve_default_shell, write_fd};

use crate::cli::{Cli, OnLogCapArg, OutputModeArg, RunArgs};
use crate::commands::config::{discover_project_config, lookup_home_for_command};
use crate::render::run::{format_run_human_diagnostics, format_run_json};

/// Fallback RAM size (16 GiB) used only when no memory scope reports a positive total.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

const DIAGNOSTIC_TIMEOUT: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub(super) enum LoadError {
    Usage(String),
    Internal(String),
}

impl LoadError {
    pub(super) fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => exit_code::USAGE,
            Self::Internal(_) => exit_code::INTERNAL,
        }
    }

    pub(super) fn message(&self) -> &str {
        match self {
            Self::Usage(m) | Self::Internal(m) => m,
        }
    }
}

/// Runs `runleash run` and returns the section 3.2 exit code.
pub fn execute(cli: &Cli, args: &RunArgs) -> i32 {
    let mut paths = match resolve_run_paths(cli) {
        Ok(paths) => paths,
        Err(err) => {
            emit_startup_warnings(cli, args, &[]);
            emit_error(err.message());
            return err.exit_code();
        }
    };
    let cwd = match resolve_cwd(args.cwd.as_deref()) {
        Ok(cwd) => cwd,
        Err(err) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(err.message());
            return err.exit_code();
        }
    };

    // Resolve command vs `--shell[=PATH]` (section 3.3.1).
    let (program, cmd_args, display_command, default_label) = match resolve_command(args) {
        Ok(parts) => parts,
        Err(msg) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(msg);
            return exit_code::USAGE;
        }
    };

    // Section 3.3.2 step 2 & section 5.6: Check `RUNLEASH_RUN_ID` before queueing.
    // Defer emitting startup/root warnings until after `StaleCopiedMarker` so re-exec
    // does not print duplicate warnings.
    match detect_nested_mode(&paths.state_dir) {
        Ok(NestedMode::TopLevel) => {}
        Ok(NestedMode::NestedLive { run_id }) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            return exec_nested_live(cli, args, &run_id, &cwd, &program, &cmd_args);
        }
        Ok(NestedMode::StaleLeftover { run_id, reason }) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(format_args!(
                "refusing to start inside dead run `{run_id}` ({reason})"
            ));
            return exit_code::INTERNAL;
        }
        Ok(NestedMode::ReexecLoop { run_id }) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(format_args!(
                "refusing to re-exec: {RUN_ID_ENV_VAR} (`{run_id}`) is still set \
                 while {REEXEC_ENV_VAR} is active"
            ));
            return exit_code::INTERNAL;
        }
        Ok(NestedMode::StaleCopiedMarker { .. }) => {
            return reexec_without_stale_marker();
        }
        Err(err) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(format_args!("failed to inspect nested run state: {err}"));
            return exit_code::INTERNAL;
        }
    }

    // Only the supervisor owns limits. Do not validate ignored inner overrides
    // against the policy ceilings of a new run (section 5.6).
    let resolved = match load_run_config(cli, &paths, &cwd, &run_overrides(args)) {
        Ok(resolved) => resolved,
        Err(err) => {
            emit_startup_warnings(cli, args, &paths.warnings);
            emit_error(err.message());
            return err.exit_code();
        }
    };
    for warning in &resolved.warnings {
        paths.warnings.push(warning.to_string());
    }
    emit_startup_warnings(cli, args, &paths.warnings);

    let label = args.label.clone().unwrap_or(default_label);

    let req = SupervisorRequest {
        state_dir: paths.state_dir,
        cwd,
        program,
        args: cmd_args,
        display_command,
        label,
        config: resolved.config,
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
                        if let Err(err) = writeln!(out, "{json}").and_then(|()| out.flush()) {
                            emit_error(format_args!("failed to write JSON receipt: {err}"));
                            return exit_code::INTERNAL;
                        }
                    }
                    Err(err) => {
                        emit_error(err);
                        return exit_code::INTERNAL;
                    }
                }
            } else if !cli.quiet {
                let diag =
                    format_run_human_diagnostics(&result.receipt, result.receipt_path.as_deref());
                emit_final_diagnostic(diag);
            }
            result.exit_code
        }
        Err(SupervisorError::Usage(msg)) => {
            emit_error(msg);
            exit_code::USAGE
        }
        Err(SupervisorError::Internal(msg)) => {
            emit_error(msg);
            exit_code::INTERNAL
        }
    }
}

fn emit_error(message: impl std::fmt::Display) {
    emit_final_diagnostic(format!("runleash: {message}\n"));
}

/// Only for paths about to return from the CLI. Another writer can fill a pipe
/// after poll reports it writable, so even the last write needs a bounded wait.
fn emit_final_diagnostic(text: String) {
    if text.is_empty() {
        return;
    }
    let deadline = Instant::now() + DIAGNOSTIC_TIMEOUT;
    let (done, completion) = mpsc::channel();
    let _writer = thread::Builder::new()
        .name("runleash-diagnostic".to_owned())
        .spawn(move || {
            write_stderr_until(&text, deadline);
            let _ = done.send(());
        });
    let remaining = deadline.saturating_duration_since(Instant::now());
    let _ = completion.recv_timeout(remaining);
}

/// Use raw writes so a slow caller cannot hold the global stderr lock. Changing
/// O_NONBLOCK on inherited stderr would also change the caller's descriptor.
fn write_stderr_until(text: &str, deadline: Instant) {
    let stderr = io::stderr();
    let fd = stderr.as_fd();
    let mut bytes = text.as_bytes();
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let ms = i32::try_from(remaining.as_millis()).unwrap_or(1).max(1);
        let Ok(status) = poll_writable(fd, ms) else {
            break;
        };
        if status.hup || (!status.ready && !status.err) {
            break;
        }
        // Limit each write to the POSIX minimum PIPE_BUF.
        match write_fd(fd, &bytes[..bytes.len().min(512)]) {
            Ok(0) => break,
            Ok(n) => bytes = &bytes[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => break,
        }
    }
}

fn emit_startup_warnings(cli: &Cli, args: &RunArgs, warnings: &[String]) {
    if cli.quiet || args.json {
        return;
    }
    // Stay single-threaded until the supervisor finishes forking.
    let deadline = Instant::now() + DIAGNOSTIC_TIMEOUT;
    if current_euid() == 0 {
        write_stderr_until("runleash: warning: running as root\n", deadline);
    }
    for w in warnings {
        write_stderr_until(&format!("runleash: warning: {w}\n"), deadline);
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

pub(super) fn resolve_run_paths(cli: &Cli) -> Result<ResolvedPaths, LoadError> {
    resolve_paths(
        cli.config.as_deref(),
        cli.no_global_config,
        std::env::var_os("RUNLEASH_STATE_DIR").as_deref(),
        std::env::var_os("RUNLEASH_CONFIG").as_deref(),
        lookup_home_for_command,
    )
    .map_err(map_path_resolve_error)
}

pub(super) fn resolve_cwd(explicit: Option<&Path>) -> Result<PathBuf, LoadError> {
    let Some(path) = explicit else {
        return std::env::current_dir().map_err(|err| {
            LoadError::Internal(format!("failed to determine current directory: {err}"))
        });
    };
    let meta = fs::metadata(path).map_err(|err| {
        LoadError::Usage(format!(
            "`--cwd` path `{}` is not accessible: {err}",
            path.to_string_lossy()
        ))
    })?;
    if !meta.is_dir() {
        return Err(LoadError::Usage(format!(
            "`--cwd` path `{}` is not a directory",
            path.to_string_lossy()
        )));
    }
    Ok(fs::canonicalize(path).unwrap_or_else(|_| path.to_owned()))
}

fn run_overrides(args: &RunArgs) -> FlagOverrides {
    FlagOverrides {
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
    }
}

/// Resolve the same policy for a real run and a hook's suggested wrapper.
pub(super) fn load_run_config(
    cli: &Cli,
    paths: &ResolvedPaths,
    cwd: &Path,
    flags: &FlagOverrides,
) -> Result<ResolvedConfig, LoadError> {
    let project_path = if cli.no_project_config {
        None
    } else {
        discover_project_config(cwd, paths.global_config.as_deref())
    };
    let global = load_config_file(
        paths.global_config.as_deref(),
        paths.global_config_source.is_explicit(),
        parse_global_toml,
    )?;
    let project = load_config_file(project_path.as_deref(), true, parse_project_toml)?;
    let env = read_env_overrides()?;

    let needs_tilde = global.as_ref().is_some_and(global_uses_tilde)
        || project.as_ref().is_some_and(project_uses_tilde);
    let mut home = paths.home.clone();
    if needs_tilde && home.is_none() {
        home = lookup_home_for_command().ok();
    }

    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;
    let scopes = system.memory_scopes().unwrap_or_default();
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);

    resolve_config_for_ram(
        ram_bytes,
        paths.global_config.as_deref().zip(global.as_ref()),
        project_path.as_deref().zip(project.as_ref()),
        &env,
        flags,
        home.as_ref().map(|h| h.path.as_path()),
    )
    .map_err(|err| config_error_to_load_error(&err))
}

fn load_config_file<T>(
    path: Option<&Path>,
    must_exist: bool,
    parse: fn(&str) -> Result<T, ConfigError>,
) -> Result<Option<T>, LoadError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let Some(content) = read_config_file(path, must_exist)? else {
        return Ok(None);
    };
    let parsed = parse(&content)
        .map_err(|err| LoadError::Usage(format!("{}: {err}", path.to_string_lossy())))?;
    Ok(Some(parsed))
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

/// Lists all CLI flags provided on `args` that are ignored in nested mode (section 5.6).
/// `--cwd`, `--shell`, and `--env` are honored; `--json` is rejected with exit 2.
fn collect_nested_ignored_flags(args: &RunArgs) -> Vec<&'static str> {
    let mut ignored = Vec::new();
    if args.memory.is_some() {
        ignored.push("--memory");
    }
    if args.timeout.is_some() {
        ignored.push("--timeout");
    }
    if args.queue_timeout.is_some() {
        ignored.push("--queue-timeout");
    }
    if args.disk_floor.is_some() {
        ignored.push("--disk-floor");
    }
    if args.log_cap.is_some() {
        ignored.push("--log-cap");
    }
    if args.on_log_cap.is_some() {
        ignored.push("--on-log-cap");
    }
    if args.threads.is_some() {
        ignored.push("--threads");
    }
    if args.output.is_some() {
        ignored.push("--output");
    }
    if args.receipt.is_some() {
        ignored.push("--receipt");
    }
    if args.label.is_some() {
        ignored.push("--label");
    }
    if args.keep_tmp {
        ignored.push("--keep-tmp");
    }
    ignored
}

fn exec_nested_live(
    cli: &Cli,
    args: &RunArgs,
    run_id: &str,
    cwd: &Path,
    program: &OsString,
    cmd_args: &[OsString],
) -> i32 {
    if args.json {
        emit_error(format_args!(
            "cannot use --json in nested mode inside live run `{run_id}`. \
             The outer run owns the receipt and stdout belongs to the command"
        ));
        return exit_code::USAGE;
    }

    let mut cmd = Command::new(program);
    cmd.args(cmd_args)
        .current_dir(cwd)
        .env_remove(REEXEC_ENV_VAR);
    for entry in &args.env_overrides {
        match parse_env_override_pair(entry) {
            Ok((key, value)) => {
                cmd.env(key, value);
            }
            Err(err) => {
                emit_error(err);
                return exit_code::USAGE;
            }
        }
    }

    if !cli.quiet {
        let ignored = collect_nested_ignored_flags(args);
        let action = if ignored.is_empty() {
            "running command directly".to_owned()
        } else {
            format!("ignoring {}", ignored.join(", "))
        };
        let notice = format!(
            "runleash: nested inside live run `{run_id}`. The outer run limits apply, {action}\n"
        );
        write_stderr_until(&notice, Instant::now() + DIAGNOSTIC_TIMEOUT);
    }

    let err = cmd.exec();
    let name = program.to_string_lossy();
    emit_error(format_args!("failed to start `{name}`: {err}"));
    if err.kind() == io::ErrorKind::NotFound {
        exit_code::NOT_FOUND
    } else {
        exit_code::NOT_EXECUTABLE
    }
}

fn reexec_without_stale_marker() -> i32 {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            emit_error(format_args!(
                "failed to locate current executable for clean re-exec: {err}"
            ));
            return exit_code::INTERNAL;
        }
    };

    let _ = io::stdout().flush();

    let mut cmd = Command::new(&exe);
    cmd.args(std::env::args_os().skip(1))
        .env_remove(RUN_ID_ENV_VAR)
        .env(REEXEC_ENV_VAR, "1");

    let err = cmd.exec();
    let name = exe.display();
    emit_error(format_args!(
        "failed to re-exec `{name}` with clean environment: {err}"
    ));
    exit_code::INTERNAL
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn collect_nested_ignored_flags_lists_only_given_ignored_flags() {
        let parsed = Cli::try_parse_from([
            "runleash", "run", "--cwd", "/tmp", "--env", "FOO=bar", "--shell", "--", "echo hi",
        ])
        .unwrap();
        let crate::cli::Command::Run(run_args) = parsed.command else {
            panic!("expected run command");
        };
        assert!(collect_nested_ignored_flags(&run_args).is_empty());

        let parsed_ignored = Cli::try_parse_from([
            "runleash",
            "run",
            "--memory",
            "2GiB",
            "--timeout",
            "5m",
            "--queue-timeout",
            "1m",
            "--disk-floor",
            "1GiB",
            "--log-cap",
            "1MiB",
            "--on-log-cap",
            "kill",
            "--threads",
            "2",
            "--output",
            "log",
            "--receipt",
            "/tmp/r.json",
            "--label",
            "inner",
            "--keep-tmp",
            "--",
            "true",
        ])
        .unwrap();
        let crate::cli::Command::Run(run_args) = parsed_ignored.command else {
            panic!("expected run command");
        };
        assert_eq!(
            collect_nested_ignored_flags(&run_args),
            vec![
                "--memory",
                "--timeout",
                "--queue-timeout",
                "--disk-floor",
                "--log-cap",
                "--on-log-cap",
                "--threads",
                "--output",
                "--receipt",
                "--label",
                "--keep-tmp",
            ]
        );
    }
}
