//! `runleash check` command implementation (sections 3.4 and 4.2).

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use runleash_core::capacity::{
    CheckFor, CheckPolicy, Readings, build_check_report, resolve_max_agents, smallest_scope_total,
};
use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    Config, ConfigError, EnvOverrides, FlagOverrides, ResolvedConfig, TmpRoot,
    resolve_config_for_ram,
};
use runleash_core::reason::{CheckVerdict, exit_code};
use runleash_core::schema::check::CheckReport;
use runleash_core::traits::{
    CommandLine, MemoryScope, ProcInfo, ProcessTable, SlotProbe, SystemProbe,
};
use runleash_governor::live_runs::SlotReader;
use runleash_governor::tmpdir::probe_tmp_root_for_disk;
use runleash_sys::unix::home::{
    HOME_FROM_ENV_DEGRADED, PathResolveError, ResolvedHome, ResolvedPaths, StateDirSource,
    lookup_home, resolve_paths,
};

use crate::cli::{CheckArgs, CheckForArg, Cli};
use crate::commands::config::discover_project_config;
use crate::render::check::{format_check_human, format_check_json};

/// Fallback RAM size (16 GiB) used only when no memory scope reports a positive total.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Maximum wrapper/interpreter unwrapping depth when matching agent processes.
const MAX_INTERPRETER_DEPTH: usize = 4;

/// Internal error classification mapping failures to section 3.2 exit codes.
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

struct LoadedCheck {
    resolved: ResolvedConfig,
    cwd: PathBuf,
    state_dir: PathBuf,
    scopes: Vec<MemoryScope>,
    degraded: Vec<&'static str>,
    warnings: Vec<String>,
}

enum Interpreter {
    Env,
    Python,
    NodeLike,
    Shell,
}

/// Runs `runleash check` and returns the section 3.2/3.4 exit code.
pub fn execute(cli: &Cli, args: &CheckArgs) -> i32 {
    #[cfg(target_os = "linux")]
    let system = runleash_sys::linux::system::LinuxSystemProbe;
    #[cfg(target_os = "linux")]
    let processes = runleash_sys::linux::process::LinuxProcessTable;

    #[cfg(target_os = "macos")]
    let system = runleash_sys::macos::system::MacOsSystemProbe;
    #[cfg(target_os = "macos")]
    let processes = runleash_sys::macos::process::MacOsProcessTable;

    let loaded = match load_check_context(cli, &system) {
        Ok(loaded) => loaded,
        Err(failure) => {
            emit_warnings(cli.quiet, &failure.warnings);
            emit_error(failure.err.message());
            return failure.err.exit_code();
        }
    };

    emit_warnings(cli.quiet, &loaded.warnings);

    let watch_paths = watched_disk_paths(
        &loaded.cwd,
        &loaded.state_dir,
        &loaded.resolved.config.run.tmp_root,
    );

    let target = match args.target {
        CheckForArg::Agent => CheckFor::Agent,
        CheckForArg::Run => CheckFor::Run,
    };

    let slot_reader = SlotReader::new(loaded.state_dir.clone());
    let state_health = slot_reader.check_health();
    emit_warnings(cli.quiet, &state_health.warnings);

    let mut extra_degraded: Vec<&str> = loaded.degraded.to_vec();
    for tag in state_health.degraded {
        if !extra_degraded.contains(&tag) {
            extra_degraded.push(tag);
        }
    }

    let report = match run_check_with_probes(
        loaded.scopes,
        &system,
        &slot_reader,
        &processes,
        &loaded.resolved.config,
        target,
        &watch_paths,
        &extra_degraded,
    ) {
        Ok(report) => report,
        Err(err) => {
            emit_error(&format!("failed to evaluate capacity: {err}"));
            return exit_code::INTERNAL;
        }
    };

    let (rendered, trailing_newline) = if args.json {
        match format_check_json(&report) {
            Ok(text) => (text, true),
            Err(err) => {
                emit_error(&format!("failed to render JSON: {err}"));
                return exit_code::INTERNAL;
            }
        }
    } else {
        (format_check_human(&report), false)
    };

    if let Err(err) = write_stdout_raw(&rendered, trailing_newline) {
        emit_error(&format!("failed to write output: {err}"));
        return exit_code::INTERNAL;
    }

    match report.verdict {
        CheckVerdict::Go => exit_code::OK,
        CheckVerdict::Hold => exit_code::HOLD_OR_PARTIAL,
    }
}

/// Evaluates system, slot, disk, and agent readings against `config` and returns
/// a `runleash.check/v1` report.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_check_with_probes(
    scopes: Vec<MemoryScope>,
    system: &dyn SystemProbe,
    slots: &dyn SlotProbe,
    processes: &dyn ProcessTable,
    config: &Config,
    target: CheckFor,
    watch_paths: &[PathBuf],
    extra_degraded: &[&str],
) -> io::Result<CheckReport> {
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
                        Some(current) => current.min(bytes),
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

    let slot_counts = slots.slot_counts(config.slots.count)?;
    let mut degraded: Vec<&str> = extra_degraded.to_vec();

    let active_agents = match count_active_agents(processes, &config.check.agent_names) {
        Ok(count) => count,
        Err(_) => {
            degraded.push("agent_probe_unavailable");
            0
        }
    };

    let readings = Readings {
        scopes,
        disk_free_bytes: disk_free.unwrap_or(u64::MAX),
        slots: slot_counts,
        active_agents,
    };
    let policy = CheckPolicy {
        target,
        disk_floor_bytes: config.run.disk_floor_bytes,
        max_agents: resolve_max_agents(config.check.max_agents, ram_bytes),
        max_swap: config.check.max_swap,
    };

    Ok(build_check_report(&readings, disk_free, &policy, &degraded))
}

/// Counts root active agent processes whose executable or interpreter script
/// base name exactly matches one of `agent_names` (section 3.4).
pub(crate) fn count_active_agents(
    table: &dyn ProcessTable,
    agent_names: &[String],
) -> io::Result<usize> {
    let snapshot = match table.snapshot() {
        Ok(procs) => procs,
        Err(err) if err.kind() == io::ErrorKind::Unsupported => return Ok(0),
        Err(err) => return Err(err),
    };

    let mut ppid_map = HashMap::with_capacity(snapshot.len());
    for proc_info in &snapshot {
        ppid_map.insert(proc_info.id.pid, proc_info.ppid);
    }

    let mut matched = HashSet::new();
    for proc_info in &snapshot {
        if proc_info.zombie {
            continue;
        }
        let cmd = table.command(proc_info.id);
        if command_matches_agent(proc_info, cmd.as_ref(), agent_names) {
            matched.insert(proc_info.id.pid);
        }
    }

    let mut root_count = 0usize;
    for &pid in &matched {
        if !has_matched_ancestor(pid, &ppid_map, &matched) {
            root_count += 1;
        }
    }

    Ok(root_count)
}

fn has_matched_ancestor(pid: i32, ppid_map: &HashMap<i32, i32>, matched: &HashSet<i32>) -> bool {
    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut current = pid;
    while let Some(&ppid) = ppid_map.get(&current) {
        if ppid <= 0 || ppid == current || !visited.insert(ppid) {
            break;
        }
        if matched.contains(&ppid) {
            return true;
        }
        current = ppid;
    }
    false
}

fn command_matches_agent(
    proc_info: &ProcInfo,
    cmd: Option<&CommandLine>,
    agent_names: &[String],
) -> bool {
    let Some(cmd) = cmd else {
        return os_basename(&proc_info.name)
            .is_some_and(|name| matches_agent_name(name, agent_names));
    };

    let (program, rest): (&OsStr, &[OsString]) = if let Some(exe) = cmd.exe.as_deref() {
        (exe.as_os_str(), cmd.args.get(1..).unwrap_or(&[]))
    } else if let Some((first, tail)) = cmd.args.split_first() {
        (first.as_os_str(), tail)
    } else {
        return os_basename(&proc_info.name)
            .is_some_and(|name| matches_agent_name(name, agent_names));
    };

    match_program(program, rest, agent_names, 0)
}

fn match_program(program: &OsStr, rest: &[OsString], agent_names: &[String], depth: usize) -> bool {
    let Some(base) = os_basename(program) else {
        return false;
    };
    if matches_agent_name(base, agent_names) {
        return true;
    }
    if depth >= MAX_INTERPRETER_DEPTH {
        return false;
    }
    let Some(interpreter) = classify_interpreter(base) else {
        return false;
    };

    match interpreter {
        Interpreter::Env => {
            let Some(next_idx) = extract_env_next(rest) else {
                return false;
            };
            let Some((next_prog, next_rest)) = rest.get(next_idx..).and_then(|s| s.split_first())
            else {
                return false;
            };
            match_program(next_prog.as_os_str(), next_rest, agent_names, depth + 1)
        }
        Interpreter::Python => extract_python_target(rest)
            .and_then(os_basename)
            .is_some_and(|name| matches_agent_name(name, agent_names)),
        Interpreter::NodeLike => extract_script_target(rest, false)
            .and_then(os_basename)
            .is_some_and(|name| matches_agent_name(name, agent_names)),
        Interpreter::Shell => extract_script_target(rest, true)
            .and_then(os_basename)
            .is_some_and(|name| matches_agent_name(name, agent_names)),
    }
}

fn os_basename(os: &OsStr) -> Option<&OsStr> {
    Path::new(os).file_name()
}

fn matches_agent_name(name: &OsStr, agent_names: &[String]) -> bool {
    agent_names.iter().any(|agent| OsStr::new(agent) == name)
}

fn classify_interpreter(name: &OsStr) -> Option<Interpreter> {
    match name.to_str()? {
        "env" => Some(Interpreter::Env),
        s if is_python_interpreter(s) => Some(Interpreter::Python),
        "node" | "nodejs" | "bun" | "deno" | "ruby" | "perl" => Some(Interpreter::NodeLike),
        "sh" | "bash" | "zsh" | "dash" => Some(Interpreter::Shell),
        _ => None,
    }
}

fn is_python_interpreter(name: &str) -> bool {
    if name == "python" {
        return true;
    }
    let Some(rest) = name.strip_prefix("python") else {
        return false;
    };
    let Some(first) = rest.bytes().next() else {
        return false;
    };
    first.is_ascii_digit() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn is_env_assignment(arg: &OsStr) -> bool {
    let bytes = arg.as_encoded_bytes();
    let Some(eq_pos) = bytes.iter().position(|&b| b == b'=') else {
        return false;
    };
    eq_pos > 0 && !bytes[..eq_pos].contains(&b'/')
}

fn extract_env_next(args: &[OsString]) -> Option<usize> {
    let mut i = 0;
    while let Some(arg) = args.get(i).map(OsString::as_os_str) {
        let bytes = arg.as_encoded_bytes();

        if bytes == b"--" {
            let next = i + 1;
            return (next < args.len()).then_some(next);
        }
        if bytes == b"-"
            || bytes == b"-i"
            || bytes == b"-0"
            || bytes == b"--ignore-environment"
            || bytes == b"--null"
        {
            i += 1;
            continue;
        }
        if bytes == b"-u" || bytes == b"--unset" || bytes == b"-C" || bytes == b"--chdir" {
            if i + 1 >= args.len() {
                return None;
            }
            i += 2;
            continue;
        }
        if bytes.starts_with(b"--unset=")
            || bytes.starts_with(b"--chdir=")
            || (bytes.starts_with(b"-u") && bytes.len() > 2)
            || (bytes.starts_with(b"-C") && bytes.len() > 2)
        {
            i += 1;
            continue;
        }
        if bytes == b"--split-string"
            || bytes.starts_with(b"-S")
            || bytes.starts_with(b"--split-string=")
        {
            return None;
        }
        if bytes.starts_with(b"-") {
            return None;
        }
        if is_env_assignment(arg) {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

fn extract_python_target(args: &[OsString]) -> Option<&OsStr> {
    let mut i = 0;
    while let Some(arg) = args.get(i).map(OsString::as_os_str) {
        let bytes = arg.as_encoded_bytes();

        if bytes == b"--" {
            return args
                .get(i + 1)
                .map(OsString::as_os_str)
                .filter(|s| !s.is_empty());
        }
        if bytes == b"-" {
            return None;
        }
        if bytes.starts_with(b"--") {
            if bytes == b"--check-hash-based-pycs" {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes.starts_with(b"-") {
            let text = arg.to_str()?;
            let mut chars = text[1..].chars();
            let mut skip_next = false;
            while let Some(ch) = chars.next() {
                match ch {
                    'c' => return None,
                    'm' => {
                        let remainder = chars.as_str();
                        if !remainder.is_empty() {
                            return Some(OsStr::new(remainder));
                        }
                        return args
                            .get(i + 1)
                            .map(OsString::as_os_str)
                            .filter(|s| !s.is_empty());
                    }
                    'W' | 'X' => {
                        if chars.as_str().is_empty() {
                            skip_next = true;
                        }
                        break;
                    }
                    'u' | 'B' | 'I' | 'E' | 's' | 'O' | 'q' | 'v' | 'S' | 'd' | 'b' => {}
                    _ => break,
                }
            }
            i += if skip_next { 2 } else { 1 };
            continue;
        }
        return (!arg.is_empty()).then_some(arg);
    }
    None
}

fn extract_script_target(args: &[OsString], is_shell: bool) -> Option<&OsStr> {
    let mut i = 0;
    while let Some(arg) = args.get(i).map(OsString::as_os_str) {
        let bytes = arg.as_encoded_bytes();

        if bytes == b"--" {
            return args
                .get(i + 1)
                .map(OsString::as_os_str)
                .filter(|s| !s.is_empty());
        }
        if bytes == b"-" {
            return None;
        }
        if is_shell && bytes == b"+o" {
            i += 2;
            continue;
        }
        if bytes.starts_with(b"--") {
            if is_shell {
                if bytes == b"--command" || bytes.starts_with(b"--command=") {
                    return None;
                }
                i += 1;
            } else if bytes == b"--eval"
                || bytes.starts_with(b"--eval=")
                || bytes == b"--print"
                || bytes.starts_with(b"--print=")
                || bytes == b"--check"
            {
                return None;
            } else if bytes == b"--require"
                || bytes == b"--import"
                || bytes == b"--loader"
                || bytes == b"--conditions"
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes.starts_with(b"-") {
            if is_shell {
                if bytes == b"-o" {
                    i += 2;
                    continue;
                }
                // Short flags containing `c` run inline command strings; `s` reads stdin.
                if bytes[1..].contains(&b'c') || bytes[1..].contains(&b's') {
                    return None;
                }
                i += 1;
            } else {
                if bytes.starts_with(b"-e") || bytes.starts_with(b"-p") || bytes.starts_with(b"-c")
                {
                    return None;
                }
                if bytes == b"-r" || bytes == b"-C" {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        return (!arg.is_empty()).then_some(arg);
    }
    None
}

pub(super) fn watched_disk_paths(cwd: &Path, state: &Path, tmp_root: &TmpRoot) -> Vec<PathBuf> {
    let mut paths = vec![cwd.to_path_buf()];
    let tmp = probe_tmp_root_for_disk(tmp_root);
    for path in std::iter::once(state).chain(tmp.as_deref()) {
        if let Some(ancestor) = nearest_existing_ancestor(path) {
            if !paths.contains(&ancestor) {
                paths.push(ancestor);
            }
        }
    }
    paths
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
            // Preserve unreadable ancestors so `disk_free` fails closed instead of
            // silently measuring an unrelated parent volume.
            Err(_) => return Some(dir.to_path_buf()),
        }
    }
    None
}

fn load_check_context(
    cli: &Cli,
    system: &dyn SystemProbe,
) -> Result<LoadedCheck, Box<LoadFailure>> {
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
    let mut degraded = resolved_paths.degraded.clone();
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
            if resolved_home.is_degraded() {
                if !degraded.contains(&HOME_FROM_ENV_DEGRADED) {
                    degraded.push(HOME_FROM_ENV_DEGRADED);
                }
                let warn = if resolved_paths.state_dir_source == StateDirSource::Env {
                    format!(
                        "using $HOME ({}) because the password database has no entry for this user",
                        resolved_home.path.to_string_lossy()
                    )
                } else {
                    format!(
                        "using $HOME ({}) because the password database has no entry for this user; set RUNLEASH_STATE_DIR to share one queue across agents",
                        resolved_home.path.to_string_lossy()
                    )
                };
                warnings.push(warn);
            }
            home = Some(resolved_home);
        }
    }

    let scopes = match system.memory_scopes() {
        Ok(scopes) => scopes,
        Err(_) => {
            if !degraded.contains(&"memory_scopes_unavailable") {
                degraded.push("memory_scopes_unavailable");
            }
            Vec::new()
        }
    };
    let ram_bytes = smallest_scope_total(&scopes).unwrap_or(FALLBACK_RAM_BYTES);

    let resolved = match resolve_config_for_ram(
        ram_bytes,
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

    Ok(LoadedCheck {
        resolved,
        cwd,
        state_dir: resolved_paths.state_dir,
        scopes,
        degraded,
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
        Some(raw) => match OsString::into_string(raw) {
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
    let run_tilde = raw.run.as_ref().is_some_and(
        |r| matches!(&r.tmp_root, Some(TmpRoot::Path(p)) if path_starts_with_tilde(p)),
    );
    let prune_tilde = raw.prune.as_ref().is_some_and(|p| {
        p.keep
            .as_ref()
            .is_some_and(|list| list.iter().any(|x| path_starts_with_tilde(x)))
            || p.consumer_roots
                .as_ref()
                .is_some_and(|list| list.iter().any(|x| path_starts_with_tilde(x)))
    });
    run_tilde || prune_tilde
}

fn project_uses_tilde(raw: &RawProjectConfig) -> bool {
    let run_tilde = raw.run.as_ref().is_some_and(
        |r| matches!(&r.tmp_root, Some(TmpRoot::Path(p)) if path_starts_with_tilde(p)),
    );
    let prune_tilde = raw.prune.as_ref().is_some_and(|p| {
        p.keep
            .as_ref()
            .is_some_and(|list| list.iter().any(|x| path_starts_with_tilde(x)))
    });
    run_tilde || prune_tilde
}

fn lookup_home_for_command() -> io::Result<ResolvedHome> {
    #[cfg(feature = "test-hooks")]
    {
        if let Some(mode) = std::env::var_os("RUNLEASH_TEST_HOME_MODE") {
            let mode_str = mode.to_string_lossy();
            let env_home = std::env::var_os("HOME");
            if mode_str == "fail" {
                return runleash_sys::unix::home::lookup_home_with(
                    999_999,
                    |_| None,
                    None,
                    runleash_sys::unix::home::GETENT_TIMEOUT,
                    None,
                );
            }
            if mode_str == "env_only" {
                return runleash_sys::unix::home::lookup_home_with(
                    999_999,
                    |_| None,
                    None,
                    runleash_sys::unix::home::GETENT_TIMEOUT,
                    env_home.as_deref(),
                );
            }
            if let Some(getent_path) = mode_str.strip_prefix("getent:") {
                return runleash_sys::unix::home::lookup_home_with(
                    999_999,
                    |_| None,
                    Some(Path::new(getent_path)),
                    runleash_sys::unix::home::GETENT_TIMEOUT,
                    env_home.as_deref(),
                );
            }
        }
    }

    lookup_home()
}

fn write_stdout_raw(content: &str, trailing_newline: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(content.as_bytes())?;
    if trailing_newline {
        stdout.write_all(b"\n")?;
    }
    stdout.flush()
}

fn emit_error(msg: &str) {
    let _ = writeln!(io::stderr(), "runleash: {msg}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{ColorChoice, Command};
    use runleash_core::reason::CheckReason;
    use runleash_core::traits::{
        PipeId, PressureLevel, PressureReading, ProbeError, ProcId, RunMarker, ScopeKind,
        SlotCounts, SwapReading,
    };
    use runleash_governor::state::StateLayout;
    use runleash_sys::unix::flock::FileLock;
    use runleash_testkit::process::{FakeProcessTable, FakeSlotProbe};
    use runleash_testkit::system::FakeSystemProbe;
    use tempfile::TempDir;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[derive(Clone, Copy, Debug, Default)]
    struct ZeroSlotProbe;

    impl SlotProbe for ZeroSlotProbe {
        fn slot_counts(&self, configured_slots: usize) -> io::Result<SlotCounts> {
            Ok(SlotCounts {
                active: 0,
                total: configured_slots,
                waiting: 0,
            })
        }
    }

    struct FailingDiskProbe {
        fail_path: Option<PathBuf>,
        free_bytes: u64,
    }

    impl SystemProbe for FailingDiskProbe {
        fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
            Ok(vec![healthy_host_scope()])
        }

        fn total_memory(&self) -> io::Result<u64> {
            Ok(16 * GIB)
        }

        fn disk_free(&self, path: &Path) -> io::Result<u64> {
            if self
                .fail_path
                .as_deref()
                .is_some_and(|target| target == path)
                || self.fail_path.is_none()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "statvfs failed",
                ));
            }
            Ok(self.free_bytes)
        }
    }

    struct ErrorProcessTable {
        kind: io::ErrorKind,
    }

    impl ProcessTable for ErrorProcessTable {
        fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
            Err(io::Error::new(self.kind, "snapshot failed"))
        }

        fn lookup(&self, _pid: i32) -> Result<ProcInfo, ProbeError> {
            Err(ProbeError::Other(io::Error::new(
                self.kind,
                "lookup failed",
            )))
        }

        fn run_marker(&self, _id: ProcId) -> RunMarker {
            RunMarker::Unreadable
        }

        fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
            Err(ProbeError::Other(io::Error::new(
                self.kind,
                "holds_pipe failed",
            )))
        }

        fn command(&self, _id: ProcId) -> Option<CommandLine> {
            None
        }
    }

    fn healthy_host_scope() -> MemoryScope {
        MemoryScope {
            kind: ScopeKind::Host,
            total: 16 * GIB,
            available: Some(12 * GIB),
            pressure: Some(PressureReading::Psi {
                some: 0.2,
                full: 0.0,
            }),
            swap: Some(SwapReading {
                total: 8 * GIB,
                used: 0,
            }),
            degraded: Vec::new(),
        }
    }

    fn proc_info(pid: i32, ppid: i32, name: &str, zombie: bool) -> ProcInfo {
        ProcInfo {
            id: ProcId {
                pid,
                start: Some(u64::try_from(pid).unwrap_or(0)),
            },
            ppid,
            pgid: pid,
            sid: pid,
            uid: 1000,
            name: OsString::from(name),
            zombie,
        }
    }

    fn cmd_line(exe: Option<&str>, args: &[&str]) -> CommandLine {
        CommandLine {
            exe: exe.map(PathBuf::from),
            args: args.iter().copied().map(OsString::from).collect(),
        }
    }

    #[test]
    fn zero_slot_probe_reports_zero_active_and_waiting() {
        let probe = ZeroSlotProbe;
        let counts = probe.slot_counts(3).unwrap();
        assert_eq!(
            counts,
            SlotCounts {
                active: 0,
                total: 3,
                waiting: 0,
            }
        );
    }

    #[test]
    fn run_check_with_probes_slot_rules_for_agent_vs_run() {
        let config = Config::defaults_for_ram_bytes(16 * GIB);
        let system = FakeSystemProbe::new(vec![healthy_host_scope()], 100 * GIB);
        let busy_slots = FakeSlotProbe {
            active: config.slots.count,
            waiting: 2,
        };
        let processes = FakeProcessTable::new();
        let watch = vec![PathBuf::from("/")];

        let agent_report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &busy_slots,
            &processes,
            &config,
            CheckFor::Agent,
            &watch,
            &[],
        )
        .unwrap();
        assert_eq!(agent_report.verdict, CheckVerdict::Go);
        assert_eq!(agent_report.readings.slots.active, config.slots.count);
        assert_eq!(agent_report.readings.slots.waiting, 2);

        let run_report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &busy_slots,
            &processes,
            &config,
            CheckFor::Run,
            &watch,
            &[],
        )
        .unwrap();
        assert_eq!(run_report.verdict, CheckVerdict::Hold);
        assert!(
            run_report
                .reasons
                .iter()
                .any(|r| r.code == CheckReason::NoFreeSlot)
        );
    }

    #[test]
    fn configured_temp_volume_can_hold_a_run_before_state_exists() {
        let root = TempDir::new().unwrap();
        let tmp = root.path().join("tmp");
        fs::create_dir(&tmp).unwrap();
        let mut config = Config::defaults_for_ram_bytes(16 * GIB);
        config.run.tmp_root = TmpRoot::Path(tmp.clone());
        let state = root.path().join("state");
        let paths = watched_disk_paths(root.path(), &state, &config.run.tmp_root);
        let mut system = FakeSystemProbe::new(vec![healthy_host_scope()], 100 * GIB);
        let resolved_tmp = tmp.canonicalize().unwrap();
        system.disk_free_by_path.insert(resolved_tmp, GIB);
        let report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &ZeroSlotProbe,
            &FakeProcessTable::new(),
            &config,
            CheckFor::Run,
            &paths,
            &[],
        )
        .unwrap();
        assert_eq!(report.verdict, CheckVerdict::Hold);
        assert_eq!(report.readings.disk_free_bytes, Some(GIB));
        assert!(!state.exists());
    }

    #[test]
    fn run_check_with_probes_uses_smallest_disk_free_and_handles_error() {
        let config = Config::defaults_for_ram_bytes(16 * GIB);
        let path_a = PathBuf::from("/vol/a");
        let path_b = PathBuf::from("/vol/b");
        let mut system = FakeSystemProbe::new(vec![healthy_host_scope()], 100 * GIB);
        system.disk_free_by_path.insert(path_a.clone(), 80 * GIB);
        system.disk_free_by_path.insert(path_b.clone(), 20 * GIB);
        let processes = FakeProcessTable::new();
        let slots = ZeroSlotProbe;

        let ok_report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &slots,
            &processes,
            &config,
            CheckFor::Agent,
            &[path_a.clone(), path_b.clone()],
            &[],
        )
        .unwrap();
        assert_eq!(ok_report.verdict, CheckVerdict::Go);
        assert_eq!(ok_report.readings.disk_free_bytes, Some(20 * GIB));

        let failing_disk = FailingDiskProbe {
            fail_path: Some(path_b.clone()),
            free_bytes: 80 * GIB,
        };
        let err_report = run_check_with_probes(
            vec![healthy_host_scope()],
            &failing_disk,
            &slots,
            &processes,
            &config,
            CheckFor::Agent,
            &[path_a, path_b],
            &[],
        )
        .unwrap();
        assert_eq!(err_report.verdict, CheckVerdict::Hold);
        assert_eq!(err_report.readings.disk_free_bytes, None);
        assert!(
            err_report
                .degraded
                .iter()
                .any(|tag| tag == "disk_free_unavailable")
        );
        assert!(
            err_report
                .reasons
                .iter()
                .any(|r| r.code == CheckReason::SensorUnavailable)
        );
    }

    #[test]
    fn run_check_with_probes_handles_agent_probe_error_as_degraded() {
        let config = Config::defaults_for_ram_bytes(16 * GIB);
        let system = FakeSystemProbe::new(vec![healthy_host_scope()], 100 * GIB);
        let processes = ErrorProcessTable {
            kind: io::ErrorKind::PermissionDenied,
        };

        let report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &ZeroSlotProbe,
            &processes,
            &config,
            CheckFor::Agent,
            &[PathBuf::from("/")],
            &[HOME_FROM_ENV_DEGRADED],
        )
        .unwrap();
        assert_eq!(report.verdict, CheckVerdict::Go);
        assert_eq!(report.readings.agents.active, 0);
        assert!(
            report
                .degraded
                .iter()
                .any(|tag| tag == "agent_probe_unavailable")
        );
        assert!(
            report
                .degraded
                .iter()
                .any(|tag| tag == HOME_FROM_ENV_DEGRADED)
        );
    }

    #[test]
    fn run_check_with_probes_empty_scopes_holds_with_sensor_unavailable() {
        let config = Config::defaults_for_ram_bytes(16 * GIB);
        let system = FakeSystemProbe::new(
            vec![MemoryScope {
                kind: ScopeKind::Host,
                total: 16 * GIB,
                available: None,
                pressure: Some(PressureReading::Level(PressureLevel::Normal)),
                swap: None,
                degraded: Vec::new(),
            }],
            100 * GIB,
        );
        let report = run_check_with_probes(
            Vec::new(),
            &system,
            &ZeroSlotProbe,
            &FakeProcessTable::new(),
            &config,
            CheckFor::Agent,
            &[PathBuf::from("/")],
            &["memory_scopes_unavailable"],
        )
        .unwrap();
        assert_eq!(report.verdict, CheckVerdict::Hold);
        assert!(
            report
                .reasons
                .iter()
                .any(|r| r.code == CheckReason::SensorUnavailable)
        );
        assert!(
            report
                .degraded
                .iter()
                .any(|tag| tag == "memory_scopes_unavailable")
        );
    }

    #[test]
    fn count_active_agents_matches_direct_interpreter_and_deduplicates_children() {
        let mut table = FakeProcessTable::new();
        let default_names = Config::defaults_for_ram_bytes(16 * GIB).check.agent_names;

        // 1. Direct binary match (root #1).
        let p_claude = proc_info(10, 1, "claude", false);
        table.commands.insert(
            p_claude.id,
            cmd_line(Some("/usr/local/bin/claude"), &["claude", "--print"]),
        );
        table.insert(p_claude);

        // Unmatched intermediate shell under claude.
        let p_shell = proc_info(11, 10, "sh", false);
        table.commands.insert(
            p_shell.id,
            cmd_line(Some("/bin/sh"), &["sh", "-c", "claude"]),
        );
        table.insert(p_shell);

        // Nested child agent under intermediate shell: must be deduplicated with pid 10.
        let p_nested = proc_info(12, 11, "codex", false);
        table.commands.insert(
            p_nested.id,
            cmd_line(Some("/usr/bin/node"), &["node", "/usr/local/bin/codex"]),
        );
        table.insert(p_nested);

        // Grandchild agent under nested agent: also deduplicated.
        let p_grandchild = proc_info(13, 12, "aider", false);
        table.commands.insert(
            p_grandchild.id,
            cmd_line(
                Some("/usr/bin/python3"),
                &["python3", "/opt/venv/bin/aider"],
            ),
        );
        table.insert(p_grandchild);

        // 2. Interpreter match via node (root #2).
        let p_node = proc_info(20, 1, "node", false);
        table.commands.insert(
            p_node.id,
            cmd_line(
                Some("/usr/bin/node"),
                &["node", "--no-warnings", "/usr/local/bin/codex"],
            ),
        );
        table.insert(p_node);

        // 3. Interpreter match via python3 script (root #3).
        let p_py_script = proc_info(30, 1, "python3", false);
        table.commands.insert(
            p_py_script.id,
            cmd_line(
                Some("/usr/bin/python3"),
                &["python3", "/opt/venv/bin/aider", "--yes"],
            ),
        );
        table.insert(p_py_script);

        // 4. Interpreter match via python3.12 -u -m gemini (root #4).
        let p_py_mod = proc_info(40, 1, "python3.12", false);
        table.commands.insert(
            p_py_mod.id,
            cmd_line(
                Some("/usr/bin/python3.12"),
                &["python3.12", "-u", "-m", "gemini"],
            ),
        );
        table.insert(p_py_mod);

        // 5. Wrapped via env FOO=1 node /opt/bin/opencode (root #5).
        let p_env = proc_info(50, 1, "env", false);
        table.commands.insert(
            p_env.id,
            cmd_line(
                Some("/usr/bin/env"),
                &["env", "-u", "OLD", "FOO=1", "node", "/opt/bin/opencode"],
            ),
        );
        table.insert(p_env);

        // Non-matches: inline eval, env -S, python -c, case mismatch, zombie.
        let p_node_eval = proc_info(60, 1, "node", false);
        table.commands.insert(
            p_node_eval.id,
            cmd_line(Some("/usr/bin/node"), &["node", "-e", "claude"]),
        );
        table.insert(p_node_eval);

        let p_sh_inline = proc_info(61, 1, "sh", false);
        table.commands.insert(
            p_sh_inline.id,
            cmd_line(Some("/bin/sh"), &["sh", "-c", "claude"]),
        );
        table.insert(p_sh_inline);

        let p_py_inline = proc_info(62, 1, "python3", false);
        table.commands.insert(
            p_py_inline.id,
            cmd_line(Some("/usr/bin/python3"), &["python3", "-c", "import aider"]),
        );
        table.insert(p_py_inline);

        let p_env_split = proc_info(63, 1, "env", false);
        table.commands.insert(
            p_env_split.id,
            cmd_line(
                Some("/usr/bin/env"),
                &["env", "-S", "node /opt/bin/opencode"],
            ),
        );
        table.insert(p_env_split);

        let p_case = proc_info(64, 1, "Claude", false);
        table.commands.insert(
            p_case.id,
            cmd_line(Some("/usr/local/bin/Claude"), &["Claude"]),
        );
        table.insert(p_case);

        let p_zombie = proc_info(65, 1, "claude", true);
        table.commands.insert(
            p_zombie.id,
            cmd_line(Some("/usr/local/bin/claude"), &["claude"]),
        );
        table.insert(p_zombie);

        assert_eq!(count_active_agents(&table, &default_names).unwrap(), 5);

        // Custom agent name matching via fallback proc.name when cmd is absent.
        let p_custom = proc_info(70, 1, "my-agent", false);
        table.insert(p_custom);
        let mut custom_names = default_names;
        custom_names.push("my-agent".to_owned());
        assert_eq!(count_active_agents(&table, &custom_names).unwrap(), 6);

        // Unsupported ProcessTable reports Ok(0).
        let unsupported = ErrorProcessTable {
            kind: io::ErrorKind::Unsupported,
        };
        assert_eq!(count_active_agents(&unsupported, &custom_names).unwrap(), 0);
    }

    #[test]
    fn nearest_existing_ancestor_finds_parent_for_missing_state_dir() {
        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("does").join("not").join("exist");
        assert_eq!(
            nearest_existing_ancestor(&nested),
            Some(dir.path().to_path_buf())
        );
        assert_eq!(
            nearest_existing_ancestor(dir.path()),
            Some(dir.path().to_path_buf())
        );
    }

    #[test]
    fn execute_and_path_error_mapping() {
        assert_eq!(
            map_path_resolve_error(PathResolveError::ConflictingConfigFlags).exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            map_path_resolve_error(PathResolveError::RelativeStateDir(PathBuf::from("rel")))
                .exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            map_path_resolve_error(PathResolveError::HomeUnavailable("no home".to_owned()))
                .exit_code(),
            exit_code::INTERNAL
        );

        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("missing.toml");
        assert_eq!(read_config_file(&missing, false).unwrap(), None);
        assert_eq!(
            read_config_file(&missing, true).unwrap_err().exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            read_config_file(dir.path(), true).unwrap_err().exit_code(),
            exit_code::USAGE
        );

        let invalid_utf8 = dir.path().join("bad.toml");
        fs::write(&invalid_utf8, [0xff, 0xfe]).unwrap();
        assert_eq!(
            read_config_file(&invalid_utf8, true)
                .unwrap_err()
                .exit_code(),
            exit_code::USAGE
        );

        assert_eq!(
            config_error_to_load_error(&ConfigError::Parse("bad".to_owned())).exit_code(),
            exit_code::USAGE
        );
        assert_eq!(
            config_error_to_load_error(&ConfigError::Unsupported).exit_code(),
            exit_code::INTERNAL
        );

        let args = CheckArgs {
            target: CheckForArg::Agent,
            json: false,
        };
        let cli = Cli {
            config: Some(dir.path().join("cfg.toml")),
            no_global_config: true,
            no_project_config: true,
            color: ColorChoice::Never,
            quiet: true,
            verbose: false,
            command: Command::Check(CheckArgs {
                target: CheckForArg::Agent,
                json: false,
            }),
        };
        assert_eq!(execute(&cli, &args), exit_code::USAGE);
    }

    #[test]
    fn run_check_with_real_slot_reader_reports_held_slots_and_waiters() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let layout = StateLayout::new(state_dir.clone());
        layout.ensure_private_dirs().unwrap();

        let mut config = Config::defaults_for_ram_bytes(16 * GIB);
        config.slots.count = 1;
        let system = FakeSystemProbe::new(vec![healthy_host_scope()], 100 * GIB);
        let processes = FakeProcessTable::new();
        let reader = SlotReader::new(state_dir);

        let slot0 = FileLock::try_lock_exclusive(&layout.slot_lock_path(0))
            .unwrap()
            .unwrap();
        let ticket1 = FileLock::try_lock_exclusive_create_new(&layout.ticket_path(1)).unwrap();

        let report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &reader,
            &processes,
            &config,
            CheckFor::Run,
            &[PathBuf::from("/")],
            &[],
        )
        .unwrap();
        assert_eq!(report.verdict, CheckVerdict::Hold);
        assert_eq!(report.readings.slots.active, 1);
        assert_eq!(report.readings.slots.total, 1);
        assert_eq!(report.readings.slots.waiting, 1);
        assert!(
            report
                .reasons
                .iter()
                .any(|r| r.code == CheckReason::NoFreeSlot)
        );

        drop(ticket1);
        drop(slot0);

        let idle_report = run_check_with_probes(
            vec![healthy_host_scope()],
            &system,
            &reader,
            &processes,
            &config,
            CheckFor::Run,
            &[PathBuf::from("/")],
            &[],
        )
        .unwrap();
        assert_eq!(idle_report.verdict, CheckVerdict::Go);
        assert_eq!(idle_report.readings.slots.active, 0);
        assert_eq!(idle_report.readings.slots.waiting, 0);
    }
}
