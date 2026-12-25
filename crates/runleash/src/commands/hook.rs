//! `runleash hook` command handlers (`pre-tool-use` fail-open path and `print-config`)
//! (section 3.8).

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use runleash_core::config::parse::{parse_global_toml, parse_project_toml};
use runleash_core::config::{
    Config, EnvOverrides, FlagOverrides, HookConfig, TmpRoot, resolve_config,
};
use runleash_core::reason::exit_code;
use runleash_core::traits::FileId;
use runleash_hook::{HookAgent, HookOutcome, MAX_HOOK_STDIN_BYTES};
use runleash_sys::unix::home::{
    PathResolveError, ResolvedHome, ResolvedPaths, effective_uid, lookup_home, resolve_paths,
};
use serde_json::json;

use crate::cli::{Cli, Command, HookAgentArg, HookArgs, HookSubcommand};
use crate::commands::config::discover_project_config;
use crate::render::hook::{PrintConfigInfo, format_print_config_json, format_print_config_notes};

/// Fallback RAM size used when resolving `[hook]` / `run.tmp_root` config.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Maximum size of `<state>/hook/events.jsonl` before rotation (1 MiB, section 3.3.3).
const OBSERVE_LOG_ROTATE_BYTES: u64 = 1024 * 1024;

/// Executes `runleash hook print-config` (or fallback `pre-tool-use` if reached via `clap`).
pub fn execute(cli: &Cli, args: &HookArgs) -> i32 {
    match args.command {
        HookSubcommand::PreToolUse { .. } => exit_code::OK,
        HookSubcommand::PrintConfig { agent } => execute_print_config(cli, agent),
    }
}

/// Executes the `hook pre-tool-use` path after raw argument detection in `main`.
///
/// Called inside the watchdog and `panic::catch_unwind` wrapper (section 3.8.6).
/// Any error here causes `main` to emit no stdout, at most one stderr line, and exit 0.
pub fn run_pre_tool_use_raw(raw_args: &[OsString]) -> Result<Option<Vec<u8>>, String> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("RUNLEASH_TEST_HOOK_PANIC").is_some() {
        #[allow(clippy::panic)]
        {
            panic!("injected hook fault point");
        }
    }

    let parsed = Cli::try_parse_from(raw_args)
        .map_err(|err| sanitize_one_line(&format!("invalid arguments ({:?})", err.kind())))?;
    let agent_arg = match parsed.command {
        Command::Hook(HookArgs {
            command: HookSubcommand::PreToolUse { agent },
        }) => agent,
        _ => return Err("not a pre-tool-use invocation".to_owned()),
    };

    // Read stdin up to 1 MiB + 1 byte (section 3.8.2). If stdin blocks without data,
    // the 1-second watchdog in `main` terminates the process with `_exit(0)`.
    let max_bytes = u64::try_from(MAX_HOOK_STDIN_BYTES).unwrap_or(1024 * 1024);
    let mut input = Vec::new();
    io::stdin()
        .take(max_bytes + 1)
        .read_to_end(&mut input)
        .map_err(|err| sanitize_one_line(&format!("failed reading stdin: {err}")))?;

    if input.len() > MAX_HOOK_STDIN_BYTES {
        return Ok(None);
    }

    let Some(event) = runleash_hook::parse_pre_tool_use_input(&input)
        .map_err(|err| sanitize_one_line(&err.to_string()))?
    else {
        return Ok(None);
    };

    let env_state_dir = std::env::var_os("RUNLEASH_STATE_DIR");
    let env_config = std::env::var_os("RUNLEASH_CONFIG");

    let paths = match resolve_paths(
        parsed.config.as_deref(),
        parsed.no_global_config,
        env_state_dir.as_deref(),
        env_config.as_deref(),
        lookup_home_for_hook,
    ) {
        Ok(p) => p,
        // Section 3.7.3 step 5: when home is unavailable, the hook stays silent and exits 0.
        Err(PathResolveError::HomeUnavailable(_)) => return Ok(None),
        Err(err) => return Err(sanitize_one_line(&err.to_string())),
    };

    let hook_config = load_hook_config(&paths)?;
    let agent = to_hook_agent(agent_arg);

    let outcome = runleash_hook::evaluate_event(event, agent, &hook_config);

    match outcome {
        HookOutcome::Silent => Ok(None),
        HookOutcome::Deny { response, .. } => {
            // Section 3.8.6: before denying, verify `state_dir` is usable without creating it.
            if !can_use_state_dir(&paths.state_dir) {
                return Ok(None);
            }
            Ok(Some(response))
        }
        HookOutcome::Observe {
            command,
            cwd,
            response,
        } => {
            let _ = append_observe_event(&paths.state_dir, agent, &command, cwd.as_deref());
            Ok(response)
        }
    }
}

fn execute_print_config(cli: &Cli, agent: HookAgentArg) -> i32 {
    let env_state_dir = std::env::var_os("RUNLEASH_STATE_DIR");
    let env_config = std::env::var_os("RUNLEASH_CONFIG");

    let paths = match resolve_paths(
        cli.config.as_deref(),
        cli.no_global_config,
        env_state_dir.as_deref(),
        env_config.as_deref(),
        lookup_home_for_hook,
    ) {
        Ok(p) => p,
        Err(err) => {
            let _ = writeln!(io::stderr(), "runleash: {err}");
            return match err {
                PathResolveError::ConflictingConfigFlags
                | PathResolveError::RelativeStateDir(_) => exit_code::USAGE,
                PathResolveError::HomeUnavailable(_) => exit_code::INTERNAL,
            };
        }
    };

    let cwd = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "runleash: failed to determine current directory: {err}"
            );
            return exit_code::INTERNAL;
        }
    };

    let effective_tmp_root = match load_effective_tmp_root(cli, &paths, &cwd) {
        Ok(root) => root,
        Err((code, msg)) => {
            let _ = writeln!(io::stderr(), "runleash: {msg}");
            return code;
        }
    };

    let resolved_tmp_root = resolve_sandbox_tmp_root(&effective_tmp_root);

    let current_exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "runleash: failed to locate current executable: {err}"
            );
            return exit_code::INTERNAL;
        }
    };

    let argv0 = std::env::args_os().next().unwrap_or_default();
    let path_env = std::env::var_os("PATH");
    let chosen_path = resolve_printed_binary_path(&argv0, &cwd, path_env.as_deref(), &current_exe);

    let Some(chosen_utf8) = chosen_path.to_str() else {
        let _ = writeln!(
            io::stderr(),
            "runleash: binary path `{}` is not valid UTF-8 and cannot be encoded as JSON",
            chosen_path.to_string_lossy()
        );
        return exit_code::INTERNAL;
    };

    let json_text = match format_print_config_json(agent, chosen_utf8) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "runleash: failed to render hook snippet: {err}"
            );
            return exit_code::INTERNAL;
        }
    };

    let versioned_path_warning = versioned_store_warning(&chosen_path);

    let info = PrintConfigInfo {
        agent,
        binary_path: chosen_path,
        versioned_path_warning,
        state_dir: paths.state_dir,
        tmp_root: resolved_tmp_root,
        warnings: paths.warnings,
    };

    {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout
            .write_all(json_text.as_bytes())
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
        {
            let _ = writeln!(io::stderr(), "runleash: failed to write output: {err}");
            return exit_code::INTERNAL;
        }
    }

    if !cli.quiet {
        let notes = format_print_config_notes(&info);
        let _ = io::stderr().write_all(notes.as_bytes());
    }

    exit_code::OK
}

fn load_hook_config(paths: &ResolvedPaths) -> Result<HookConfig, String> {
    let defaults = Config::defaults_for_ram_bytes(FALLBACK_RAM_BYTES);

    let raw_global = match &paths.global_config {
        Some(path) => match read_config_file(path, paths.global_config_source.is_explicit()) {
            Ok(Some(content)) => {
                let parsed = parse_global_toml(&content).map_err(|err| {
                    sanitize_one_line(&format!("{}: {err}", path.to_string_lossy()))
                })?;
                Some((path.clone(), parsed))
            }
            Ok(None) => None,
            Err((_, msg)) => return Err(sanitize_one_line(&msg)),
        },
        None => None,
    };

    let resolved = resolve_config(
        &defaults,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        None,
        &EnvOverrides::default(),
        &FlagOverrides::default(),
        paths.home.as_ref().map(|h| h.path.as_path()),
    )
    .map_err(|err| sanitize_one_line(&err.to_string()))?;

    Ok(resolved.config.hook)
}

fn load_effective_tmp_root(
    cli: &Cli,
    paths: &ResolvedPaths,
    cwd: &Path,
) -> Result<TmpRoot, (i32, String)> {
    let raw_global = match &paths.global_config {
        Some(path) => match read_config_file(path, paths.global_config_source.is_explicit())? {
            Some(content) => {
                let parsed = parse_global_toml(&content).map_err(|err| {
                    (
                        exit_code::USAGE,
                        format!("{}: {err}", path.to_string_lossy()),
                    )
                })?;
                Some((path.clone(), parsed))
            }
            None => None,
        },
        None => None,
    };

    let project_path = if cli.no_project_config {
        None
    } else {
        discover_project_config(cwd, paths.global_config.as_deref())
    };

    let raw_project = match &project_path {
        Some(path) => match read_config_file(path, true)? {
            Some(content) => {
                let parsed = parse_project_toml(&content).map_err(|err| {
                    (
                        exit_code::USAGE,
                        format!("{}: {err}", path.to_string_lossy()),
                    )
                })?;
                Some((path.clone(), parsed))
            }
            None => None,
        },
        None => None,
    };

    let defaults = Config::defaults_for_ram_bytes(FALLBACK_RAM_BYTES);
    let resolved = resolve_config(
        &defaults,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        raw_project.as_ref().map(|(p, c)| (p.as_path(), c)),
        &EnvOverrides::default(),
        &FlagOverrides::default(),
        paths.home.as_ref().map(|h| h.path.as_path()),
    )
    .map_err(|err| (exit_code::USAGE, err.to_string()))?;

    Ok(resolved.config.run.tmp_root)
}

fn read_config_file(path: &Path, must_exist: bool) -> Result<Option<String>, (i32, String)> {
    if path.as_os_str().is_empty() {
        return Err((exit_code::USAGE, "config path must not be empty".to_owned()));
    }
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if must_exist {
                Err((
                    exit_code::USAGE,
                    format!("config file not found: {}", path.to_string_lossy()),
                ))
            } else {
                Ok(None)
            }
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => Err((
            exit_code::USAGE,
            format!(
                "config file `{}` is not valid UTF-8",
                path.to_string_lossy()
            ),
        )),
        Err(err) if err.kind() == io::ErrorKind::IsADirectory || path.is_dir() => Err((
            exit_code::USAGE,
            format!(
                "config path `{}` is a directory, expected a file",
                path.to_string_lossy()
            ),
        )),
        Err(err) => Err((
            exit_code::INTERNAL,
            format!(
                "failed to read config file `{}`: {err}",
                path.to_string_lossy()
            ),
        )),
    }
}

/// Checks whether `runleash run` could use `state_dir` without creating any directories
/// or files (section 3.8.6).
///
/// - If `state_dir` exists: it must be a directory owned by the effective user and writable.
/// - If `state_dir` does not exist (first run): its nearest existing ancestor must be a
///   writable directory.
#[must_use]
pub(crate) fn can_use_state_dir(state_dir: &Path) -> bool {
    let euid = effective_uid();

    match fs::symlink_metadata(state_dir) {
        Ok(_) => match fs::metadata(state_dir) {
            Ok(meta) => meta.is_dir() && meta.uid() == euid && (meta.mode() & 0o300) == 0o300,
            Err(_) => false,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut cursor = state_dir.parent();
            while let Some(ancestor) = cursor {
                if ancestor.as_os_str().is_empty() {
                    return false;
                }
                match fs::metadata(ancestor) {
                    Ok(meta) => return is_dir_writable_by_euid(&meta, euid),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        cursor = ancestor.parent();
                    }
                    Err(_) => return false,
                }
            }
            false
        }
        Err(_) => false,
    }
}

#[must_use]
fn is_dir_writable_by_euid(meta: &fs::Metadata, euid: u32) -> bool {
    if !meta.is_dir() {
        return false;
    }
    let mode = meta.mode();
    if meta.uid() == euid {
        (mode & 0o300) == 0o300
    } else if euid == 0 {
        true
    } else {
        (mode & 0o003) == 0o003
    }
}

/// Appends one JSONL record to `<state_dir>/hook/events.jsonl` in `observe` mode,
/// rotating to `events.jsonl.1` at 1 MiB so at most one old file is kept (section 3.3.3).
fn append_observe_event(
    state_dir: &Path,
    agent: HookAgent,
    command: &str,
    cwd: Option<&str>,
) -> io::Result<()> {
    if !can_use_state_dir(state_dir) {
        return Ok(());
    }

    let hook_dir = state_dir.join("hook");
    match DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&hook_dir)
    {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists && hook_dir.is_dir() => {}
        Err(err) => return Err(err),
    }

    let events_path = hook_dir.join("events.jsonl");
    if let Ok(meta) = fs::metadata(&events_path) {
        if meta.len() >= OBSERVE_LOG_ROTATE_BYTES {
            let rotated = hook_dir.join("events.jsonl.1");
            let _ = fs::rename(&events_path, &rotated);
        }
    }

    let timestamp_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let record = json!({
        "timestamp_ms": timestamp_ms,
        "agent": agent.as_str(),
        "command": command,
        "cwd": cwd,
    });

    let mut line = serde_json::to_vec(&record)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    line.push(b'\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(&events_path)?;
    file.write_all(&line)?;
    Ok(())
}

/// Selects the printed executable path for `runleash hook print-config` per section 3.8.6
/// steps 1 through 3:
///
/// 1. If `argv[0]` contains a slash, make it absolute without resolving symlinks.
///    Otherwise search `PATH` without resolving the last component.
/// 2. Accept the candidate only if its `FileId` matches `current_exe`. Otherwise use `current_exe`.
/// 3. If the chosen path is inside a `Cellar` directory, use `<prefix>/bin/runleash` when
///    that leads to the same file (`FileId`).
#[must_use]
pub(crate) fn resolve_printed_binary_path(
    argv0: &OsStr,
    cwd: &Path,
    path_env: Option<&OsStr>,
    current_exe: &Path,
) -> PathBuf {
    let Ok(exe_id) = file_id_of(current_exe) else {
        return current_exe.to_path_buf();
    };

    let candidate = resolve_argv0_candidate(argv0, cwd, path_env);
    let mut chosen = match candidate {
        Some(cand) if file_id_of(&cand).ok() == Some(exe_id) => cand,
        _ => current_exe.to_path_buf(),
    };

    if let Some(stable) = cellar_stable_candidate(&chosen) {
        if file_id_of(&stable).ok() == Some(exe_id) {
            chosen = stable;
        }
    }

    chosen
}

fn resolve_argv0_candidate(argv0: &OsStr, cwd: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if argv0.is_empty() {
        return None;
    }

    if argv0.as_encoded_bytes().contains(&b'/') {
        let raw = Path::new(argv0);
        let abs = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            cwd.join(raw)
        };
        return Some(clean_curdir_components(&abs));
    }

    let path_var = path_env?;
    for dir in std::env::split_paths(path_var) {
        let abs_dir = if dir.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else if dir.is_absolute() {
            dir
        } else {
            cwd.join(dir)
        };
        let candidate = clean_curdir_components(&abs_dir.join(argv0));
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.mode() & 0o111) != 0,
        Err(_) => false,
    }
}

/// Removes redundant `.` (`CurDir`) components without touching `..` or resolving symlinks.
fn clean_curdir_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if comp != Component::CurDir {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn file_id_of(path: &Path) -> io::Result<FileId> {
    let meta = fs::metadata(path)?;
    Ok(FileId {
        device: meta.dev(),
        inode: meta.ino(),
    })
}

/// If `path` contains a `Cellar` path component, returns `<prefix>/bin/runleash`
/// (section 3.8.6 step 3).
#[must_use]
pub(crate) fn cellar_stable_candidate(path: &Path) -> Option<PathBuf> {
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        if matches!(comp, Component::Normal(name) if name == OsStr::new("Cellar")) {
            return Some(prefix.join("bin").join("runleash"));
        }
        prefix.push(comp.as_os_str());
    }
    None
}

/// Returns true if `path` contains a `Cellar` component or lies inside `/nix/store`
/// (compared by path components, never by string prefix; section 3.8.6 step 4).
#[must_use]
pub(crate) fn is_versioned_store_path(path: &Path) -> bool {
    let in_cellar = path
        .components()
        .any(|c| matches!(c, Component::Normal(name) if name == OsStr::new("Cellar")));
    if in_cellar {
        return true;
    }

    path.strip_prefix(Path::new("/nix/store")).is_ok()
}

/// Returns the upgrade warning text if `path` still lies inside `Cellar` or `/nix/store`.
#[must_use]
pub(crate) fn versioned_store_warning(path: &Path) -> Option<String> {
    if is_versioned_store_path(path) {
        Some(format!(
            "binary path `{}` contains a versioned directory (`Cellar` or `/nix/store`); renew this hook snippet after each upgrade",
            path.to_string_lossy()
        ))
    } else {
        None
    }
}

/// Resolves the temp root directory that a sandbox must allow for writing (sections 3.3.4 and 3.8.6).
#[must_use]
fn resolve_sandbox_tmp_root(tmp_root: &TmpRoot) -> PathBuf {
    match tmp_root {
        TmpRoot::Path(p) => fs::canonicalize(p).unwrap_or_else(|_| p.clone()),
        TmpRoot::Auto => resolve_auto_tmp_root(),
    }
}

#[cfg(target_os = "macos")]
fn resolve_auto_tmp_root() -> PathBuf {
    fs::canonicalize(Path::new("/tmp")).unwrap_or_else(|_| PathBuf::from("/private/tmp"))
}

#[cfg(not(target_os = "macos"))]
fn resolve_auto_tmp_root() -> PathBuf {
    let euid = effective_uid();
    let mounts = read_linux_mounts();

    for raw in [Path::new("/tmp"), Path::new("/var/tmp")] {
        let resolved = fs::canonicalize(raw).unwrap_or_else(|_| raw.to_path_buf());
        if let Ok(meta) = fs::metadata(&resolved) {
            if is_dir_writable_by_euid(&meta, euid) && !is_memory_backed_mount(&resolved, &mounts) {
                return resolved;
            }
        }
    }

    let fallback_tmp =
        fs::canonicalize(Path::new("/tmp")).unwrap_or_else(|_| PathBuf::from("/tmp"));
    if let Ok(meta) = fs::metadata(&fallback_tmp) {
        if is_dir_writable_by_euid(&meta, euid) {
            return fallback_tmp;
        }
    }

    let std_tmp = std::env::temp_dir();
    fs::canonicalize(&std_tmp).unwrap_or(std_tmp)
}

#[cfg(not(target_os = "macos"))]
fn read_linux_mounts() -> Vec<(PathBuf, String)> {
    let Ok(content) = fs::read_to_string("/proc/mounts") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let _src = parts.next();
        let Some(mp) = parts.next() else {
            continue;
        };
        let Some(fstype) = parts.next() else {
            continue;
        };
        out.push((PathBuf::from(decode_proc_mount_path(mp)), fstype.to_owned()));
    }
    out
}

#[cfg(not(target_os = "macos"))]
fn decode_proc_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(not(target_os = "macos"))]
fn is_memory_backed_mount(target: &Path, mounts: &[(PathBuf, String)]) -> bool {
    let mut best_len: usize = 0;
    let mut best_fstype: Option<&str> = None;

    for (mp, fstype) in mounts {
        if target.strip_prefix(mp).is_ok() {
            let comp_len = mp.components().count();
            if comp_len >= best_len {
                best_len = comp_len;
                best_fstype = Some(fstype.as_str());
            }
        }
    }

    matches!(best_fstype, Some("tmpfs" | "ramfs"))
}

fn lookup_home_for_hook() -> io::Result<ResolvedHome> {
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
        }
    }

    lookup_home()
}

const fn to_hook_agent(agent: HookAgentArg) -> HookAgent {
    match agent {
        HookAgentArg::Claude => HookAgent::Claude,
        HookAgentArg::Codex => HookAgent::Codex,
    }
}

fn sanitize_one_line(msg: &str) -> String {
    msg.replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn cellar_symlink_resolves_to_stable_bin_path() {
        let tmp = TempDir::new().unwrap();
        let prefix = tmp.path().join("homebrew");
        let cellar_bin = prefix.join("Cellar/runleash/0.1.0/bin");
        let stable_bin = prefix.join("bin");
        fs::create_dir_all(&cellar_bin).unwrap();
        fs::create_dir_all(&stable_bin).unwrap();

        let real_exe = cellar_bin.join("runleash");
        fs::write(&real_exe, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&real_exe, fs::Permissions::from_mode(0o755)).unwrap();

        let stable_link = stable_bin.join("runleash");
        symlink(&real_exe, &stable_link).unwrap();

        // Case 1: invoked via stable symlink in argv[0].
        let chosen =
            resolve_printed_binary_path(stable_link.as_os_str(), tmp.path(), None, &real_exe);
        assert_eq!(chosen, stable_link);
        assert_eq!(versioned_store_warning(&chosen), None);

        // Case 2: invoked via PATH lookup finding stable symlink.
        let chosen = resolve_printed_binary_path(
            OsStr::new("runleash"),
            tmp.path(),
            Some(stable_bin.as_os_str()),
            &real_exe,
        );
        assert_eq!(chosen, stable_link);
        assert_eq!(versioned_store_warning(&chosen), None);

        // Case 3: invoked directly via Cellar path -> step 3 upgrades to `<prefix>/bin/runleash`.
        let chosen = resolve_printed_binary_path(real_exe.as_os_str(), tmp.path(), None, &real_exe);
        assert_eq!(chosen, stable_link);
        assert_eq!(versioned_store_warning(&chosen), None);

        // Case 4: remove stable symlink -> falls back to Cellar path and emits warning.
        fs::remove_file(&stable_link).unwrap();
        let chosen = resolve_printed_binary_path(real_exe.as_os_str(), tmp.path(), None, &real_exe);
        assert_eq!(chosen, real_exe);
        assert!(versioned_store_warning(&chosen).is_some());
    }

    #[test]
    fn argv0_pointing_to_different_file_id_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let real_exe = tmp.path().join("real-runleash");
        let impostor = tmp.path().join("impostor-runleash");
        fs::write(&real_exe, "real").unwrap();
        fs::write(&impostor, "other").unwrap();
        fs::set_permissions(&real_exe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&impostor, fs::Permissions::from_mode(0o755)).unwrap();

        let chosen = resolve_printed_binary_path(impostor.as_os_str(), tmp.path(), None, &real_exe);
        assert_eq!(chosen, real_exe);
    }

    #[test]
    fn versioned_store_detection_uses_components_not_string_prefix() {
        assert!(is_versioned_store_path(Path::new(
            "/opt/homebrew/Cellar/runleash/0.1.0/bin/runleash"
        )));
        assert!(is_versioned_store_path(Path::new(
            "/nix/store/abcd1234-runleash-0.1.0/bin/runleash"
        )));
        assert!(!is_versioned_store_path(Path::new(
            "/opt/homebrew/bin/runleash"
        )));
        assert!(!is_versioned_store_path(Path::new(
            "/nix/storefront/bin/runleash"
        )));
        assert!(!is_versioned_store_path(Path::new(
            "/opt/CellarDoor/bin/runleash"
        )));
    }

    #[test]
    fn can_use_state_dir_checks_missing_existing_and_read_only_parents() {
        let tmp = TempDir::new().unwrap();

        // First run: missing state_dir below writable parent -> usable, not created.
        let missing = tmp.path().join("nested/state");
        assert!(can_use_state_dir(&missing));
        assert!(!missing.exists());

        // Existing writable dir -> usable.
        fs::create_dir_all(&missing).unwrap();
        assert!(can_use_state_dir(&missing));

        // Existing read-only dir -> unusable.
        fs::set_permissions(&missing, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(!can_use_state_dir(&missing));
        fs::set_permissions(&missing, fs::Permissions::from_mode(0o700)).unwrap();

        // Missing state_dir below read-only parent -> unusable.
        let ro_parent = tmp.path().join("ro");
        fs::create_dir_all(&ro_parent).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let child = ro_parent.join("state");
        assert!(!can_use_state_dir(&child));
        assert!(!child.exists());
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();

        // Regular file as state_dir -> unusable.
        let file = tmp.path().join("not-a-dir");
        fs::write(&file, "x").unwrap();
        assert!(!can_use_state_dir(&file));
    }

    #[test]
    fn observe_event_log_appends_and_rotates_at_1_mib() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(state_dir.join("hook")).unwrap();

        let events = state_dir.join("hook/events.jsonl");
        let rotated = state_dir.join("hook/events.jsonl.1");

        // Pre-fill events.jsonl to >= 1 MiB to trigger rotation.
        fs::write(&events, vec![b'a'; 1024 * 1024]).unwrap();

        append_observe_event(&state_dir, HookAgent::Codex, "cargo test", Some("/repo")).unwrap();

        assert!(rotated.is_file(), "previous log should be rotated to .1");
        let content = fs::read_to_string(&events).unwrap();
        assert_eq!(content.lines().count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(content.trim()).unwrap();
        assert_eq!(parsed["agent"], "codex");
        assert_eq!(parsed["command"], "cargo test");
        assert_eq!(parsed["cwd"], "/repo");
    }

    #[test]
    fn observe_event_log_handles_concurrent_hook_dir_creation() {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("fresh-state");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));

        let mut handles = Vec::new();
        for idx in 0..8 {
            let dir = state_dir.clone();
            let bar = std::sync::Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                bar.wait();
                append_observe_event(
                    &dir,
                    HookAgent::Claude,
                    &format!("cargo test --bin t{idx}"),
                    Some("/repo"),
                )
            }));
        }

        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let events = state_dir.join("hook/events.jsonl");
        let content = fs::read_to_string(&events).unwrap();
        assert_eq!(content.lines().count(), 8);
    }
}
