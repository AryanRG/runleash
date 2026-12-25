//! `runleash config` command implementation (`show`, `path`, `validate`)
//! (sections 3.1, 3.2, and 3.7).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use runleash_core::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_global_toml, parse_project_toml,
};
use runleash_core::config::{
    ConfigError, EnvOverrides, FlagOverrides, ResolvedConfig, TmpRoot, resolve_config_for_ram,
};
use runleash_core::reason::exit_code;
use runleash_core::traits::SystemProbe;
use runleash_governor::{TmpDirError, validate_configured_tmp_root};
use runleash_sys::unix::home::{
    HOME_FROM_ENV_DEGRADED, PathResolveError, ResolvedHome, ResolvedPaths, StateDirSource,
    effective_uid, lookup_home, resolve_paths,
};

use crate::cli::{Cli, ConfigArgs, ConfigSubcommand};
use crate::render::config::{
    ConfigPathInfo, format_config_path_human, format_config_path_json, format_config_show_human,
    format_config_show_json, format_config_validate_human, format_config_validate_json,
};

/// Fallback RAM size (16 GiB) used only while platform `SystemProbe::total_memory`
/// returns `ErrorKind::Unsupported` before Milestone 2.
const FALLBACK_RAM_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Internal error classification mapping failures to section 3.2 exit codes.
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

pub fn execute(cli: &Cli, args: &ConfigArgs) -> i32 {
    match args.command {
        ConfigSubcommand::Path { json } => execute_path(cli, json),
        ConfigSubcommand::Show { json } => execute_show(cli, json),
        ConfigSubcommand::Validate { json } => execute_validate(cli, json),
    }
}

fn execute_path(cli: &Cli, json: bool) -> i32 {
    let paths = match build_path_info(cli) {
        Ok(p) => p,
        Err(err) => {
            emit_error(err.message());
            return err.exit_code();
        }
    };

    emit_warnings(cli.quiet, &paths.warnings);

    if json {
        match format_config_path_json(&paths) {
            Ok(text) => write_stdout_line(&text),
            Err(err) => {
                emit_error(&format!("failed to render JSON: {err}"));
                exit_code::INTERNAL
            }
        }
    } else {
        write_stdout(&format_config_path_human(&paths))
    }
}

struct LoadedConfig {
    resolved: ResolvedConfig,
    paths: ConfigPathInfo,
    warnings: Vec<String>,
}

struct LoadFailure {
    err: LoadError,
    paths: Option<ConfigPathInfo>,
    warnings: Vec<String>,
}

fn execute_show(cli: &Cli, json: bool) -> i32 {
    let loaded = match load_effective_config(cli) {
        Ok(loaded) => loaded,
        Err(failure) => {
            emit_warnings(cli.quiet, &failure.warnings);
            emit_error(failure.err.message());
            return failure.err.exit_code();
        }
    };

    emit_warnings(cli.quiet, &loaded.warnings);

    if json {
        match format_config_show_json(&loaded.resolved, &loaded.paths, &loaded.warnings) {
            Ok(text) => write_stdout_line(&text),
            Err(err) => {
                emit_error(&format!("failed to render JSON: {err}"));
                exit_code::INTERNAL
            }
        }
    } else {
        write_stdout(&format_config_show_human(&loaded.resolved))
    }
}

#[must_use]
pub(super) fn is_dir_writable_by_euid(meta: &fs::Metadata, euid: u32) -> bool {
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

/// Check the configured directory without creating a probe file or a run directory.
pub(super) fn validate_tmp_root_access(tmp_root: &TmpRoot) -> Result<(), TmpDirError> {
    let Some(path) = validate_configured_tmp_root(tmp_root)? else {
        return Ok(());
    };
    let meta = fs::metadata(&path).map_err(|source| TmpDirError::Io {
        path: path.clone(),
        source,
    })?;
    if !is_dir_writable_by_euid(&meta, effective_uid()) {
        return Err(TmpDirError::Config(format!(
            "run.tmp_root `{}` requires write and search permissions",
            path.display()
        )));
    }
    Ok(())
}

fn execute_validate(cli: &Cli, json: bool) -> i32 {
    let validated = load_effective_config(cli).and_then(|loaded| {
        if let Err(err) = validate_tmp_root_access(&loaded.resolved.config.run.tmp_root) {
            let err = match err {
                TmpDirError::Config(msg) => LoadError::Usage(msg),
                TmpDirError::Io { path, source } => LoadError::Internal(format!(
                    "failed to access run.tmp_root `{}`: {source}",
                    path.display()
                )),
            };
            return Err(Box::new(LoadFailure {
                err,
                paths: Some(loaded.paths),
                warnings: loaded.warnings,
            }));
        }
        Ok(loaded)
    });
    match validated {
        Ok(loaded) => {
            emit_warnings(cli.quiet, &loaded.warnings);
            if json {
                match format_config_validate_json(
                    true,
                    &[],
                    &loaded.warnings,
                    &loaded.paths.degraded,
                    Some(&loaded.paths),
                ) {
                    Ok(text) => write_stdout_line(&text),
                    Err(err) => {
                        emit_error(&format!("failed to render JSON: {err}"));
                        exit_code::INTERNAL
                    }
                }
            } else {
                write_stdout(&format_config_validate_human(&loaded.paths))
            }
        }
        Err(failure) => {
            emit_warnings(cli.quiet, &failure.warnings);
            emit_error(failure.err.message());
            if json {
                let degraded: &[&str] = failure
                    .paths
                    .as_ref()
                    .map(|p| p.degraded.as_slice())
                    .unwrap_or(&[]);
                let errors = vec![failure.err.message().to_owned()];
                match format_config_validate_json(
                    false,
                    &errors,
                    &failure.warnings,
                    degraded,
                    failure.paths.as_ref(),
                ) {
                    Ok(text) => {
                        if let Err(err) = write_stdout_raw(&text, true) {
                            emit_error(&format!("failed to write output: {err}"));
                            return exit_code::INTERNAL;
                        }
                    }
                    Err(err) => {
                        emit_error(&format!("failed to render JSON: {err}"));
                        return exit_code::INTERNAL;
                    }
                }
            }
            failure.err.exit_code()
        }
    }
}

fn build_path_info(cli: &Cli) -> Result<ConfigPathInfo, LoadError> {
    let env_state_dir = std::env::var_os("RUNLEASH_STATE_DIR");
    let env_config = std::env::var_os("RUNLEASH_CONFIG");

    let resolved: ResolvedPaths = resolve_paths(
        cli.config.as_deref(),
        cli.no_global_config,
        env_state_dir.as_deref(),
        env_config.as_deref(),
        lookup_home_for_command,
    )
    .map_err(|err| match err {
        PathResolveError::ConflictingConfigFlags | PathResolveError::RelativeStateDir(_) => {
            LoadError::Usage(err.to_string())
        }
        PathResolveError::HomeUnavailable(msg) => LoadError::Internal(msg),
    })?;

    let cwd = std::env::current_dir().map_err(|err| {
        LoadError::Internal(format!("failed to determine current directory: {err}"))
    })?;

    let project_config = if cli.no_project_config {
        None
    } else {
        discover_project_config(&cwd, resolved.global_config.as_deref())
    };

    let global_config_exists = resolved
        .global_config
        .as_deref()
        .is_some_and(|p| p.is_file());
    let project_config_exists = project_config.as_deref().is_some_and(|p| p.is_file());

    Ok(ConfigPathInfo {
        state_dir: resolved.state_dir,
        state_dir_source: resolved.state_dir_source,
        global_config: resolved.global_config,
        global_config_exists,
        global_config_source: resolved.global_config_source,
        project_config,
        project_config_exists,
        home: resolved.home,
        degraded: resolved.degraded,
        warnings: resolved.warnings,
    })
}

fn load_effective_config(cli: &Cli) -> Result<LoadedConfig, Box<LoadFailure>> {
    let mut paths = match build_path_info(cli) {
        Ok(p) => p,
        Err(err) => {
            return Err(Box::new(LoadFailure {
                err,
                paths: None,
                warnings: Vec::new(),
            }));
        }
    };

    let mut all_warnings = paths.warnings.clone();

    let raw_global: Option<(PathBuf, RawGlobalConfig)> = match &paths.global_config {
        Some(path) => match read_config_file(path, paths.global_config_source.is_explicit()) {
            Ok(Some(content)) => match parse_global_toml(&content) {
                Ok(parsed) => Some((path.clone(), parsed)),
                Err(err) => {
                    return Err(Box::new(LoadFailure {
                        err: LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                        paths: Some(paths),
                        warnings: all_warnings,
                    }));
                }
            },
            Ok(None) => None,
            Err(err) => {
                return Err(Box::new(LoadFailure {
                    err,
                    paths: Some(paths),
                    warnings: all_warnings,
                }));
            }
        },
        None => None,
    };

    let raw_project: Option<(PathBuf, RawProjectConfig)> = match &paths.project_config {
        Some(path) => match read_config_file(path, true) {
            Ok(Some(content)) => match parse_project_toml(&content) {
                Ok(parsed) => Some((path.clone(), parsed)),
                Err(err) => {
                    return Err(Box::new(LoadFailure {
                        err: LoadError::Usage(format!("{}: {err}", path.to_string_lossy())),
                        paths: Some(paths),
                        warnings: all_warnings,
                    }));
                }
            },
            Ok(None) => None,
            Err(err) => {
                return Err(Box::new(LoadFailure {
                    err,
                    paths: Some(paths),
                    warnings: all_warnings,
                }));
            }
        },
        None => None,
    };

    let env_overrides = match read_env_overrides() {
        Ok(env) => env,
        Err(err) => {
            return Err(Box::new(LoadFailure {
                err,
                paths: Some(paths),
                warnings: all_warnings,
            }));
        }
    };

    // Only invoke home lookup for `~` expansion if a config path actually starts with `~`
    // and we did not already resolve home during path lookup (section 3.7.3 step 1).
    let needs_tilde = raw_global
        .as_ref()
        .is_some_and(|(_, g)| global_uses_tilde(g))
        || raw_project
            .as_ref()
            .is_some_and(|(_, p)| project_uses_tilde(p));

    if needs_tilde && paths.home.is_none() {
        if let Ok(resolved_home) = lookup_home_for_command() {
            if resolved_home.is_degraded() {
                if !paths.degraded.contains(&HOME_FROM_ENV_DEGRADED) {
                    paths.degraded.push(HOME_FROM_ENV_DEGRADED);
                }
                let warn = if paths.state_dir_source == StateDirSource::Env {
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
                paths.warnings.push(warn.clone());
                all_warnings.push(warn);
            }
            paths.home = Some(resolved_home);
        }
    }

    let ram_bytes = match detect_total_memory_bytes() {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(Box::new(LoadFailure {
                err,
                paths: Some(paths),
                warnings: all_warnings,
            }));
        }
    };

    let resolved = match resolve_config_for_ram(
        ram_bytes,
        raw_global.as_ref().map(|(p, c)| (p.as_path(), c)),
        raw_project.as_ref().map(|(p, c)| (p.as_path(), c)),
        &env_overrides,
        &FlagOverrides::default(),
        paths.home.as_ref().map(|h| h.path.as_path()),
    ) {
        Ok(r) => r,
        Err(err) => {
            return Err(Box::new(LoadFailure {
                err: config_error_to_load_error(&err),
                paths: Some(paths),
                warnings: all_warnings,
            }));
        }
    };

    for warn in &resolved.warnings {
        all_warnings.push(warn.to_string());
    }

    Ok(LoadedConfig {
        resolved,
        paths,
        warnings: all_warnings,
    })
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

/// Discovers the nearest project `runleash.toml` (section 3.7.1):
/// searches upward from `cwd` to the Git root (directory containing `.git`),
/// or checks only `cwd` when outside a Git repository.
pub(crate) fn discover_project_config(cwd: &Path, global_config: Option<&Path>) -> Option<PathBuf> {
    let git_root = find_git_root(cwd);

    match git_root {
        Some(root) => {
            let mut dir = Some(cwd);
            while let Some(current) = dir {
                let candidate = current.join("runleash.toml");
                if candidate.is_file() && !is_same_file(&candidate, global_config) {
                    return Some(candidate);
                }
                if current == root {
                    break;
                }
                dir = current.parent();
            }
            None
        }
        None => {
            let candidate = cwd.join("runleash.toml");
            if candidate.is_file() && !is_same_file(&candidate, global_config) {
                Some(candidate)
            } else {
                None
            }
        }
    }
}

fn find_git_root(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(current) = dir {
        let dot_git = current.join(".git");
        if fs::symlink_metadata(&dot_git).is_ok() {
            return Some(current.to_path_buf());
        }
        dir = current.parent();
    }
    None
}

fn is_same_file(candidate: &Path, other: Option<&Path>) -> bool {
    let Some(other_path) = other else {
        return false;
    };
    if candidate == other_path {
        return true;
    }
    match (fs::metadata(candidate), fs::metadata(other_path)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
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

fn detect_total_memory_bytes() -> Result<u64, LoadError> {
    #[cfg(target_os = "linux")]
    let res = runleash_sys::linux::system::LinuxSystemProbe.total_memory();

    #[cfg(target_os = "macos")]
    let res = runleash_sys::macos::system::MacOsSystemProbe.total_memory();

    match res {
        Ok(bytes) if bytes > 0 => Ok(bytes),
        Ok(_) => Ok(FALLBACK_RAM_BYTES),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(FALLBACK_RAM_BYTES),
        Err(err) => Err(LoadError::Internal(format!(
            "failed to query system memory: {err}"
        ))),
    }
}

pub(super) fn lookup_home_for_command() -> io::Result<ResolvedHome> {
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

fn write_stdout(content: &str) -> i32 {
    match write_stdout_raw(content, false) {
        Ok(()) => exit_code::OK,
        Err(err) => {
            emit_error(&format!("failed to write output: {err}"));
            exit_code::INTERNAL
        }
    }
}

fn write_stdout_line(content: &str) -> i32 {
    match write_stdout_raw(content, true) {
        Ok(()) => exit_code::OK,
        Err(err) => {
            emit_error(&format!("failed to write output: {err}"));
            exit_code::INTERNAL
        }
    }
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
    use tempfile::TempDir;

    #[test]
    fn discover_project_config_walks_up_to_git_root_only() {
        let outer = TempDir::new().unwrap();
        // Put a runleash.toml outside the git repo (should NOT be seen from inside repo).
        fs::write(outer.path().join("runleash.toml"), "version = 1\n").unwrap();

        let repo = outer.path().join("repo");
        let sub = repo.join("crates").join("app");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir(repo.join(".git")).unwrap();

        // Inside git repo without any runleash.toml inside repo: must stop at git root.
        assert_eq!(discover_project_config(&sub, None), None);

        // Add runleash.toml at git root -> found from sub.
        let repo_cfg = repo.join("runleash.toml");
        fs::write(&repo_cfg, "version = 1\n").unwrap();
        assert_eq!(discover_project_config(&sub, None), Some(repo_cfg.clone()));

        // Add nearer runleash.toml in sub -> nearer wins.
        let sub_cfg = sub.join("runleash.toml");
        fs::write(&sub_cfg, "version = 1\n").unwrap();
        assert_eq!(discover_project_config(&sub, None), Some(sub_cfg));

        // If global_config points to the same file, skip it.
        assert_eq!(discover_project_config(&repo, Some(&repo_cfg)), None);
    }

    #[test]
    fn discover_project_config_outside_git_repo_checks_cwd_only() {
        let root = TempDir::new().unwrap();
        let child = root.path().join("child");
        fs::create_dir_all(&child).unwrap();
        fs::write(root.path().join("runleash.toml"), "version = 1\n").unwrap();

        // Outside a git repo, parent runleash.toml is NOT read.
        assert_eq!(discover_project_config(&child, None), None);

        // Only cwd's own runleash.toml is read.
        let child_cfg = child.join("runleash.toml");
        fs::write(&child_cfg, "version = 1\n").unwrap();
        assert_eq!(discover_project_config(&child, None), Some(child_cfg));
    }

    #[test]
    fn discover_project_config_supports_worktree_dot_git_file() {
        let root = TempDir::new().unwrap();
        let wt = root.path().join("wt");
        let nested = wt.join("src");
        fs::create_dir_all(&nested).unwrap();
        fs::write(wt.join(".git"), "gitdir: /somewhere/else\n").unwrap();
        let wt_cfg = wt.join("runleash.toml");
        fs::write(&wt_cfg, "version = 1\n").unwrap();

        assert_eq!(discover_project_config(&nested, None), Some(wt_cfg));
    }
}
