//! Password-database home directory and path lookup (section 3.7.3).
//!
//! Lookup order:
//! 1. `RUNLEASH_STATE_DIR` and `RUNLEASH_CONFIG` (each for its own path; if both are set,
//!    no home directory is needed).
//! 2. `getpwuid_r` for the effective user ID.
//! 3. On Linux only, `/usr/bin/getent passwd <uid>` by absolute path with an empty
//!    environment and a 300 ms time limit.
//! 4. `$HOME`, if it is an absolute path to an existing directory (emits a warning and
//!    marks `home_from_env` in `degraded`).
//! 5. Failure (exit 125 naming both variables; if only `RUNLEASH_STATE_DIR` is set,
//!    continue without a global config file and emit a warning).

use core::fmt;
use std::ffi::{CStr, OsStr};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{Access, AtFlags, CWD, accessat};

use crate::unix::spawn::set_nonblocking;

/// Degraded-state marker added when home lookup fell back to `$HOME` (section 3.7.3).
pub const HOME_FROM_ENV_DEGRADED: &str = "home_from_env";

/// Time limit for `/usr/bin/getent passwd <uid>` on Linux (section 3.7.3).
pub const GETENT_TIMEOUT: Duration = Duration::from_millis(300);

const INITIAL_PW_BUF_LEN: usize = 16 * 1024;
const MAX_PW_BUF_LEN: usize = 1024 * 1024;
const MAX_GETENT_OUTPUT_BYTES: usize = 64 * 1024;

/// Origin of the resolved home directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HomeSource {
    Passwd,
    Getent,
    EnvHome,
}

impl HomeSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passwd => "passwd",
            Self::Getent => "getent",
            Self::EnvHome => "env_home",
        }
    }
}

impl fmt::Display for HomeSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolved user home directory and its source.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedHome {
    pub path: PathBuf,
    pub source: HomeSource,
}

impl ResolvedHome {
    /// Returns true if resolution fell back to `$HOME` instead of the password database.
    #[must_use]
    pub const fn is_degraded(&self) -> bool {
        matches!(self.source, HomeSource::EnvHome)
    }
}

/// Origin of the resolved global configuration path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GlobalConfigPathSource {
    Flag,
    Env,
    DisabledByFlag,
    DisabledByEnv,
    HomeDefault,
    UnavailableWithStateDir,
}

impl GlobalConfigPathSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Env => "env",
            Self::DisabledByFlag => "disabled_by_flag",
            Self::DisabledByEnv => "disabled_by_env",
            Self::HomeDefault => "home_default",
            Self::UnavailableWithStateDir => "unavailable_with_state_dir",
        }
    }

    /// Returns true if the global config path was explicitly selected via `--config` or
    /// non-empty `RUNLEASH_CONFIG` (in which case the file must exist).
    #[must_use]
    pub const fn is_explicit(self) -> bool {
        matches!(self, Self::Flag | Self::Env)
    }
}

/// Origin of the resolved state directory path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StateDirSource {
    Env,
    HomeDefault,
}

impl StateDirSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::HomeDefault => "home_default",
        }
    }
}

/// Fully resolved state directory and global configuration file paths.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedPaths {
    pub state_dir: PathBuf,
    pub state_dir_source: StateDirSource,
    pub global_config: Option<PathBuf>,
    pub global_config_source: GlobalConfigPathSource,
    pub home: Option<ResolvedHome>,
    pub degraded: Vec<&'static str>,
    pub warnings: Vec<String>,
}

/// Error returned when resolving state directory and global configuration paths.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PathResolveError {
    /// Both `--config` and `--no-global-config` were supplied (exit 2).
    ConflictingConfigFlags,
    /// `RUNLEASH_STATE_DIR` was set to a relative path (exit 2).
    RelativeStateDir(PathBuf),
    /// Home directory could not be resolved and `RUNLEASH_STATE_DIR` was not set (exit 125).
    HomeUnavailable(String),
}

impl fmt::Display for PathResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingConfigFlags => {
                f.write_str("cannot combine `--config` with `--no-global-config`")
            }
            Self::RelativeStateDir(path) => write!(
                f,
                "RUNLEASH_STATE_DIR must be an absolute path, got `{}`",
                path.to_string_lossy()
            ),
            Self::HomeUnavailable(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for PathResolveError {}

/// Resolves state directory and global config path per sections 3.7.1 and 3.7.3.
///
/// Only invokes `lookup_home_fn` when at least one of `state_dir` or `global_config`
/// requires the user's home directory.
pub fn resolve_paths<F>(
    config_flag: Option<&Path>,
    no_global_config: bool,
    env_state_dir: Option<&OsStr>,
    env_config: Option<&OsStr>,
    lookup_home_fn: F,
) -> Result<ResolvedPaths, PathResolveError>
where
    F: FnOnce() -> io::Result<ResolvedHome>,
{
    if config_flag.is_some() && no_global_config {
        return Err(PathResolveError::ConflictingConfigFlags);
    }

    let explicit_state_dir = match env_state_dir.filter(|v| !v.is_empty()) {
        Some(raw) => {
            let path = PathBuf::from(raw);
            if !path.is_absolute() {
                return Err(PathResolveError::RelativeStateDir(path));
            }
            Some(path)
        }
        None => None,
    };

    let (known_global_config, known_global_source, needs_home_for_config) = if no_global_config {
        (None, Some(GlobalConfigPathSource::DisabledByFlag), false)
    } else if let Some(path) = config_flag {
        (
            Some(path.to_path_buf()),
            Some(GlobalConfigPathSource::Flag),
            false,
        )
    } else if let Some(env_val) = env_config {
        if env_val.is_empty() {
            (None, Some(GlobalConfigPathSource::DisabledByEnv), false)
        } else {
            (
                Some(PathBuf::from(env_val)),
                Some(GlobalConfigPathSource::Env),
                false,
            )
        }
    } else {
        (None, None, true)
    };

    let needs_home_for_state = explicit_state_dir.is_none();

    if !needs_home_for_state && !needs_home_for_config {
        let state_dir = explicit_state_dir.unwrap_or_default();
        let global_config_source =
            known_global_source.unwrap_or(GlobalConfigPathSource::DisabledByEnv);
        return Ok(ResolvedPaths {
            state_dir,
            state_dir_source: StateDirSource::Env,
            global_config: known_global_config,
            global_config_source,
            home: None,
            degraded: Vec::new(),
            warnings: Vec::new(),
        });
    }

    let mut degraded = Vec::new();
    let mut warnings = Vec::new();

    match lookup_home_fn() {
        Ok(resolved_home) => {
            if resolved_home.is_degraded() {
                degraded.push(HOME_FROM_ENV_DEGRADED);
                let warning = if explicit_state_dir.is_none() {
                    format!(
                        "using $HOME ({}) because the password database has no entry for this user; set RUNLEASH_STATE_DIR to share one queue across agents",
                        resolved_home.path.to_string_lossy()
                    )
                } else {
                    format!(
                        "using $HOME ({}) because the password database has no entry for this user",
                        resolved_home.path.to_string_lossy()
                    )
                };
                warnings.push(warning);
            }

            let (state_dir, state_dir_source) = match explicit_state_dir {
                Some(dir) => (dir, StateDirSource::Env),
                None => (
                    resolved_home
                        .path
                        .join(".local")
                        .join("state")
                        .join("runleash"),
                    StateDirSource::HomeDefault,
                ),
            };

            let (global_config, global_config_source) = if needs_home_for_config {
                (
                    Some(
                        resolved_home
                            .path
                            .join(".config")
                            .join("runleash")
                            .join("runleash.toml"),
                    ),
                    GlobalConfigPathSource::HomeDefault,
                )
            } else {
                (
                    known_global_config,
                    known_global_source.unwrap_or(GlobalConfigPathSource::DisabledByEnv),
                )
            };

            Ok(ResolvedPaths {
                state_dir,
                state_dir_source,
                global_config,
                global_config_source,
                home: Some(resolved_home),
                degraded,
                warnings,
            })
        }
        Err(_) => {
            // Section 3.7.3 step 5:
            // If only RUNLEASH_STATE_DIR is set, continue without a global config file
            // and print a warning. Otherwise exit 125 naming both variables.
            if let Some(state_dir) = explicit_state_dir {
                warnings.push(
                    "could not determine home directory; continuing without a global config file (set RUNLEASH_CONFIG or pass --no-global-config to silence this warning)"
                        .to_owned(),
                );
                Ok(ResolvedPaths {
                    state_dir,
                    state_dir_source: StateDirSource::Env,
                    global_config: None,
                    global_config_source: GlobalConfigPathSource::UnavailableWithStateDir,
                    home: None,
                    degraded,
                    warnings,
                })
            } else {
                Err(PathResolveError::HomeUnavailable(
                    "could not determine home directory from password database or $HOME; set RUNLEASH_STATE_DIR and RUNLEASH_CONFIG"
                        .to_owned(),
                ))
            }
        }
    }
}

/// Resolves the current user's home directory per section 3.7.3 (steps 2 through 4).
pub fn lookup_home() -> io::Result<ResolvedHome> {
    let euid = effective_uid();
    let env_home = std::env::var_os("HOME");
    let getent_path: Option<&Path> = if cfg!(target_os = "linux") {
        Some(Path::new("/usr/bin/getent"))
    } else {
        None
    };

    lookup_home_with(
        euid,
        lookup_passwd_uid,
        getent_path,
        GETENT_TIMEOUT,
        env_home.as_deref(),
    )
}

/// Testable implementation of the home lookup chain (steps 2, 3, 4).
pub fn lookup_home_with<F>(
    uid: u32,
    passwd_lookup: F,
    getent_program: Option<&Path>,
    getent_timeout: Duration,
    env_home: Option<&OsStr>,
) -> io::Result<ResolvedHome>
where
    F: FnOnce(u32) -> Option<PathBuf>,
{
    // Step 2: getpwuid_r for the effective user ID.
    if let Some(path) = passwd_lookup(uid) {
        if path.is_absolute() {
            return Ok(ResolvedHome {
                path,
                source: HomeSource::Passwd,
            });
        }
    }

    // Step 3: On Linux only, /usr/bin/getent passwd <uid> with empty env and 300ms timeout.
    if let Some(program) = getent_program {
        if let Some(path) = run_getent_program(program, uid, getent_timeout) {
            return Ok(ResolvedHome {
                path,
                source: HomeSource::Getent,
            });
        }
    }

    // Step 4: $HOME, if it is an absolute path to an existing directory.
    if let Some(raw_home) = env_home {
        if !raw_home.is_empty() {
            let path = PathBuf::from(raw_home);
            if path.is_absolute() && path.is_dir() {
                return Ok(ResolvedHome {
                    path,
                    source: HomeSource::EnvHome,
                });
            }
        }
    }

    // Step 5: Fail naming both variables.
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "could not determine home directory from password database or $HOME; set RUNLEASH_STATE_DIR and RUNLEASH_CONFIG",
    ))
}

/// Returns the effective user ID of the current process.
#[must_use]
pub fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no pointers and always succeeds per POSIX.
    unsafe { libc::geteuid() }
}

/// Check directory write and search access without creating a probe file.
/// Let the OS apply effective credentials, supplementary groups, ACLs and mount flags.
pub fn check_dir_write_access(path: &Path) -> io::Result<()> {
    check_dir_access_with(path, |dir, access, flags| {
        accessat(CWD, dir, access, flags).map_err(io::Error::from)
    })
}

fn check_dir_access_with(
    path: &Path,
    probe: impl FnOnce(&Path, Access, AtFlags) -> io::Result<()>,
) -> io::Result<()> {
    if !path.metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    probe(path, Access::WRITE_OK | Access::EXEC_OK, AtFlags::EACCESS)
}

/// Looks up the home directory for `uid` using `getpwuid_r(3)`.
#[must_use]
pub fn lookup_passwd_uid(uid: u32) -> Option<PathBuf> {
    // SAFETY: `sysconf(_SC_GETPW_R_SIZE_MAX)` is a standard read-only query.
    let suggested = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let mut buf_len = usize::try_from(suggested)
        .ok()
        .filter(|&n| n > 0)
        .unwrap_or(INITIAL_PW_BUF_LEN)
        .clamp(4096, 65536);

    loop {
        let mut buf = vec![0u8; buf_len];
        // SAFETY: `libc::passwd` is a C POD struct where all-zero is a valid initial state
        // before `getpwuid_r` populates it.
        let mut pwd: libc::passwd = unsafe { core::mem::zeroed() };
        let mut result: *mut libc::passwd = core::ptr::null_mut();

        // SAFETY: `buf` is valid for `buf.len()` writable bytes, `pwd` and `result` are valid
        // stack pointers, and `getpwuid_r` writes all string fields into `buf`.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };

        if rc == 0 {
            if result.is_null() || pwd.pw_dir.is_null() {
                return None;
            }
            // SAFETY: When `getpwuid_r` returns 0 with non-null `result` and `pw_dir`,
            // `pw_dir` points to a NUL-terminated C string stored inside `buf`.
            let cstr = unsafe { CStr::from_ptr(pwd.pw_dir) };
            let bytes = cstr.to_bytes();
            if bytes.is_empty() {
                return None;
            }
            let path = PathBuf::from(OsStr::from_bytes(bytes));
            return path.is_absolute().then_some(path);
        }

        if rc == libc::ERANGE && buf_len < MAX_PW_BUF_LEN {
            buf_len = buf_len.saturating_mul(2).min(MAX_PW_BUF_LEN);
            continue;
        }

        return None;
    }
}

/// Runs `program passwd <uid>` with an empty environment and a hard wall-clock timeout,
/// returning the parsed absolute home directory if it succeeds in time.
#[must_use]
pub fn run_getent_program(program: &Path, uid: u32, timeout: Duration) -> Option<PathBuf> {
    if !program.is_absolute() {
        return None;
    }

    let uid_str = uid.to_string();
    let mut child = Command::new(program)
        .args(["passwd", &uid_str])
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    if set_nonblocking(&stdout, true).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    let deadline = Instant::now() + timeout;
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut stdout_done = false;

    loop {
        if !stdout_done {
            stdout_done = drain_nonblocking(&mut stdout, &mut output, &mut chunk);
        }

        match child.try_wait() {
            Ok(Some(status)) => {
                if !stdout_done {
                    let _ = drain_nonblocking(&mut stdout, &mut output, &mut chunk);
                }
                if status.success() {
                    return parse_passwd_line(&output, uid);
                }
                return None;
            }
            Ok(None) => {}
            Err(err) if err.raw_os_error() == Some(libc::ECHILD) => {
                // Child was already reaped; do not signal a PID that may have been recycled.
                if !stdout_done {
                    let _ = drain_nonblocking(&mut stdout, &mut output, &mut chunk);
                }
                return parse_passwd_line(&output, uid);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }

        let now = Instant::now();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }

        if stdout_done {
            let remaining = deadline.saturating_duration_since(now);
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        } else {
            poll_stdout_until(&stdout, deadline, &mut stdout_done);
        }
    }
}

fn poll_stdout_until(
    stdout: &std::process::ChildStdout,
    deadline: Instant,
    stdout_done: &mut bool,
) {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        let wait_ms = i32::try_from(remaining.as_millis().min(20))
            .unwrap_or(20)
            .max(1);

        let mut fds = [PollFd::new(stdout, PollFlags::IN)];
        match poll(&mut fds, wait_ms) {
            Ok(_) => return,
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => {
                *stdout_done = true;
                return;
            }
        }
    }
}

/// Drains available bytes from a non-blocking reader up to `MAX_GETENT_OUTPUT_BYTES`.
/// Returns `true` when EOF, the cap, or a non-transient error is reached so callers stop polling.
fn drain_nonblocking(stdout: &mut impl Read, out: &mut Vec<u8>, chunk: &mut [u8]) -> bool {
    loop {
        if out.len() >= MAX_GETENT_OUTPUT_BYTES {
            return true;
        }
        match stdout.read(chunk) {
            Ok(0) => return true,
            Ok(n) => {
                let remaining = MAX_GETENT_OUTPUT_BYTES.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
                if out.len() >= MAX_GETENT_OUTPUT_BYTES {
                    return true;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
            Err(_) => return true,
        }
    }
}

/// Parses a single `/etc/passwd` / `getent passwd` line and extracts the home directory
/// (field 5) if it matches `expected_uid` and is an absolute path.
#[must_use]
pub fn parse_passwd_line(output: &[u8], expected_uid: u32) -> Option<PathBuf> {
    let line = output
        .split(|&b| b == b'\n')
        .find(|line| !line.is_empty())?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);

    let fields: Vec<&[u8]> = line.split(|&b| b == b':').collect();
    if fields.len() < 6 {
        return None;
    }

    let expected_uid_bytes = expected_uid.to_string();
    if fields[2] != expected_uid_bytes.as_bytes() {
        return None;
    }

    let dir_bytes = fields[5];
    if dir_bytes.is_empty() || dir_bytes[0] != b'/' {
        return None;
    }

    Some(PathBuf::from(OsStr::from_bytes(dir_bytes)))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("runleash-home-test-{label}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn directory_access_uses_effective_group_permissions() -> io::Result<()> {
        let dir = unique_temp_dir("group-access");
        for (mode, allowed) in [(0o770, true), (0o757, false), (0o555, false)] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode))?;
            // Model a non-owner in the directory's group without changing process
            // credentials. The kernel selects the group bits even if others get more.
            let result = check_dir_access_with(&dir, |path, access, flags| {
                assert_eq!(flags, AtFlags::EACCESS);
                assert_eq!(access, Access::WRITE_OK | Access::EXEC_OK);
                let mode = fs::metadata(path)?.permissions().mode();
                if mode & 0o030 == 0o030 {
                    Ok(())
                } else {
                    Err(io::ErrorKind::PermissionDenied.into())
                }
            });
            assert_eq!(result.is_ok(), allowed, "mode {mode:o}");
        }
        fs::remove_dir(dir)
    }

    #[test]
    fn parse_passwd_line_valid_and_invalid() {
        let line = b"alice:x:1000:1000:Alice:/home/alice:/bin/bash\n";
        assert_eq!(
            parse_passwd_line(line, 1000),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(parse_passwd_line(line, 1001), None);
        assert_eq!(parse_passwd_line(b"bad:line\n", 1000), None);
        assert_eq!(
            parse_passwd_line(b"alice:x:1000:1000:Alice:relative/home:/bin/bash\n", 1000),
            None
        );
        assert_eq!(
            parse_passwd_line(b"alice:x:1000:1000:Alice::/bin/bash\n", 1000),
            None
        );
    }

    #[test]
    fn lookup_home_prefers_passwd_over_getent_and_env() {
        let res = lookup_home_with(
            1000,
            |_| Some(PathBuf::from("/home/from-passwd")),
            Some(Path::new("/nonexistent/getent")),
            GETENT_TIMEOUT,
            Some(OsStr::new("/tmp")),
        )
        .unwrap();
        assert_eq!(res.path, PathBuf::from("/home/from-passwd"));
        assert_eq!(res.source, HomeSource::Passwd);
        assert!(!res.is_degraded());
    }

    #[test]
    fn lookup_home_uses_getent_with_empty_env_when_passwd_misses() {
        let dir = unique_temp_dir("getent-ok");
        let script = dir.join("fake-getent");
        // Verify env is empty and args are `passwd 424242`.
        fs::write(
            &script,
            "#!/bin/sh\nif [ \"$1\" = \"passwd\" ] && [ \"$2\" = \"424242\" ] && [ -z \"$HOME\" ]; then\n  printf 'ldapuser:x:424242:100::/home/ldapuser:/bin/sh\\n'\n  exit 0\nfi\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let res = lookup_home_with(
            424_242,
            |_| None,
            Some(&script),
            Duration::from_secs(2),
            Some(dir.as_os_str()),
        )
        .unwrap();
        assert_eq!(res.path, PathBuf::from("/home/ldapuser"));
        assert_eq!(res.source, HomeSource::Getent);
        assert!(!res.is_degraded());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_home_times_out_hanging_getent_and_falls_back_to_env_home() {
        let dir = unique_temp_dir("getent-hang");
        let script = dir.join("hanging-getent");
        let pid_file = dir.join("child.pid");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$$\" > '{}'\nexec /bin/sleep 10\n",
                pid_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let start = Instant::now();
        let res = lookup_home_with(
            999_999,
            |_| None,
            Some(&script),
            GETENT_TIMEOUT,
            Some(dir.as_os_str()),
        )
        .unwrap();
        let elapsed = start.elapsed();

        assert_eq!(res.path, dir);
        assert_eq!(res.source, HomeSource::EnvHome);
        assert!(res.is_degraded());
        assert!(
            elapsed >= Duration::from_millis(250),
            "hanging getent should run until the 300ms timeout, took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "hanging getent should time out quickly, took {elapsed:?}"
        );

        let pid_text = fs::read_to_string(&pid_file).expect("child script should have written pid");
        let raw_pid: i32 = pid_text.trim().parse().expect("valid child pid");
        let pid = rustix::process::Pid::from_raw(raw_pid).expect("non-zero pid");
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH),
            "hanging getent child (pid {raw_pid}) should have been killed and reaped"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_getent_handles_early_eof_before_timeout_and_reaps_child() {
        let dir = unique_temp_dir("getent-eof");
        let script = dir.join("eof-hang-getent");
        let pid_file = dir.join("child.pid");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$$\" > '{}'\nexec >/dev/null\nexec /bin/sleep 10\n",
                pid_file.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let start = Instant::now();
        let res = run_getent_program(&script, 999_999, GETENT_TIMEOUT);
        let elapsed = start.elapsed();

        assert_eq!(res, None);
        assert!(
            elapsed >= Duration::from_millis(250),
            "early-EOF hanging getent should hit timeout, took {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "early-EOF hanging getent should time out quickly, took {elapsed:?}"
        );

        let pid_text = fs::read_to_string(&pid_file).expect("child script should have written pid");
        let raw_pid: i32 = pid_text.trim().parse().expect("valid child pid");
        let pid = rustix::process::Pid::from_raw(raw_pid).expect("non-zero pid");
        assert_eq!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH),
            "early-EOF child (pid {raw_pid}) should have been killed and reaped"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_home_rejects_relative_or_missing_env_home_and_names_both_vars() {
        let missing = PathBuf::from("/nonexistent-runleash-home-dir-xyz");
        for bad_home in [
            None,
            Some(OsStr::new("")),
            Some(OsStr::new("relative/path")),
            Some(missing.as_os_str()),
        ] {
            let err =
                lookup_home_with(999_999, |_| None, None, GETENT_TIMEOUT, bad_home).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::NotFound);
            let msg = err.to_string();
            assert!(msg.contains("RUNLEASH_STATE_DIR"), "missing var in: {msg}");
            assert!(msg.contains("RUNLEASH_CONFIG"), "missing var in: {msg}");
        }
    }

    #[test]
    fn resolve_paths_skips_home_lookup_when_both_env_vars_are_set() {
        let mut called = false;
        let resolved = resolve_paths(
            None,
            false,
            Some(OsStr::new("/tmp/rl-state")),
            Some(OsStr::new("")),
            || {
                called = true;
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "should not be called",
                ))
            },
        )
        .unwrap();

        assert!(!called);
        assert_eq!(resolved.state_dir, PathBuf::from("/tmp/rl-state"));
        assert_eq!(resolved.state_dir_source, StateDirSource::Env);
        assert_eq!(resolved.global_config, None);
        assert_eq!(
            resolved.global_config_source,
            GlobalConfigPathSource::DisabledByEnv
        );
        assert!(resolved.degraded.is_empty());
        assert!(resolved.warnings.is_empty());
    }

    #[test]
    fn resolve_paths_rejects_relative_state_dir() {
        let err = resolve_paths(
            None,
            false,
            Some(OsStr::new("relative/state")),
            Some(OsStr::new("")),
            || Err(io::Error::new(io::ErrorKind::NotFound, "unused")),
        )
        .unwrap_err();
        assert_eq!(
            err,
            PathResolveError::RelativeStateDir(PathBuf::from("relative/state"))
        );
        assert!(err.to_string().contains("RUNLEASH_STATE_DIR"));
    }

    #[test]
    fn resolve_paths_handles_only_state_dir_when_home_unavailable() {
        let resolved = resolve_paths(None, false, Some(OsStr::new("/tmp/rl-state")), None, || {
            Err(io::Error::new(io::ErrorKind::NotFound, "no home"))
        })
        .unwrap();

        assert_eq!(resolved.state_dir, PathBuf::from("/tmp/rl-state"));
        assert_eq!(resolved.global_config, None);
        assert_eq!(
            resolved.global_config_source,
            GlobalConfigPathSource::UnavailableWithStateDir
        );
        assert_eq!(resolved.warnings.len(), 1);
    }

    #[test]
    fn resolve_paths_marks_degraded_on_env_home_fallback() {
        let resolved = resolve_paths(None, false, None, None, || {
            Ok(ResolvedHome {
                path: PathBuf::from("/tmp/fakehome"),
                source: HomeSource::EnvHome,
            })
        })
        .unwrap();

        assert_eq!(
            resolved.state_dir,
            PathBuf::from("/tmp/fakehome/.local/state/runleash")
        );
        assert_eq!(
            resolved.global_config,
            Some(PathBuf::from(
                "/tmp/fakehome/.config/runleash/runleash.toml"
            ))
        );
        assert_eq!(resolved.degraded, vec![HOME_FROM_ENV_DEGRADED]);
        assert_eq!(resolved.warnings.len(), 1);
        assert!(resolved.warnings[0].contains("RUNLEASH_STATE_DIR"));

        // When RUNLEASH_STATE_DIR is already set, the $HOME fallback warning must not suggest setting it.
        let with_state = resolve_paths(
            None,
            false,
            Some(OsStr::new("/tmp/shared-state")),
            None,
            || {
                Ok(ResolvedHome {
                    path: PathBuf::from("/tmp/fakehome"),
                    source: HomeSource::EnvHome,
                })
            },
        )
        .unwrap();
        assert_eq!(with_state.degraded, vec![HOME_FROM_ENV_DEGRADED]);
        assert_eq!(with_state.warnings.len(), 1);
        assert!(
            !with_state.warnings[0].contains("RUNLEASH_STATE_DIR"),
            "warning should not mention RUNLEASH_STATE_DIR when already set: {}",
            with_state.warnings[0]
        );
    }

    #[test]
    fn resolve_paths_errors_on_conflicting_flags_or_total_home_failure() {
        let err = resolve_paths(Some(Path::new("/tmp/cfg.toml")), true, None, None, || {
            Err(io::Error::new(io::ErrorKind::NotFound, "unused"))
        })
        .unwrap_err();
        assert_eq!(err, PathResolveError::ConflictingConfigFlags);

        let err = resolve_paths(None, false, None, None, || {
            Err(io::Error::new(io::ErrorKind::NotFound, "no home"))
        })
        .unwrap_err();
        match err {
            PathResolveError::HomeUnavailable(msg) => {
                assert!(msg.contains("RUNLEASH_STATE_DIR"));
                assert!(msg.contains("RUNLEASH_CONFIG"));
            }
            other => panic!("expected HomeUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn real_lookup_home_succeeds_for_current_user() {
        let home = lookup_home().unwrap();
        assert!(home.path.is_absolute());
    }
}
