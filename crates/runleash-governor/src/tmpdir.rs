//! Private per-run temporary directory creation, socket-headroom validation, and
//! descriptor-based cleanup (sections 3.3.4, 4.7, and R7).

use core::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use runleash_core::config::TmpRoot;
use runleash_core::traits::{FileId, SafeFs};
use runleash_sys::unix::spawn::{create_private_dir_exclusive, is_in_memory_fs};

/// `sockaddr_un.sun_path` size on macOS (104 bytes including the NUL terminator).
/// Using the stricter macOS bound guarantees headroom on both macOS and Linux.
const SUN_PATH_MAX_BYTES: usize = 104;

/// Minimum bytes that must remain for a Unix domain socket filename inside the per-run
/// temp directory (section 3.3.4: 60 bytes).
pub const MIN_SOCKET_HEADROOM_BYTES: usize = 60;

/// Length of the directory component `rl-XXXXXXXX` (3 + 8 = 11 bytes).
const RUN_TMP_NAME_LEN: usize = 11;

/// Maximum retry attempts when creating a uniquely named `rl-XXXXXXXX` directory.
const MAX_CREATE_RETRIES: usize = 16;

/// Base36 alphabet for the 8 random suffix characters of `rl-XXXXXXXX`.
const ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Created private temp directory and its verified identity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RunTmpDir {
    pub path: PathBuf,
    pub id: FileId,
    pub in_memory: bool,
}

/// Returns `true` when an I/O error indicates a write or access block such as a read-only
/// filesystem or sandbox/permission denial (section 3.8.6).
#[must_use]
pub(crate) fn is_write_blocked_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

/// Error returned when validating or creating a private per-run temp directory.
#[derive(Debug)]
pub enum TmpDirError {
    /// Configured `tmp_root` is invalid (for example, leaves fewer than 60 bytes of Unix
    /// socket headroom). Maps to exit code 2.
    Config(String),
    /// Filesystem or OS error while resolving or creating the directory. Maps to exit 125.
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for TmpDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(msg) => f.write_str(msg),
            Self::Io { path, source } => write!(
                f,
                "failed to create private temp directory under `{}`: {source}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for TmpDirError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(_) => None,
            Self::Io { source, .. } => Some(source),
        }
    }
}

/// Computes how many bytes remain for a socket filename inside `<resolved_root>/rl-XXXXXXXX/`.
///
/// Accounts for the separator before `rl-XXXXXXXX`, the 11-byte name, the separator after
/// it, and the trailing NUL terminator inside `sun_path` (104 bytes on macOS).
#[must_use]
pub fn socket_headroom_for_root(resolved_root: &Path) -> usize {
    let root_bytes = resolved_root.as_os_str().as_bytes();
    let root_len = if root_bytes == b"/" {
        0
    } else {
        root_bytes.len()
    };
    // `<root>/<rl-XXXXXXXX>/<socket>\0`
    let fixed_prefix = root_len + 1 + RUN_TMP_NAME_LEN + 1 + 1;
    SUN_PATH_MAX_BYTES.saturating_sub(fixed_prefix)
}

/// Validates a configured `tmp_root` before queueing, resolving symlinks and rejecting
/// roots that leave fewer than 60 bytes for Unix domain socket names (section 3.3.4).
pub fn validate_configured_tmp_root(tmp_root: &TmpRoot) -> Result<Option<PathBuf>, TmpDirError> {
    let TmpRoot::Path(raw) = tmp_root else {
        return Ok(None);
    };
    let resolved = fs::canonicalize(raw).map_err(|err| {
        if is_write_blocked_error(&err) {
            TmpDirError::Io {
                path: raw.clone(),
                source: err,
            }
        } else {
            TmpDirError::Config(format!(
                "run.tmp_root `{}` cannot be resolved: {err}",
                raw.to_string_lossy()
            ))
        }
    })?;
    let meta = fs::metadata(&resolved).map_err(|err| {
        if is_write_blocked_error(&err) {
            TmpDirError::Io {
                path: resolved.clone(),
                source: err,
            }
        } else {
            TmpDirError::Config(format!(
                "run.tmp_root `{}` is not accessible: {err}",
                resolved.to_string_lossy()
            ))
        }
    })?;
    if !meta.is_dir() {
        return Err(TmpDirError::Config(format!(
            "run.tmp_root `{}` is not a directory",
            resolved.to_string_lossy()
        )));
    }
    let headroom = socket_headroom_for_root(&resolved);
    if headroom < MIN_SOCKET_HEADROOM_BYTES {
        return Err(TmpDirError::Config(format!(
            "run.tmp_root `{}` leaves only {headroom} bytes for Unix socket names (minimum {MIN_SOCKET_HEADROOM_BYTES})",
            resolved.to_string_lossy()
        )));
    }
    Ok(Some(resolved))
}

/// Resolves the watchable root path used for pre-start disk floor checks without creating
/// any directory yet.
#[must_use]
pub fn probe_tmp_root_for_disk(tmp_root: &TmpRoot) -> Option<PathBuf> {
    match tmp_root {
        TmpRoot::Path(p) => fs::canonicalize(p).ok().or_else(|| Some(p.clone())),
        TmpRoot::Auto => {
            #[cfg(target_os = "linux")]
            {
                let candidates = [Path::new("/tmp"), Path::new("/var/tmp")];
                for cand in candidates {
                    if let Ok(resolved) = fs::canonicalize(cand) {
                        if matches!(is_in_memory_fs(&resolved), Ok(false)) {
                            return Some(resolved);
                        }
                    }
                }
                fs::canonicalize("/tmp")
                    .ok()
                    .or_else(|| fs::canonicalize("/var/tmp").ok())
            }
            #[cfg(target_os = "macos")]
            {
                fs::canonicalize("/tmp").ok()
            }
        }
    }
}

/// Allocates a private `0700` temp directory `<resolved_root>/rl-XXXXXXXX` (section 3.3.4).
pub fn create_run_tmp_dir(tmp_root: &TmpRoot) -> Result<RunTmpDir, TmpDirError> {
    match tmp_root {
        TmpRoot::Path(_) => {
            let resolved = validate_configured_tmp_root(tmp_root)?
                .ok_or_else(|| TmpDirError::Config("missing resolved tmp_root".to_owned()))?;
            let in_memory = is_in_memory_fs(&resolved).unwrap_or(false);
            create_in_root(&resolved, in_memory).map_err(|source| TmpDirError::Io {
                path: resolved,
                source,
            })
        }
        TmpRoot::Auto => create_auto_tmp_dir(),
    }
}

fn create_auto_tmp_dir() -> Result<RunTmpDir, TmpDirError> {
    #[cfg(target_os = "linux")]
    {
        let raw_candidates = [Path::new("/tmp"), Path::new("/var/tmp")];
        let mut resolved_candidates = Vec::new();
        for cand in raw_candidates {
            if let Ok(resolved) = fs::canonicalize(cand) {
                let in_mem = is_in_memory_fs(&resolved).unwrap_or(false);
                if !resolved_candidates.iter().any(|(p, _)| p == &resolved) {
                    resolved_candidates.push((resolved, in_mem));
                }
            }
        }

        let mut first_err: Option<(PathBuf, io::Error)> = None;

        // Pass 1: prefer the first writable root that is NOT tmpfs/ramfs (section 3.3.4).
        for (root, in_mem) in &resolved_candidates {
            if !*in_mem {
                match create_in_root(root, false) {
                    Ok(dir) => return Ok(dir),
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some((root.clone(), err));
                        }
                    }
                }
            }
        }

        // Pass 2: fall back to a writable in-memory `/tmp` (with `in_memory = true` so the
        // receipt records `TMP_IN_MEMORY`).
        for (root, in_mem) in &resolved_candidates {
            if *in_mem {
                match create_in_root(root, true) {
                    Ok(dir) => return Ok(dir),
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some((root.clone(), err));
                        }
                    }
                }
            }
        }

        if let Some((path, source)) = first_err {
            Err(TmpDirError::Io { path, source })
        } else {
            Err(TmpDirError::Io {
                path: PathBuf::from("/tmp"),
                source: io::Error::new(
                    io::ErrorKind::NotFound,
                    "neither /tmp nor /var/tmp is writable",
                ),
            })
        }
    }

    #[cfg(target_os = "macos")]
    {
        let resolved = fs::canonicalize("/tmp").map_err(|source| TmpDirError::Io {
            path: PathBuf::from("/tmp"),
            source,
        })?;
        create_in_root(&resolved, false).map_err(|source| TmpDirError::Io {
            path: resolved,
            source,
        })
    }
}

fn create_in_root(resolved_root: &Path, in_memory: bool) -> io::Result<RunTmpDir> {
    for _ in 0..MAX_CREATE_RETRIES {
        let name = random_tmp_name()?;
        let candidate = resolved_root.join(&name);
        match create_private_dir_exclusive(&candidate) {
            Ok(id) => {
                return Ok(RunTmpDir {
                    path: candidate,
                    id,
                    in_memory,
                });
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "failed to allocate unique rl-XXXXXXXX directory under `{}`",
            resolved_root.display()
        ),
    ))
}

fn random_tmp_name() -> io::Result<String> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw)
        .map_err(|err| io::Error::other(format!("getrandom failed: {err}")))?;
    let mut name = String::with_capacity(RUN_TMP_NAME_LEN);
    name.push_str("rl-");
    for byte in raw {
        let idx = usize::from(byte) % ALPHABET.len();
        name.push(char::from(ALPHABET[idx]));
    }
    Ok(name)
}

/// Removes the private per-run temporary directory via `SafeFs::remove_tree`, checking the
/// recorded `(dev, ino)` identity and repairing read-only subdirectories safely (sections
/// 3.3.4, 4.7, and R7).
///
/// Refuses and leaves any replacement directory untouched if `(dev, ino)` does not match
/// `expected_id`.
pub fn remove_run_tmp_dir<F: SafeFs>(fs: &F, path: &Path, expected_id: FileId) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("temp directory `{}` has no parent", path.display()),
        )
    })?;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("temp directory `{}` has no file name", path.display()),
        )
    })?;
    let parent_dir = fs.open_root(parent)?;
    fs.remove_tree(&parent_dir, name, expected_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn socket_headroom_matches_spec_example() {
        // Section 3.3.4: `/private/tmp/rl-XXXXXXXX` is 24 bytes, leaving 78 bytes after `/`.
        assert_eq!(socket_headroom_for_root(Path::new("/private/tmp")), 78);
        assert!(socket_headroom_for_root(Path::new("/tmp")) >= MIN_SOCKET_HEADROOM_BYTES);
        assert!(socket_headroom_for_root(Path::new("/var/tmp")) >= MIN_SOCKET_HEADROOM_BYTES);
        // Very long path fails headroom check.
        let long = PathBuf::from("/tmp/this-path-is-definitely-too-long-for-unix-sockets");
        assert!(socket_headroom_for_root(&long) < MIN_SOCKET_HEADROOM_BYTES);
    }

    #[test]
    fn create_and_remove_run_tmp_dir_repairs_readonly_subdirs_and_refuses_replacement() {
        let dir = create_run_tmp_dir(&TmpRoot::Auto).unwrap();
        let meta = fs::symlink_metadata(&dir.path).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        assert!(
            dir.path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("rl-")
        );

        // Create 0555 and 0000 subdirs (R7).
        let ro_dir = dir.path.join("ro-555");
        let no_dir = dir.path.join("no-000");
        fs::create_dir(&ro_dir).unwrap();
        fs::write(ro_dir.join("file.txt"), b"data").unwrap();
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
        fs::create_dir(&no_dir).unwrap();
        fs::set_permissions(&no_dir, fs::Permissions::from_mode(0o000)).unwrap();

        remove_run_tmp_dir(&UnixSafeFs, &dir.path, dir.id).unwrap();
        assert!(!dir.path.exists());

        // Replacement with a different inode must be refused and left untouched.
        // Create the sibling BEFORE removing `path2` so Linux ext4/tmpfs cannot reuse the inode.
        let dir2 = create_run_tmp_dir(&TmpRoot::Auto).unwrap();
        let recorded_id = dir2.id;
        let path2 = dir2.path.clone();
        let sibling = path2.with_extension("replacement");
        fs::create_dir(&sibling).unwrap();
        fs::write(sibling.join("sentinel.txt"), b"keep").unwrap();
        fs::remove_dir(&path2).unwrap();
        fs::rename(&sibling, &path2).unwrap();
        let sentinel = path2.join("sentinel.txt");

        let err = remove_run_tmp_dir(&UnixSafeFs, &path2, recorded_id).unwrap_err();
        assert!(
            sentinel.exists(),
            "replacement directory was modified despite mismatch: {err}"
        );
        let _ = fs::remove_dir_all(&path2);
    }

    #[test]
    fn configured_tmp_root_too_long_is_config_error() {
        let base = TempDir::new().unwrap();
        let long_root = base
            .path()
            .join("very-long-tmp-root-name-exceeding-socket-headroom-60");
        fs::create_dir_all(&long_root).unwrap();
        let err = validate_configured_tmp_root(&TmpRoot::Path(long_root)).unwrap_err();
        assert!(matches!(err, TmpDirError::Config(_)));
    }

    #[test]
    fn unwritable_tmp_root_returns_io_error_with_path() {
        // Keep path short enough for macOS `/private/tmp/rlXXXXXX` socket headroom (>= 60 bytes).
        let dir = tempfile::Builder::new()
            .prefix("rl")
            .tempdir_in("/tmp")
            .unwrap();
        let resolved = fs::canonicalize(dir.path()).unwrap();
        fs::set_permissions(&resolved, fs::Permissions::from_mode(0o555)).unwrap();

        let result = create_run_tmp_dir(&TmpRoot::Path(resolved.clone()));

        // Restore permissions before assertions so TempDir cleanup always succeeds.
        let _ = fs::set_permissions(&resolved, fs::Permissions::from_mode(0o755));

        let err = result.unwrap_err();
        match &err {
            TmpDirError::Io { path, source } => {
                assert_eq!(path, &resolved);
                assert!(is_write_blocked_error(source), "unexpected err: {source}");
            }
            TmpDirError::Config(msg) => panic!("expected TmpDirError::Io, got Config({msg})"),
        }
        let rendered = err.to_string();
        assert!(
            rendered.contains(&resolved.display().to_string()),
            "Display should include blocked path: {rendered}"
        );
    }
}
