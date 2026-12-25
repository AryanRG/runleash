//! Non-blocking `flock` lock wrappers and filesystem lockability checks
//! (sections 3.3.3 and 3.7.3).
//!
//! Every descriptor opened here sets `O_CLOEXEC` so workloads never inherit a
//! slot, ticket, admission, or run lock. Dropping [`FileLock`] closes the
//! descriptor without calling `LOCK_UN`, so a duplicated descriptor held by a
//! guardian process keeps the lock alive until both processes close it.

use std::ffi::OsString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use runleash_core::traits::{FileId, FileKind};
use rustix::fs::{self as rfs, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::unix::safe_fs::{mode_from_u32, stat_id, stat_kind, stat_mode};

/// Degraded tag emitted when the state directory resides on a known network filesystem.
pub const NETWORK_FS_DEGRADED: &str = "state_dir_network_fs";

/// Degraded tag emitted when the state directory filesystem does not support `flock`.
pub const FLOCK_UNSUPPORTED_DEGRADED: &str = "flock_unsupported";

/// Maximum retries when a lock file's inode changes concurrently between `open` and `flock`.
const MAX_INODE_VERIFY_RETRIES: usize = 16;

/// Maximum retries when picking a unique sibling temp filename for atomic locked creation.
const MAX_ATOMIC_CREATE_RETRIES: usize = 16;

/// Private directory mode enforced on state directories (`0o700`).
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Private file mode used when creating lock files (`0o600`).
const LOCK_FILE_MODE: u32 = 0o600;

/// Known Linux `statfs.f_type` magic values for network filesystems (`<linux/magic.h>`).
const LINUX_NFS_SUPER_MAGIC: u64 = 0x6969;
const LINUX_SMB_SUPER_MAGIC: u64 = 0x517B;
const LINUX_SMB2_SUPER_MAGIC: u64 = 0xFE53_4D42;
const LINUX_CIFS_SUPER_MAGIC: u64 = 0xFF53_4D42;
const LINUX_AFS_SUPER_MAGIC: u64 = 0x5346_414F;
const LINUX_CEPH_SUPER_MAGIC: u64 = 0x00C3_6400;
const LINUX_CODA_SUPER_MAGIC: u64 = 0x7375_7245;
const LINUX_NCP_SUPER_MAGIC: u64 = 0x564C;
#[cfg(target_os = "linux")]
const LINUX_FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

/// Known Linux FUSE filesystem types that back remote/network mounts.
const LINUX_NETWORK_FUSE_TYPES: &[&str] = &[
    "fuse.sshfs",
    "fuse.rclone",
    "fuse.s3fs",
    "fuse.gcsfuse",
    "fuse.glusterfs",
    "fuse.smbnetfs",
    "fuse.curlftpfs",
    "fuse.gvfsd-fuse",
    "sshfs",
];

/// Information about a detected network filesystem on the state directory path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NetworkFsInfo {
    pub fs_type: String,
}

/// Returns the current effective user ID.
#[must_use]
pub fn current_euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Advisory file lock backed by `flock(2)` with `O_CLOEXEC`.
///
/// The lock is released only when the last open file description referencing it
/// closes. Dropping `FileLock` closes its descriptor and never calls `LOCK_UN`.
#[derive(Debug)]
pub struct FileLock {
    fd: OwnedFd,
}

impl AsFd for FileLock {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl FileLock {
    /// Attempts to acquire a non-blocking exclusive `flock` on `path`, creating
    /// the lock file with mode `0o600` if it does not exist.
    ///
    /// Verifies that `fstat(fd)` matches `lstat(path)` after acquiring the lock,
    /// retrying if an external cleaner unlinked or replaced the path concurrently.
    /// Returns `Ok(None)` if another open file description currently holds a lock.
    pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<Self>> {
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = mode_from_u32(LOCK_FILE_MODE);

        for _ in 0..MAX_INODE_VERIFY_RETRIES {
            let fd = rfs::open(path, flags, mode).map_err(io::Error::from)?;
            if !try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockExclusive, path)? {
                return Ok(None);
            }
            let fd_st = rfs::fstat(&fd).map_err(io::Error::from)?;
            match rfs::lstat(path) {
                Ok(path_st) if stat_id(&fd_st) == stat_id(&path_st) => {
                    return Ok(Some(Self { fd }));
                }
                Ok(_) | Err(Errno::NOENT) => {
                    // File was replaced or unlinked between open and flock; retry.
                    continue;
                }
                Err(err) => return Err(io::Error::from(err)),
            }
        }

        Err(io::Error::other(format!(
            "lock file `{}` kept changing during acquisition",
            path.display()
        )))
    }

    /// Attempts to acquire a non-blocking exclusive `flock` on an already-existing
    /// file at `path` without creating it.
    ///
    /// Returns `Err(NotFound)` if `path` does not exist or was unlinked before the
    /// lock was verified. Returns `Ok(None)` if another holder currently holds the lock.
    pub fn try_lock_exclusive_existing(path: &Path) -> io::Result<Option<Self>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        for _ in 0..MAX_INODE_VERIFY_RETRIES {
            let fd = rfs::open(path, flags, Mode::empty()).map_err(io::Error::from)?;
            if !try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockExclusive, path)? {
                return Ok(None);
            }
            let fd_st = rfs::fstat(&fd).map_err(io::Error::from)?;
            match rfs::lstat(path) {
                Ok(path_st) if stat_id(&fd_st) == stat_id(&path_st) => {
                    return Ok(Some(Self { fd }));
                }
                Ok(_) => continue,
                Err(Errno::NOENT) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "lock file `{}` disappeared before verification",
                            path.display()
                        ),
                    ));
                }
                Err(err) => return Err(io::Error::from(err)),
            }
        }

        Err(io::Error::other(format!(
            "existing lock file `{}` kept changing during acquisition",
            path.display()
        )))
    }

    /// Creates `path` exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`,
    /// mode `0o600`) and immediately acquires an exclusive non-blocking `flock`.
    ///
    /// If locking fails, the newly created file is removed best-effort before
    /// returning the error.
    pub fn try_lock_exclusive_create_new(path: &Path) -> io::Result<Self> {
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = mode_from_u32(LOCK_FILE_MODE);
        let fd = rfs::open(path, flags, mode).map_err(io::Error::from)?;
        match try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockExclusive, path) {
            Ok(true) => Ok(Self { fd }),
            Ok(false) => {
                let _ = std::fs::remove_file(path);
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "newly created lock file `{}` was unexpectedly contended",
                        path.display()
                    ),
                ))
            }
            Err(err) => {
                let _ = std::fs::remove_file(path);
                Err(err)
            }
        }
    }

    /// Atomically publishes a newly created, exclusively locked, and `fsync`ed file
    /// at `target` containing `bytes`.
    ///
    /// Creates a unique sibling temporary file `.tmp.<stem>.<rand>` with
    /// `O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` (mode `0o600`), acquires
    /// `LOCK_EX | LOCK_NB` on its descriptor, writes and `fsync`s `bytes`, and then
    /// renames it to `target` (preserving the `flock` on the inode). No observer can
    /// contend with creation or read an empty file.
    pub fn create_locked_atomic(target: &Path, bytes: &[u8]) -> io::Result<Self> {
        let parent = target.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("lock target `{}` has no parent directory", target.display()),
            )
        })?;
        let stem = target
            .file_stem()
            .map(|n| n.to_string_lossy())
            .unwrap_or_else(|| "lock".into());

        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mode = mode_from_u32(LOCK_FILE_MODE);

        let mut tmp_path = None;
        let mut fd = None;
        for _ in 0..MAX_ATOMIC_CREATE_RETRIES {
            let suffix = random_hex_suffix()?;
            let candidate = parent.join(format!(".tmp.{stem}.{suffix}"));
            match rfs::open(&candidate, flags, mode) {
                Ok(opened) => {
                    tmp_path = Some(candidate);
                    fd = Some(opened);
                    break;
                }
                Err(Errno::EXIST) => continue,
                Err(err) => return Err(io::Error::from(err)),
            }
        }

        let (Some(tmp_path), Some(fd)) = (tmp_path, fd) else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "failed to create unique temp lock file for `{}`",
                    target.display()
                ),
            ));
        };

        match try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockExclusive, target) {
            Ok(true) => {}
            Ok(false) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "newly created temp lock file `{}` was unexpectedly contended",
                        tmp_path.display()
                    ),
                ));
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        }

        let lock = Self { fd };
        if let Err(err) = lock.write_all_and_sync(bytes) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = std::fs::rename(&tmp_path, target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(lock)
    }

    /// Attempts to acquire a non-blocking shared `flock` on an existing file at
    /// `path`, opening it read-only (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`).
    ///
    /// Never creates files. Returns `Err(NotFound)` if `path` does not exist, and
    /// `Ok(None)` if another open file description holds an exclusive lock.
    pub fn try_lock_shared(path: &Path) -> io::Result<Option<Self>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

        for _ in 0..MAX_INODE_VERIFY_RETRIES {
            let fd = rfs::open(path, flags, Mode::empty()).map_err(io::Error::from)?;
            if !try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockShared, path)? {
                return Ok(None);
            }
            let fd_st = rfs::fstat(&fd).map_err(io::Error::from)?;
            match rfs::lstat(path) {
                Ok(path_st) if stat_id(&fd_st) == stat_id(&path_st) => {
                    return Ok(Some(Self { fd }));
                }
                Ok(_) => continue,
                Err(Errno::NOENT) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!(
                            "lock file `{}` disappeared before verification",
                            path.display()
                        ),
                    ));
                }
                Err(err) => return Err(io::Error::from(err)),
            }
        }

        Err(io::Error::other(format!(
            "lock file `{}` kept changing during shared lock acquisition",
            path.display()
        )))
    }

    /// Writes `bytes` to the locked descriptor and flushes it to storage with `fsync`.
    ///
    /// Intended for writing newly created ticket files while holding their exclusive lock.
    pub fn write_all_and_sync(&self, bytes: &[u8]) -> io::Result<()> {
        let mut written = 0usize;
        while written < bytes.len() {
            match rustix::io::write(self.fd.as_fd(), &bytes[written..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short write to locked file",
                    ));
                }
                Ok(n) => written += n,
                Err(Errno::INTR) => continue,
                Err(err) => return Err(io::Error::from(err)),
            }
        }
        loop {
            match rfs::fsync(self.fd.as_fd()) {
                Ok(()) => return Ok(()),
                Err(Errno::INTR) => continue,
                Err(err) => return Err(io::Error::from(err)),
            }
        }
    }

    /// Returns the device and inode identity of the locked descriptor.
    pub fn file_id(&self) -> io::Result<FileId> {
        let st = rfs::fstat(&self.fd).map_err(io::Error::from)?;
        Ok(stat_id(&st))
    }

    /// Consumes the lock and returns its underlying `O_CLOEXEC` file descriptor
    /// without releasing the lock.
    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }
}

/// Opens an existing directory without following symlinks (`O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC`), verifies via `fstat` that it is a real directory owned
/// by `expected_uid`, and sets mode `0o700` via `fchmod` if `(st_mode & 0o7777) != 0o700`.
///
/// Trailing slashes on `dir` (except `"/"`) are stripped first so a trailing slash
/// cannot bypass `O_NOFOLLOW` on symlinked paths.
pub fn verify_and_chmod_private_dir(dir: &Path, expected_uid: u32) -> io::Result<()> {
    let clean = strip_trailing_slashes_path(dir);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rfs::open(clean.as_path(), flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "state path `{}` exists and is not a directory",
                    clean.display()
                ),
            ));
        }
        Err(err) => return Err(io::Error::from(err)),
    };

    let st = rfs::fstat(&fd).map_err(io::Error::from)?;
    if stat_kind(&st) != FileKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "state path `{}` exists and is not a directory",
                clean.display()
            ),
        ));
    }
    if st.st_uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "state directory `{}` is owned by uid {}, expected {}",
                clean.display(),
                st.st_uid,
                expected_uid
            ),
        ));
    }
    if (stat_mode(&st) & 0o7777) != PRIVATE_DIR_MODE {
        rfs::fchmod(&fd, mode_from_u32(PRIVATE_DIR_MODE)).map_err(io::Error::from)?;
    }
    Ok(())
}

/// Ensures a private regular file (`0o600`) exists at `path` without following
/// symlinks and with `O_CLOEXEC` set.
///
/// Verifies via `fstat` that the descriptor refers to a regular file owned by
/// `expected_uid` and tightens its mode via `fchmod` if `(st_mode & 0o7777) != 0o600`.
pub fn ensure_private_file(path: &Path, expected_uid: u32) -> io::Result<()> {
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = mode_from_u32(LOCK_FILE_MODE);
    let fd = match rfs::open(path, flags, mode) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("state file `{}` is a symlink", path.display()),
            ));
        }
        Err(err) => return Err(io::Error::from(err)),
    };

    let st = rfs::fstat(&fd).map_err(io::Error::from)?;
    if stat_kind(&st) != FileKind::Regular {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("state file `{}` is not a regular file", path.display()),
        ));
    }
    if st.st_uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "state file `{}` is owned by uid {}, expected {}",
                path.display(),
                st.st_uid,
                expected_uid
            ),
        ));
    }
    if (stat_mode(&st) & 0o7777) != LOCK_FILE_MODE {
        rfs::fchmod(&fd, mode).map_err(io::Error::from)?;
    }
    Ok(())
}

/// Opens `path` read-only with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY`,
/// verifies via `fstat` that the descriptor refers to a regular file, and returns it
/// as a [`File`].
///
/// Rejects symlinks, directories, FIFOs, devices, and sockets with `InvalidData`
/// without blocking on FIFOs.
pub fn open_regular_readonly(path: &Path) -> io::Result<File> {
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let fd = match rfs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::LOOP) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("`{}` is a symlink, not a regular file", path.display()),
            ));
        }
        Err(err) => return Err(io::Error::from(err)),
    };
    let st = rfs::fstat(&fd).map_err(io::Error::from)?;
    if stat_kind(&st) != FileKind::Regular {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    Ok(File::from(fd))
}

fn strip_trailing_slashes_path(path: &Path) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    if end == bytes.len() {
        path.to_path_buf()
    } else {
        PathBuf::from(OsString::from_vec(bytes[..end].to_vec()))
    }
}

fn random_hex_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| io::Error::other(format!("getrandom failed: {err}")))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Probes whether another open file description currently holds an exclusive
/// `flock` on `path` without creating the file.
///
/// Opens `path` read-only with `O_CLOEXEC | O_NOFOLLOW` and tries `LOCK_SH | LOCK_NB`.
/// Returns `Ok(false)` when `path` does not exist or is unlocked, and `Ok(true)` when
/// an exclusive lock is held.
pub fn is_locked_by_other(path: &Path) -> io::Result<bool> {
    match FileLock::try_lock_shared(path) {
        Ok(Some(_lock)) => Ok(false),
        Ok(None) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Returns `true` if `err` carries an OS errno indicating that `flock(2)` is not
/// supported on the target filesystem (`EOPNOTSUPP`, `ENOTSUP`, `ENOSYS`, or `ENOLCK`).
#[must_use]
pub fn is_flock_unsupported_errno(err: &io::Error) -> bool {
    let Some(errno) = Errno::from_io_error(err) else {
        return false;
    };
    is_unsupported_flock_errno(errno)
}

/// Returns `true` if `err` indicates that `flock(2)` is unsupported.
#[must_use]
pub fn is_flock_unsupported(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::Unsupported || is_flock_unsupported_errno(err)
}

/// Wraps an unsupported-`flock` error with an actionable message naming `RUNLEASH_STATE_DIR`
/// (section 3.7.3).
///
/// If `err` is already a formatted `Unsupported` error (no raw OS errno), passes it
/// through without double-wrapping.
#[must_use]
pub fn format_flock_unsupported(path: &Path, err: &io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::Unsupported && err.raw_os_error().is_none() {
        return io::Error::new(io::ErrorKind::Unsupported, err.to_string());
    }
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "filesystem at `{}` does not support flock ({err}); set RUNLEASH_STATE_DIR to a directory on a local filesystem",
            path.display()
        ),
    )
}

/// Probes read-only whether the filesystem hosting `path` supports `flock(2)`.
///
/// `path` may be an existing directory or file. On `EOPNOTSUPP`, `ENOTSUP`,
/// `ENOSYS`, or `ENOLCK`, returns an `Unsupported` error naming `RUNLEASH_STATE_DIR`.
pub fn probe_flock_support(path: &Path) -> io::Result<()> {
    let fd = rfs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty())
        .map_err(io::Error::from)?;
    let _ = try_flock_nonblocking(&fd, FlockOperation::NonBlockingLockShared, path)?;
    Ok(())
}

/// Checks whether `path` resides on a known network filesystem (NFS, SMB/CIFS,
/// AFP, WebDAV, FUSE-sshfs, etc.) using `statfs(2)` (section 3.7.3).
pub fn detect_network_fs(path: &Path) -> io::Result<Option<NetworkFsInfo>> {
    let stat = rfs::statfs(path).map_err(io::Error::from)?;
    detect_network_fs_from_stat(path, &stat)
}

/// Formats the user-facing warning emitted when the state directory is on a
/// known network filesystem.
#[must_use]
pub fn network_fs_warning(path: &Path, info: &NetworkFsInfo) -> String {
    format!(
        "state directory `{}` is on a network filesystem ({}); advisory file locks may be unreliable; set RUNLEASH_STATE_DIR to a local directory",
        path.display(),
        info.fs_type
    )
}

/// Classifies a Linux `statfs.f_type` magic number into a known network
/// filesystem name, or `None` for local or non-network filesystems.
#[must_use]
pub fn classify_linux_fs_magic(f_type: u64) -> Option<&'static str> {
    match f_type {
        LINUX_NFS_SUPER_MAGIC => Some("nfs"),
        LINUX_SMB_SUPER_MAGIC => Some("smb"),
        LINUX_SMB2_SUPER_MAGIC => Some("smb2"),
        LINUX_CIFS_SUPER_MAGIC => Some("cifs"),
        LINUX_AFS_SUPER_MAGIC => Some("afs"),
        LINUX_CEPH_SUPER_MAGIC => Some("ceph"),
        LINUX_CODA_SUPER_MAGIC => Some("coda"),
        LINUX_NCP_SUPER_MAGIC => Some("ncpfs"),
        _ => None,
    }
}

/// Inspects Linux `/proc/self/mountinfo` text to identify whether the mount point
/// hosting `path` is a known network FUSE filesystem (such as `fuse.sshfs`).
#[must_use]
pub fn classify_linux_mountinfo_fs(path: &Path, mountinfo: &str) -> Option<String> {
    let mut best_len = 0usize;
    let mut best_fstype: Option<String> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(raw_mount_point) = left.split(' ').nth(4) else {
            continue;
        };
        let mount_point = decode_mountinfo_field(raw_mount_point);
        if !path.starts_with(&mount_point) {
            continue;
        }
        let Some(fstype) = right.split(' ').next() else {
            continue;
        };
        let mount_len = mount_point.as_os_str().len();
        if mount_len >= best_len {
            best_len = mount_len;
            best_fstype = Some(fstype.to_owned());
        }
    }

    let fstype = best_fstype?;
    let lower = fstype.to_ascii_lowercase();
    if LINUX_NETWORK_FUSE_TYPES.contains(&lower.as_str())
        || matches!(lower.as_str(), "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs")
    {
        Some(fstype)
    } else {
        None
    }
}

/// Classifies a macOS `statfs.f_fstypename` (and optional `f_mntfromname`) into
/// a known network filesystem name, or `None` for local filesystems.
#[must_use]
pub fn classify_macos_fstype(fstype: &str, mntfrom: Option<&str>) -> Option<&'static str> {
    let lower = fstype.trim().to_ascii_lowercase();
    match lower.as_str() {
        "nfs" | "nfs4" => Some("nfs"),
        "smbfs" | "smb" => Some("smbfs"),
        "cifs" => Some("cifs"),
        "afpfs" => Some("afpfs"),
        "webdav" => Some("webdav"),
        "ftp" => Some("ftp"),
        "sshfs" | "fuse.sshfs" | "macfuse_sshfs" | "osxfuse_sshfs" => Some("sshfs"),
        other if other.contains("fuse") => {
            if let Some(from) = mntfrom {
                let from_lower = from.to_ascii_lowercase();
                if from_lower.contains("sshfs") {
                    return Some("sshfs");
                }
                if from_lower.contains("smb://") || from_lower.contains("cifs://") {
                    return Some("smbfs");
                }
                if from_lower.contains("nfs://") {
                    return Some("nfs");
                }
            }
            None
        }
        _ => None,
    }
}

fn is_unsupported_flock_errno(errno: Errno) -> bool {
    // Compare sequentially rather than in a `match` arm because `OPNOTSUPP` and
    // `NOTSUP` share the same numeric value on Linux while differing on macOS.
    errno == Errno::OPNOTSUPP
        || errno == Errno::NOTSUP
        || errno == Errno::NOSYS
        || errno == Errno::NOLCK
}

/// Issues `flock(2)` retrying `EINTR`. Returns `Ok(true)` if acquired, `Ok(false)`
/// on `EWOULDBLOCK`/`EAGAIN`, and maps unsupported errnos to an error naming
/// `RUNLEASH_STATE_DIR`.
fn try_flock_nonblocking(fd: &OwnedFd, op: FlockOperation, path: &Path) -> io::Result<bool> {
    loop {
        match rfs::flock(fd.as_fd(), op) {
            Ok(()) => return Ok(true),
            Err(Errno::INTR) => continue,
            Err(errno) if errno == Errno::WOULDBLOCK || errno == Errno::AGAIN => {
                return Ok(false);
            }
            Err(errno) if is_unsupported_flock_errno(errno) => {
                let raw = io::Error::from(errno);
                return Err(format_flock_unsupported(path, &raw));
            }
            Err(errno) => return Err(io::Error::from(errno)),
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
fn detect_network_fs_from_stat(
    path: &Path,
    stat: &rfs::StatFs,
) -> io::Result<Option<NetworkFsInfo>> {
    let f_type = stat.f_type as u64;
    if let Some(name) = classify_linux_fs_magic(f_type) {
        return Ok(Some(NetworkFsInfo {
            fs_type: name.to_owned(),
        }));
    }
    if f_type == LINUX_FUSE_SUPER_MAGIC {
        let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
            if let Some(fs_type) = classify_linux_mountinfo_fs(&resolved, &mountinfo) {
                return Ok(Some(NetworkFsInfo { fs_type }));
            }
        }
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
#[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
fn c_char_array_to_string(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(target_os = "macos")]
fn detect_network_fs_from_stat(
    _path: &Path,
    stat: &rfs::StatFs,
) -> io::Result<Option<NetworkFsInfo>> {
    let fstype = c_char_array_to_string(&stat.f_fstypename);
    let mntfrom = c_char_array_to_string(&stat.f_mntfromname);
    Ok(
        classify_macos_fstype(&fstype, Some(&mntfrom)).map(|name| NetworkFsInfo {
            fs_type: name.to_owned(),
        }),
    )
}

fn decode_mountinfo_field(field: &str) -> std::path::PathBuf {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if let (b'\\', Some(digits)) = (bytes[i], bytes.get(i + 1..i + 4)) {
            if digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                let value = digits
                    .iter()
                    .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
                if let Ok(byte) = u8::try_from(value) {
                    out.push(byte);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    std::path::PathBuf::from(OsString::from_vec(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use rustix::io::FdFlags;

    /// Polls until `path` is no longer locked (handling the brief `fork..execve`
    /// window when sibling unit tests spawn child processes while `O_CLOEXEC`
    /// lock descriptors are open).
    fn wait_until_unlocked(path: &Path) {
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            if !is_locked_by_other(path).unwrap() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "lock on `{}` was still held after drop",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait_until_exclusive_lockable(path: &Path) {
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            if FileLock::try_lock_exclusive(path).unwrap().is_some() {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "exclusive lock on `{}` remained blocked after shared locks dropped",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let mut rand = [0u8; 8];
        getrandom::fill(&mut rand).unwrap();
        let hex = format!("{:016x}", u64::from_le_bytes(rand));
        let dir = std::env::temp_dir().join(format!(
            "runleash-flock-{label}-{}-{hex}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn exclusive_and_shared_locks_and_cloexec() {
        let dir = temp_dir("excl");
        let path = dir.join("slot-0.lock");

        assert!(!is_locked_by_other(&path).unwrap());

        let lock = FileLock::try_lock_exclusive(&path)
            .unwrap()
            .expect("initial exclusive lock should succeed");

        // Descriptor must have O_CLOEXEC set so workloads never inherit locks.
        let fd_flags = rustix::io::fcntl_getfd(lock.as_fd()).unwrap();
        assert!(fd_flags.contains(FdFlags::CLOEXEC));

        // File mode must be private (0o600).
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Second exclusive or shared lock fails non-blockingly, and probe sees it held.
        assert!(FileLock::try_lock_exclusive(&path).unwrap().is_none());
        assert!(FileLock::try_lock_shared(&path).unwrap().is_none());
        assert!(is_locked_by_other(&path).unwrap());

        drop(lock);

        // Lock released on drop without calling LOCK_UN.
        wait_until_unlocked(&path);

        // Multiple shared locks can coexist while blocking an exclusive lock.
        let s1 = FileLock::try_lock_shared(&path)
            .unwrap()
            .expect("first shared lock");
        let s2 = FileLock::try_lock_shared(&path)
            .unwrap()
            .expect("second shared lock");
        assert!(FileLock::try_lock_exclusive(&path).unwrap().is_none());
        drop(s1);
        assert!(FileLock::try_lock_exclusive(&path).unwrap().is_none());
        drop(s2);
        wait_until_exclusive_lockable(&path);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn shared_and_existing_locks_never_create_missing_files() {
        let dir = temp_dir("nocreate");
        let missing = dir.join("missing.lock");

        let shared_err = FileLock::try_lock_shared(&missing).unwrap_err();
        assert_eq!(shared_err.kind(), io::ErrorKind::NotFound);

        let excl_existing_err = FileLock::try_lock_exclusive_existing(&missing).unwrap_err();
        assert_eq!(excl_existing_err.kind(), io::ErrorKind::NotFound);

        assert!(!is_locked_by_other(&missing).unwrap());
        assert!(!missing.exists());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_new_fails_if_exists_and_writes_payload() {
        let dir = temp_dir("create-new");
        let ticket = dir.join("00000000000000000001.json");

        let lock = FileLock::try_lock_exclusive_create_new(&ticket).unwrap();
        lock.write_all_and_sync(b"{\"ticket\":1}\n").unwrap();
        assert!(is_locked_by_other(&ticket).unwrap());

        let dup_err = FileLock::try_lock_exclusive_create_new(&ticket).unwrap_err();
        assert_eq!(dup_err.kind(), io::ErrorKind::AlreadyExists);

        let content = fs::read_to_string(&ticket).unwrap();
        assert_eq!(content, "{\"ticket\":1}\n");

        drop(lock);
        wait_until_unlocked(&ticket);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn probe_flock_and_network_fs_classifiers() {
        let dir = temp_dir("probe");
        probe_flock_support(&dir).expect("temp dir should support flock");

        // Unsupported errno detection & message naming RUNLEASH_STATE_DIR.
        let eop = io::Error::from_raw_os_error(libc::EOPNOTSUPP);
        assert!(is_flock_unsupported_errno(&eop));
        assert!(is_flock_unsupported(&eop));
        let formatted = format_flock_unsupported(&dir, &eop);
        assert_eq!(formatted.kind(), io::ErrorKind::Unsupported);
        assert!(formatted.to_string().contains("RUNLEASH_STATE_DIR"));

        let enosys = io::Error::from_raw_os_error(libc::ENOSYS);
        assert!(is_flock_unsupported_errno(&enosys));
        let enolck = io::Error::from_raw_os_error(libc::ENOLCK);
        assert!(is_flock_unsupported_errno(&enolck));
        let eacces = io::Error::from_raw_os_error(libc::EACCES);
        assert!(!is_flock_unsupported_errno(&eacces));

        // Linux statfs magic classifier.
        assert_eq!(classify_linux_fs_magic(LINUX_NFS_SUPER_MAGIC), Some("nfs"));
        assert_eq!(classify_linux_fs_magic(LINUX_SMB_SUPER_MAGIC), Some("smb"));
        assert_eq!(
            classify_linux_fs_magic(LINUX_SMB2_SUPER_MAGIC),
            Some("smb2")
        );
        assert_eq!(
            classify_linux_fs_magic(LINUX_CIFS_SUPER_MAGIC),
            Some("cifs")
        );
        assert_eq!(classify_linux_fs_magic(0xEF53), None); // ext4

        // Linux mountinfo FUSE classifier distinguishes sshfs from local fuse-overlayfs.
        let mountinfo = "\
22 1 0:21 / / rw - ext4 /dev/sda1 rw
55 22 0:42 / /mnt/remote\\040dir rw - fuse.sshfs user@host:/data rw
56 22 0:43 / /var/lib/containers rw - fuse.fuse-overlayfs overlay rw
";
        assert_eq!(
            classify_linux_mountinfo_fs(Path::new("/mnt/remote dir/state"), mountinfo).as_deref(),
            Some("fuse.sshfs")
        );
        assert_eq!(
            classify_linux_mountinfo_fs(Path::new("/var/lib/containers/state"), mountinfo),
            None
        );

        // macOS statfs fstypename classifier.
        assert_eq!(classify_macos_fstype("nfs", None), Some("nfs"));
        assert_eq!(classify_macos_fstype("smbfs", None), Some("smbfs"));
        assert_eq!(classify_macos_fstype("cifs", None), Some("cifs"));
        assert_eq!(classify_macos_fstype("afpfs", None), Some("afpfs"));
        assert_eq!(
            classify_macos_fstype("macfuse", Some("user@host:/mnt (sshfs)")),
            Some("sshfs")
        );
        assert_eq!(classify_macos_fstype("apfs", None), None);
        assert_eq!(classify_macos_fstype("macfuse", Some("local-fuse")), None);

        // Local temp dir should not report a network filesystem.
        let net = detect_network_fs(&dir).unwrap();
        assert!(net.is_none(), "unexpected network fs on temp dir: {net:?}");

        // Formatting an already-formatted Unsupported error does not double-wrap.
        let formatted_once = format_flock_unsupported(&dir, &eop);
        let formatted_twice = format_flock_unsupported(&dir, &formatted_once);
        assert_eq!(formatted_twice.kind(), io::ErrorKind::Unsupported);
        assert_eq!(formatted_twice.to_string(), formatted_once.to_string());
        assert_eq!(
            formatted_twice
                .to_string()
                .matches("does not support flock")
                .count(),
            1
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn create_locked_atomic_publishes_locked_populated_file_with_cloexec() {
        let dir = temp_dir("atomic-lock");
        let target = dir.join("00000000000000000007.json");
        let payload = b"{\"ticket\":7,\"run_id\":\"r7\"}\n";

        let lock = FileLock::create_locked_atomic(&target, payload).unwrap();

        let fd_flags = rustix::io::fcntl_getfd(lock.as_fd()).unwrap();
        assert!(fd_flags.contains(FdFlags::CLOEXEC));

        let meta = fs::symlink_metadata(&target).unwrap();
        assert!(meta.file_type().is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(is_locked_by_other(&target).unwrap());
        assert_eq!(fs::read(&target).unwrap(), payload);

        // No leftover sibling .tmp.* files.
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "00000000000000000007.json");

        drop(lock);
        wait_until_unlocked(&target);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn verify_and_chmod_private_dir_tightens_mode_and_rejects_trailing_slash_symlink() {
        let dir = temp_dir("priv-dir");
        let euid = current_euid();

        let real_dir = dir.join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();

        verify_and_chmod_private_dir(&real_dir, euid).unwrap();
        let mode = fs::symlink_metadata(&real_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o700);

        // Symlink and symlink with trailing slash(es) must both fail closed.
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();
        for candidate in [
            link.clone(),
            PathBuf::from(format!("{}/", link.display())),
            PathBuf::from(format!("{}///", link.display())),
        ] {
            let err = verify_and_chmod_private_dir(&candidate, euid).unwrap_err();
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "expected InvalidInput for {}, got {err:?}",
                candidate.display()
            );
        }

        // Regular file must be rejected as non-directory.
        let file = dir.join("not-a-dir");
        fs::write(&file, b"x").unwrap();
        let err = verify_and_chmod_private_dir(&file, euid).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        // Private file helper creates 0o600, tightens 0o644, and rejects symlinks.
        let priv_file = dir.join("admission.lock");
        ensure_private_file(&priv_file, euid).unwrap();
        fs::set_permissions(&priv_file, fs::Permissions::from_mode(0o644)).unwrap();
        ensure_private_file(&priv_file, euid).unwrap();
        let fmode = fs::symlink_metadata(&priv_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(fmode, 0o600);

        let file_link = dir.join("file-link");
        std::os::unix::fs::symlink(&priv_file, &file_link).unwrap();
        let link_err = ensure_private_file(&file_link, euid).unwrap_err();
        assert_eq!(link_err.kind(), io::ErrorKind::InvalidInput);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn open_regular_readonly_rejects_symlinks_dirs_and_fifos() {
        use std::io::Read;

        let dir = temp_dir("open-reg");
        let reg = dir.join("data.json");
        fs::write(&reg, b"{\"ok\":true}\n").unwrap();

        let mut f = open_regular_readonly(&reg).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "{\"ok\":true}\n");

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        let link_err = open_regular_readonly(&link).unwrap_err();
        assert_eq!(link_err.kind(), io::ErrorKind::InvalidData);

        let subdir = dir.join("subdir");
        fs::create_dir(&subdir).unwrap();
        let dir_err = open_regular_readonly(&subdir).unwrap_err();
        assert_eq!(dir_err.kind(), io::ErrorKind::InvalidData);

        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo should succeed");
        let fifo_err = open_regular_readonly(&fifo).unwrap_err();
        assert_eq!(fifo_err.kind(), io::ErrorKind::InvalidData);

        fs::remove_dir_all(&dir).unwrap();
    }
}
