//! Descriptor-relative `SafeFs` implementation (section 4.7).
//!
//! Every operation below the root works relative to an open directory descriptor and
//! never follows a symlink. Platform pieces (exclusive rename, mount IDs, permission
//! repair, descriptor paths and mount tables) live in `linux::fs` and `macos::fs`.
//!
//! Refusals carry a [`Refusal`] inside the returned `io::Error`, so callers can map
//! them to a reason code with [`refusal_reason`].

use core::fmt;
use core::ops::ControlFlow;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use runleash_core::paths::{PathMatchOptions, path_components_inside};
use runleash_core::reason::PruneReason;
use runleash_core::traits::{EntryStat, FileId, FileKind, ReadError, ResolvedPath, SafeFs};

#[cfg(target_os = "linux")]
use crate::linux::fs as platform;
#[cfg(target_os = "macos")]
use crate::macos::fs as platform;

/// Flags for every directory opened below a root.
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Flags for capped reads of regular files (section 4.7).
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY);

/// Maximum number of directory descriptors `remove_tree` keeps open at once.
const MAX_OPEN_DIRS: usize = 32;

/// Open directory descriptor managed by `UnixSafeFs`. Close-on-exec is always set.
#[derive(Debug)]
pub struct UnixDir {
    fd: OwnedFd,
}

impl UnixDir {
    /// Wraps an owned directory descriptor. The caller guarantees it refers to a directory.
    #[must_use]
    pub fn from_owned_fd(fd: OwnedFd) -> Self {
        Self { fd }
    }
}

impl AsFd for UnixDir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// Unix implementation of `SafeFs` using `openat` and `O_NOFOLLOW`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixSafeFs;

/// A safety check failed. The operation refused and changed nothing further.
#[derive(Debug)]
pub struct Refusal {
    pub reason: PruneReason,
    pub detail: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.reason, self.detail)
    }
}

impl std::error::Error for Refusal {}

/// Returns the reason code if `err` is a refusal produced by this module.
#[must_use]
pub fn refusal_reason(err: &io::Error) -> Option<PruneReason> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<Refusal>())
        .map(|r| r.reason)
}

pub(crate) fn refuse(reason: PruneReason, detail: impl Into<String>) -> io::Error {
    io::Error::other(Refusal {
        reason,
        detail: detail.into(),
    })
}

fn errno_ctx(err: Errno, what: &str, name: &OsStr) -> io::Error {
    let base = io::Error::from(err);
    io::Error::new(
        base.kind(),
        format!("{what} {:?}: {base}", name.to_string_lossy()),
    )
}

/// Validates one entry name: not empty, not `.` or `..`, no `/` and no NUL byte.
pub(crate) fn check_name(name: &OsStr) -> io::Result<()> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') || b.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid entry name {:?}", name.to_string_lossy()),
        ));
    }
    Ok(())
}

/// Device number of a `stat` result, widened the same way on every platform.
#[cfg(target_os = "macos")]
#[allow(clippy::cast_sign_loss)]
pub(crate) fn stat_dev(st: &rfs::Stat) -> u64 {
    // `dev_t` is `i32` on macOS. Widen through `u32` so it matches `vst_dev` from libproc.
    u64::from(st.st_dev as u32)
}

/// Device number of a `stat` result, widened the same way on every platform.
#[cfg(not(target_os = "macos"))]
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
pub(crate) fn stat_dev(st: &rfs::Stat) -> u64 {
    st.st_dev as u64
}

/// `FileId` of a `stat` result.
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
pub(crate) fn stat_id(st: &rfs::Stat) -> FileId {
    FileId {
        device: stat_dev(st),
        inode: st.st_ino as u64,
    }
}

/// Permission bits and type of a `stat` result as `u32`.
#[allow(clippy::useless_conversion)]
pub(crate) fn stat_mode(st: &rfs::Stat) -> u32 {
    u32::from(st.st_mode)
}

pub(crate) fn stat_kind(st: &rfs::Stat) -> FileKind {
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => FileKind::Regular,
        FileType::Directory => FileKind::Directory,
        FileType::Symlink => FileKind::Symlink,
        _ => FileKind::Other,
    }
}

#[allow(
    clippy::useless_conversion,
    clippy::unnecessary_cast,
    clippy::unnecessary_fallible_conversions
)]
fn entry_stat(st: &rfs::Stat) -> EntryStat {
    let blocks = u64::try_from(st.st_blocks).unwrap_or(0);
    EntryStat {
        id: stat_id(st),
        kind: stat_kind(st),
        mode: stat_mode(st),
        uid: st.st_uid,
        size: u64::try_from(st.st_size).unwrap_or(0),
        allocated_bytes: blocks.saturating_mul(512),
        links: u64::from(st.st_nlink),
        mtime_ns: i128::from(st.st_mtime) * 1_000_000_000 + i128::from(st.st_mtime_nsec),
    }
}

/// Converts permission bits to a rustix `Mode`. `mode_t` is `u16` on macOS.
#[allow(clippy::unnecessary_cast, clippy::cast_possible_truncation)]
pub(crate) fn mode_from_u32(mode: u32) -> Mode {
    Mode::from_bits_truncate((mode & 0o7777) as rfs::RawMode)
}

fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// `(mode & 0o7777) | 0o700`, the only mode permission repair ever sets.
pub(crate) fn repaired_mode(mode: u32) -> u32 {
    (mode & 0o7777) | 0o700
}

/// Facts a directory must match before its permissions may be repaired.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RepairExpect {
    /// Device and inode from the parent's `fstatat`, or the expected root identity.
    pub id: FileId,
    /// Device of the root of the removal.
    pub device: u64,
    /// The current effective user, who must own the directory.
    pub uid: u32,
    /// Linux only: mount ID of the parent/root filesystem (always populated on Linux).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub mount_id: Option<u64>,
}

/// Checks a `stat` result against the repair expectation.
pub(crate) fn check_repair_target(st: &rfs::Stat, exp: &RepairExpect) -> io::Result<()> {
    if stat_kind(st) != FileKind::Directory {
        return Err(refuse(
            PruneReason::UnsafePath,
            "permission repair target is not a directory",
        ));
    }
    let id = stat_id(st);
    if id.device != exp.device {
        return Err(refuse(
            PruneReason::MountBoundary,
            "permission repair target is on another device",
        ));
    }
    if st.st_uid != exp.uid {
        return Err(refuse(
            PruneReason::NotOwner,
            "permission repair target is owned by another user",
        ));
    }
    if id != exp.id {
        return Err(refuse(
            PruneReason::UnsafePath,
            "permission repair target changed identity",
        ));
    }
    Ok(())
}

/// Opens `name` below `parent` as a directory, never following a symlink.
fn open_dir_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
    rfs::openat(parent, name, DIR_FLAGS, Mode::empty())
        .map_err(|e| errno_ctx(e, "open directory", name))
}

fn fd_path(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    platform::fd_path(fd)
}

impl SafeFs for UnixSafeFs {
    type Dir = UnixDir;

    /// Opens an absolute root. Symlinks in `path` are followed once, here and nowhere else.
    fn open_root(&self, path: &Path) -> io::Result<Self::Dir> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("root path {} is not absolute", path.display()),
            ));
        }
        let fd = rfs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno_ctx(e, "open root", path.as_os_str()))?;
        Ok(UnixDir { fd })
    }

    fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir> {
        let mut names: Vec<&OsStr> = Vec::new();
        for comp in relative.components() {
            let Component::Normal(name) = comp else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "relative path {} has a forbidden component",
                        relative.display()
                    ),
                ));
            };
            check_name(name)?;
            names.push(name);
        }
        if names.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty relative path",
            ));
        }
        let mut current: Option<OwnedFd> = None;
        for name in names {
            let parent = match &current {
                Some(fd) => fd.as_fd(),
                None => root.fd.as_fd(),
            };
            current = Some(open_dir_at(parent, name)?);
        }
        match current {
            Some(fd) => Ok(UnixDir { fd }),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty relative path",
            )),
        }
    }

    fn identity(&self, dir: &Self::Dir) -> io::Result<FileId> {
        let st = rfs::fstat(&dir.fd).map_err(io::Error::from)?;
        Ok(stat_id(&st))
    }

    fn read_dir(
        &self,
        dir: &Self::Dir,
        visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
    ) -> io::Result<()> {
        let stream = rfs::openat(
            &dir.fd,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let mut entries = rfs::Dir::new(stream).map_err(io::Error::from)?;
        while let Some(entry) = entries.read() {
            let entry = entry.map_err(io::Error::from)?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if visit(OsStr::from_bytes(name)).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat> {
        check_name(name)?;
        let st = rfs::statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| errno_ctx(e, "lstat", name))?;
        Ok(entry_stat(&st))
    }

    fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf> {
        check_name(name)?;
        let target = rfs::readlinkat(&dir.fd, name, Vec::new())
            .map_err(|e| errno_ctx(e, "readlink", name))?;
        Ok(PathBuf::from(OsString::from_vec(target.into_bytes())))
    }

    fn read_regular_file_capped(
        &self,
        dir: &Self::Dir,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ReadError> {
        check_name(name).map_err(ReadError::Other)?;
        // 1. No device, FIFO or symlink is ever opened: require a regular file first.
        let before = match rfs::statat(&dir.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(Errno::NOENT) => return Err(ReadError::NotFound),
            Err(e) => return Err(ReadError::Other(errno_ctx(e, "lstat", name))),
        };
        if stat_kind(&before) != FileKind::Regular {
            return Err(ReadError::NotRegular);
        }
        // 2. Open without following links or blocking on a FIFO swapped in meanwhile.
        let fd = match rfs::openat(&dir.fd, name, READ_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Err(ReadError::NotFound),
            Err(Errno::LOOP | Errno::NXIO | Errno::OPNOTSUPP | Errno::NOTDIR | Errno::ISDIR) => {
                return Err(ReadError::NotRegular);
            }
            Err(e) => return Err(ReadError::Other(errno_ctx(e, "open", name))),
        };
        // 3. The descriptor must be the same regular file.
        let after = rfs::fstat(&fd).map_err(|e| ReadError::Other(io::Error::from(e)))?;
        if stat_kind(&after) != FileKind::Regular || stat_id(&after) != stat_id(&before) {
            return Err(ReadError::NotRegular);
        }
        // 4. Read at most `max_bytes + 1` bytes. The size from `stat` is not trusted.
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buf = Vec::new();
        File::from(fd)
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(ReadError::Other)?;
        if buf.len() > max_bytes {
            return Err(ReadError::TooLarge);
        }
        Ok(buf)
    }

    fn resolve(&self, path: &Path) -> io::Result<ResolvedPath> {
        resolve_path(path)
    }

    fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
        let here = fd_path(dir.fd.as_fd())?;
        let opts = PathMatchOptions::platform_default();
        let mut found: Vec<PathBuf> = platform::mount_points()?
            .into_iter()
            .filter(|m| path_components_inside(m, &here, opts))
            .collect();
        found.sort();
        found.dedup();
        Ok(found)
    }

    fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()> {
        rfs::fsync(&dir.fd).map_err(io::Error::from)
    }

    fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
        check_name(from)?;
        check_name(to)?;
        platform::rename_exclusive(parent.fd.as_fd(), from, to)
    }

    fn remove_tree(&self, parent: &Self::Dir, name: &OsStr, expected: FileId) -> io::Result<()> {
        check_name(name)?;
        Remover::new(expected).run(parent.fd.as_fd(), name)
    }
}

/// Resolves `path` (absolute) to its canonical form and the `FileId` chain (section 3.5.3).
///
/// A missing tail is kept as written, and the chain then starts at the deepest existing
/// ancestor. On macOS the existing part is converted to its on-disk case with `F_GETPATH`.
pub fn resolve_path(path: &Path) -> io::Result<ResolvedPath> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {} is not absolute", path.display()),
        ));
    }
    let mut existing = path.to_path_buf();
    let mut missing: Vec<OsString> = Vec::new();
    let canonical = loop {
        match std::fs::canonicalize(&existing) {
            Ok(c) => break c,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Some(Component::Normal(last)) = existing.components().next_back() else {
                    return Err(err);
                };
                missing.push(last.to_os_string());
                if !existing.pop() {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    };
    let canonical = platform::canonical_case_path(&canonical)?;
    let mut ids = Vec::new();
    for ancestor in canonical.ancestors() {
        let st = rfs::lstat(ancestor).map_err(|e| errno_ctx(e, "lstat", ancestor.as_os_str()))?;
        ids.push(stat_id(&st));
    }
    let mut full = canonical;
    for name in missing.into_iter().rev() {
        full.push(name);
    }
    Ok(ResolvedPath { path: full, ids })
}

/// One directory on the explicit traversal stack of `remove_tree`.
#[derive(Debug)]
struct Frame {
    /// Name in the parent directory.
    name: OsString,
    /// Device and inode seen when the directory was first opened.
    id: FileId,
    /// Open descriptor, or `None` while closed to bound the number of descriptors.
    fd: Option<OwnedFd>,
    /// Names still to process, or `None` before the directory has been listed.
    pending: Option<Vec<OsString>>,
    /// The directory's own mode was already repaired once with `fchmod`.
    repaired: bool,
    /// The final `rmdir` already failed once because a new entry appeared.
    retried: bool,
}

impl Frame {
    fn new(name: OsString, id: FileId, fd: OwnedFd) -> Self {
        Self {
            name,
            id,
            fd: Some(fd),
            pending: None,
            repaired: false,
            retried: false,
        }
    }
}

/// State shared by one `remove_tree` call (section 4.7).
#[derive(Debug)]
struct Remover {
    expected: FileId,
    uid: u32,
    /// Linux: mount ID of the root descriptor, compared for every directory.
    root_mount: Option<u64>,
}

#[cfg(target_os = "linux")]
fn parent_mount_id(parent: BorrowedFd<'_>) -> io::Result<Option<u64>> {
    Ok(Some(platform::mount_id(parent)?.id))
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn parent_mount_id(_parent: BorrowedFd<'_>) -> io::Result<Option<u64>> {
    Ok(None)
}

impl Remover {
    fn new(expected: FileId) -> Self {
        Self {
            expected,
            uid: current_uid(),
            root_mount: None,
        }
    }

    fn run(mut self, parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
        let parent_st = rfs::fstat(parent).map_err(io::Error::from)?;
        if stat_dev(&parent_st) != self.expected.device {
            return Err(refuse(
                PruneReason::MountBoundary,
                format!(
                    "{:?} is on a different device than its parent",
                    name.to_string_lossy()
                ),
            ));
        }
        self.root_mount = parent_mount_id(parent)?;
        // Step 1: the name must still be the expected directory.
        let st = match rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(e) => return Err(errno_ctx(e, "lstat", name)),
        };
        if stat_kind(&st) != FileKind::Directory {
            return Err(refuse(
                PruneReason::ChangedSincePlan,
                format!(
                    "{:?} is no longer a directory; nothing was deleted",
                    name.to_string_lossy()
                ),
            ));
        }
        if stat_id(&st) != self.expected {
            return Err(refuse(
                PruneReason::ChangedSincePlan,
                format!(
                    "{:?} changed identity; nothing was deleted",
                    name.to_string_lossy()
                ),
            ));
        }
        let root_fd = self.open_verified(parent, name, self.expected)?;
        let mut stack = vec![Frame::new(name.to_os_string(), self.expected, root_fd)];
        self.drain(parent, &mut stack)
    }

    /// Opens a directory without following symlinks, repairing a missing owner
    /// permission once, and verifies identity, device and mount.
    fn open_verified(
        &self,
        parent: BorrowedFd<'_>,
        name: &OsStr,
        id: FileId,
    ) -> io::Result<OwnedFd> {
        let fd = match rfs::openat(parent, name, DIR_FLAGS, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::ACCESS) => {
                let exp = RepairExpect {
                    id,
                    device: self.expected.device,
                    uid: self.uid,
                    mount_id: self.root_mount,
                };
                platform::repair_and_open_dir(parent, name, &exp)?
            }
            Err(Errno::LOOP | Errno::NOTDIR) => {
                return Err(refuse(
                    PruneReason::UnsafePath,
                    format!(
                        "{:?} was replaced by a non-directory",
                        name.to_string_lossy()
                    ),
                ));
            }
            Err(e) => return Err(errno_ctx(e, "open directory", name)),
        };
        let st = rfs::fstat(&fd).map_err(io::Error::from)?;
        if stat_kind(&st) != FileKind::Directory || stat_id(&st) != id {
            return Err(refuse(
                PruneReason::UnsafePath,
                format!(
                    "{:?} changed identity during removal",
                    name.to_string_lossy()
                ),
            ));
        }
        if stat_dev(&st) != self.expected.device {
            return Err(refuse(
                PruneReason::MountBoundary,
                format!("{:?} is on another device", name.to_string_lossy()),
            ));
        }
        self.check_mount(&fd, name)?;
        Ok(fd)
    }

    #[cfg(target_os = "linux")]
    fn check_mount(&self, fd: &OwnedFd, name: &OsStr) -> io::Result<()> {
        let info = platform::mount_id(fd.as_fd())?;
        if Some(info.id) != self.root_mount || info.is_mount_root {
            return Err(refuse(
                PruneReason::MountBoundary,
                format!("{:?} is on another mount", name.to_string_lossy()),
            ));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(clippy::unused_self, clippy::unnecessary_wraps)]
    fn check_mount(&self, _fd: &OwnedFd, _name: &OsStr) -> io::Result<()> {
        // macOS: the device check above is enough (section 4.2, `mounts_beneath`).
        Ok(())
    }

    /// `fchmod` on an open directory whose contents cannot be listed or changed.
    fn repair_open_dir(&self, frame: &mut Frame) -> io::Result<bool> {
        if frame.repaired {
            return Ok(false);
        }
        let Some(fd) = frame.fd.as_ref() else {
            return Ok(false);
        };
        let st = rfs::fstat(fd).map_err(io::Error::from)?;
        let exp = RepairExpect {
            id: frame.id,
            device: self.expected.device,
            uid: self.uid,
            mount_id: self.root_mount,
        };
        check_repair_target(&st, &exp)?;
        let mode = repaired_mode(stat_mode(&st));
        rfs::fchmod(fd, mode_from_u32(mode)).map_err(io::Error::from)?;
        frame.repaired = true;
        Ok(true)
    }

    fn list(&self, frame: &mut Frame) -> io::Result<Vec<OsString>> {
        loop {
            let Some(fd) = frame.fd.as_ref() else {
                return Err(io::Error::other("directory descriptor unexpectedly closed"));
            };
            match list_names(fd.as_fd()) {
                Ok(names) => return Ok(names),
                Err(Errno::ACCESS) => {
                    if !self.repair_open_dir(frame)? {
                        return Err(errno_ctx(Errno::ACCESS, "list directory", &frame.name));
                    }
                }
                Err(e) => return Err(errno_ctx(e, "list directory", &frame.name)),
            }
        }
    }

    /// Makes sure `stack[idx]` has an open descriptor, reopening closed ancestors
    /// from the nearest open one (or `outer_parent` if the root was closed) and
    /// checking each identity again.
    fn ensure_open(
        &self,
        outer_parent: BorrowedFd<'_>,
        stack: &mut [Frame],
        idx: usize,
    ) -> io::Result<()> {
        if idx >= stack.len() {
            return Err(io::Error::other("traversal stack out of range"));
        }
        if stack.get(idx).is_some_and(|f| f.fd.is_some()) {
            return Ok(());
        }
        let mut start = idx;
        while start > 0 && stack.get(start).is_some_and(|f| f.fd.is_none()) {
            start -= 1;
        }
        if start == 0 {
            let Some(root) = stack.first_mut() else {
                return Err(io::Error::other("traversal stack out of range"));
            };
            if root.fd.is_none() {
                let fd = self.open_verified(outer_parent, &root.name, root.id)?;
                root.fd = Some(fd);
            }
        }
        for k in (start + 1)..=idx {
            let (before, after) = stack.split_at_mut(k);
            let (Some(parent), Some(child)) = (before.last(), after.first_mut()) else {
                return Err(io::Error::other("traversal stack out of range"));
            };
            let Some(pfd) = parent.fd.as_ref() else {
                return Err(io::Error::other("ancestor descriptor unexpectedly closed"));
            };
            let fd = self.open_verified(pfd.as_fd(), &child.name, child.id)?;
            child.fd = Some(fd);
            Self::trim(&mut stack[..=k]);
        }
        Ok(())
    }

    /// Closes descriptors of middle frames so that at most `MAX_OPEN_DIRS` stay open.
    /// The root, the top and the top's parent always stay open.
    fn trim(stack: &mut [Frame]) {
        let mut open = stack.iter().filter(|f| f.fd.is_some()).count();
        let keep_from = stack.len().saturating_sub(2);
        for frame in stack.iter_mut().take(keep_from).skip(1) {
            if open <= MAX_OPEN_DIRS {
                break;
            }
            if frame.fd.take().is_some() {
                open -= 1;
            }
        }
    }

    fn drain(&self, outer_parent: BorrowedFd<'_>, stack: &mut Vec<Frame>) -> io::Result<()> {
        while let Some(top_idx) = stack.len().checked_sub(1) {
            self.ensure_open(outer_parent, stack, top_idx)?;
            let mut descend: Option<(OsString, FileId)> = None;
            {
                let Some(top) = stack.last_mut() else { break };
                if top.pending.is_none() {
                    let names = self.list(top)?;
                    top.pending = Some(names);
                }
                while let Some(name) = top.pending.as_mut().and_then(Vec::pop) {
                    let Some(fd) = top.fd.as_ref() else {
                        return Err(io::Error::other("directory descriptor unexpectedly closed"));
                    };
                    // Step 2: `fstatat` without following symlinks.
                    let st = match rfs::statat(fd, &name, AtFlags::SYMLINK_NOFOLLOW) {
                        Ok(st) => st,
                        Err(Errno::NOENT) => continue,
                        Err(e) => return Err(errno_ctx(e, "lstat", &name)),
                    };
                    if stat_kind(&st) == FileKind::Directory {
                        // Step 3: descend. The rest of this directory waits in `pending`.
                        descend = Some((name, stat_id(&st)));
                        break;
                    }
                    // Step 4: anything else, including a symlink, is unlinked itself.
                    self.unlink_entry(top, &name)?;
                }
            }
            if let Some((name, id)) = descend {
                let child = {
                    let Some(top) = stack.last() else { break };
                    let Some(fd) = top.fd.as_ref() else {
                        return Err(io::Error::other("directory descriptor unexpectedly closed"));
                    };
                    self.open_verified(fd.as_fd(), &name, id)?
                };
                stack.push(Frame::new(name, id, child));
                Self::trim(stack);
                continue;
            }
            // The directory is empty: remove it from its parent.
            let Some(mut done) = stack.pop() else { break };
            done.fd = None;
            if let Some(parent_idx) = stack.len().checked_sub(1) {
                self.ensure_open(outer_parent, stack, parent_idx)?;
            }
            let removed = {
                let parent_frame = stack.last_mut();
                self.rmdir_entry(outer_parent, parent_frame, &done)
            };
            match removed {
                Ok(()) => {}
                Err(Errno::NOTEMPTY | Errno::EXIST) if !done.retried => {
                    // A new entry appeared. Retry this directory once.
                    done.retried = true;
                    done.pending = None;
                    stack.push(done);
                    let idx = stack.len() - 1;
                    self.ensure_open(outer_parent, stack, idx)?;
                }
                Err(Errno::STALE) => {
                    return Err(refuse(
                        PruneReason::UnsafePath,
                        format!(
                            "{:?} was swapped before its removal",
                            done.name.to_string_lossy()
                        ),
                    ));
                }
                Err(e) => return Err(errno_ctx(e, "remove directory", &done.name)),
            }
        }
        Ok(())
    }

    fn unlink_entry(&self, dir: &mut Frame, name: &OsStr) -> io::Result<()> {
        loop {
            let Some(fd) = dir.fd.as_ref() else {
                return Err(io::Error::other("directory descriptor unexpectedly closed"));
            };
            match rfs::unlinkat(fd, name, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => return Ok(()),
                Err(e @ (Errno::ACCESS | Errno::PERM)) if !dir.repaired => {
                    if !self.repair_open_dir(dir)? {
                        return Err(errno_ctx(e, "unlink", name));
                    }
                }
                Err(e) => return Err(errno_ctx(e, "unlink", name)),
            }
        }
    }

    /// Removes the empty directory `done` from its parent, after checking that the
    /// name still refers to it.
    fn rmdir_entry(
        &self,
        outer_parent: BorrowedFd<'_>,
        mut parent: Option<&mut Frame>,
        done: &Frame,
    ) -> Result<(), Errno> {
        loop {
            let pfd = match parent.as_ref() {
                Some(frame) => match frame.fd.as_ref() {
                    Some(fd) => fd.as_fd(),
                    None => return Err(Errno::BADF),
                },
                None => outer_parent,
            };
            let st = rfs::statat(pfd, &done.name, AtFlags::SYMLINK_NOFOLLOW)?;
            if stat_kind(&st) != FileKind::Directory || stat_id(&st) != done.id {
                // Never remove a directory that was swapped in.
                return Err(Errno::STALE);
            }
            match rfs::unlinkat(pfd, &done.name, AtFlags::REMOVEDIR) {
                Err(e @ (Errno::ACCESS | Errno::PERM)) => {
                    // The parent below the root may need its write permission repaired.
                    let Some(frame) = parent.as_deref_mut() else {
                        return Err(e);
                    };
                    match self.repair_open_dir(frame) {
                        Ok(true) => {}
                        _ => return Err(e),
                    }
                }
                other => return other,
            }
        }
    }
}

/// Lists all names in a directory except `.` and `..`.
fn list_names(fd: BorrowedFd<'_>) -> Result<Vec<OsString>, Errno> {
    let stream = rfs::openat(
        fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut dir = rfs::Dir::new(stream)?;
    let mut names = Vec::new();
    while let Some(entry) = dir.read() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        names.push(OsString::from_vec(name.to_vec()));
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_name_rejects_traversal() {
        for bad in ["", ".", "..", "a/b", "/abs"] {
            assert!(check_name(OsStr::new(bad)).is_err(), "{bad:?}");
        }
        assert!(check_name(OsStr::from_bytes(b"a\0b")).is_err());
        assert!(check_name(OsStr::new("...")).is_ok());
        assert!(check_name(OsStr::new("ok name")).is_ok());
    }

    #[test]
    fn repaired_mode_adds_owner_bits_only() {
        assert_eq!(repaired_mode(0o040_000), 0o700);
        assert_eq!(repaired_mode(0o040_555), 0o755);
        assert_eq!(repaired_mode(0o041_000), 0o1700);
        assert_eq!(repaired_mode(0o4_7777), 0o7777);
    }

    #[test]
    fn refusal_reason_round_trips() {
        let err = refuse(PruneReason::MountBoundary, "x");
        assert_eq!(refusal_reason(&err), Some(PruneReason::MountBoundary));
        assert_eq!(refusal_reason(&io::Error::other("plain")), None);
    }

    struct TempTestDir {
        path: PathBuf,
    }

    impl TempTestDir {
        fn new(label: &str) -> io::Result<Self> {
            let raw = std::env::temp_dir()
                .join(format!("runleash-safefs-{label}-{}", std::process::id()));
            std::fs::create_dir(&raw)?;
            let mut dir = Self { path: raw };
            dir.path = std::fs::canonicalize(&dir.path)?;
            Ok(dir)
        }
    }

    impl Drop for TempTestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn root_enotempty_retry_reopens_root_and_succeeds() {
        let dir = TempTestDir::new("root-retry").unwrap();
        let art = dir.path.join("art");
        std::fs::create_dir(&art).unwrap();
        std::fs::write(art.join("late.txt"), b"x").unwrap();

        let parent = UnixSafeFs.open_root(&dir.path).unwrap();
        let expected = stat_id(
            &rfs::statat(&parent.fd, OsStr::new("art"), AtFlags::SYMLINK_NOFOLLOW).unwrap(),
        );
        let mut remover = Remover::new(expected);
        remover.root_mount = parent_mount_id(parent.fd.as_fd()).unwrap();
        let root_fd = remover
            .open_verified(parent.fd.as_fd(), OsStr::new("art"), expected)
            .unwrap();
        let mut frame = Frame::new(OsString::from("art"), expected, root_fd);
        // Force an immediate rmdir attempt that hits ENOTEMPTY and must reopen stack[0].
        frame.pending = Some(Vec::new());
        let mut stack = vec![frame];
        remover.drain(parent.fd.as_fd(), &mut stack).unwrap();
        assert!(!art.exists());
    }

    #[test]
    fn ensure_open_bounds_open_descriptors_on_deep_tree() {
        let dir = TempTestDir::new("deep-tree").unwrap();
        let art = dir.path.join("art");
        let mut cur = art.clone();
        let mut paths = vec![(OsString::from("art"), cur.clone())];
        for i in 0..90 {
            let name = format!("d{i}");
            cur = cur.join(&name);
            paths.push((OsString::from(name), cur.clone()));
        }
        std::fs::create_dir_all(&cur).unwrap();
        std::fs::write(cur.join("leaf.txt"), b"x").unwrap();

        let parent = UnixSafeFs.open_root(&dir.path).unwrap();
        let expected = stat_id(&rfs::lstat(&art).unwrap());
        let mut remover = Remover::new(expected);
        remover.root_mount = parent_mount_id(parent.fd.as_fd()).unwrap();
        let mut root_fd = Some(
            remover
                .open_verified(parent.fd.as_fd(), OsStr::new("art"), expected)
                .unwrap(),
        );
        let mut stack = Vec::with_capacity(paths.len());
        for (idx, (name, path)) in paths.into_iter().enumerate() {
            let id = stat_id(&rfs::lstat(&path).unwrap());
            let fd = if idx == 0 { root_fd.take() } else { None };
            stack.push(Frame {
                name,
                id,
                fd,
                pending: None,
                repaired: false,
                retried: false,
            });
        }

        remover
            .ensure_open(parent.fd.as_fd(), &mut stack, 90)
            .unwrap();
        let open_count = stack.iter().filter(|f| f.fd.is_some()).count();
        assert!(open_count <= MAX_OPEN_DIRS, "open_count={open_count}");
        assert!(stack[0].fd.is_some());
        assert!(stack[89].fd.is_some());
        assert!(stack[90].fd.is_some());

        remover.drain(parent.fd.as_fd(), &mut stack).unwrap();
        assert!(!art.exists());
    }
}
