//! macOS filesystem helpers (`renameatx_np`, `F_GETPATH`, `getfsstat`, permission repair)
//! (sections 3.5.3, 4.3, and 4.7).

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags};
use rustix::io::Errno;

use runleash_core::reason::PruneReason;
use runleash_core::traits::FileKind;

use crate::unix::safe_fs::{
    RepairExpect, check_repair_target, refuse, repaired_mode, stat_id, stat_kind, stat_mode,
};

/// `AT_SYMLINK_NOFOLLOW_ANY` from `<sys/fcntl.h>` (macOS 11): no symlink is followed in
/// any component of the path.
const AT_SYMLINK_NOFOLLOW_ANY: libc::c_int = 0x0800;

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}

/// Converts a NUL-terminated `c_char` buffer to a path. Returns `None` if empty.
#[allow(clippy::cast_sign_loss)]
pub(crate) fn c_chars_to_path<'a>(
    chars: impl IntoIterator<Item = &'a libc::c_char>,
) -> Option<PathBuf> {
    let bytes: Vec<u8> = chars
        .into_iter()
        .take_while(|c| **c != 0)
        .map(|c| *c as u8)
        .collect();
    if bytes.is_empty() {
        None
    } else {
        Some(PathBuf::from(OsStr::from_bytes(&bytes)))
    }
}

/// Current path of an open descriptor, from `fcntl(F_GETPATH)`.
pub fn fd_path(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    let path = rfs::getpath(fd).map_err(io::Error::from)?;
    let path = PathBuf::from(OsStr::from_bytes(path.as_bytes()));
    if !path.is_absolute() {
        return Err(refuse(
            PruneReason::UnsafePath,
            format!("descriptor path {} is not absolute", path.display()),
        ));
    }
    Ok(path)
}

/// Resolves the canonical on-disk case path using `fcntl(F_GETPATH)`.
///
/// `path` must already be canonical apart from case (no symlinks). Directories and
/// regular files are opened without side effects and asked for their path. Any other
/// type (device, FIFO, socket) is not opened. Its parent is resolved instead.
pub fn canonical_case_path(path: &Path) -> io::Result<PathBuf> {
    let st = rfs::lstat(path).map_err(io::Error::from)?;
    let flags = match stat_kind(&st) {
        FileKind::Directory => OFlags::RDONLY | OFlags::DIRECTORY,
        FileKind::Regular => OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY,
        FileKind::Symlink | FileKind::Other => return parent_case_path(path),
    };
    let fd = match rfs::open(
        path,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return parent_case_path(path),
    };
    let opened = rfs::fstat(&fd).map_err(io::Error::from)?;
    if stat_id(&opened) != stat_id(&st) {
        return Err(refuse(
            PruneReason::UnsafePath,
            format!("{} changed while resolving its path", path.display()),
        ));
    }
    let resolved = rfs::getpath(&fd).map_err(io::Error::from)?;
    Ok(PathBuf::from(OsStr::from_bytes(resolved.as_bytes())))
}

/// Resolves the parent's case and keeps the final name as written.
fn parent_case_path(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(path.to_path_buf());
    };
    Ok(canonical_case_path(parent)?.join(name))
}

/// All mount points, from `getfsstat(MNT_NOWAIT)`.
pub fn mount_points() -> io::Result<Vec<PathBuf>> {
    // SAFETY: a null buffer with size 0 asks only for the number of mounted filesystems.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut capacity = usize::try_from(count).unwrap_or(0) + 16;
    for _ in 0..8 {
        let mut buf: Vec<libc::statfs> = Vec::with_capacity(capacity);
        let bytes = capacity
            .checked_mul(std::mem::size_of::<libc::statfs>())
            .and_then(|b| libc::c_int::try_from(b).ok())
            .ok_or_else(|| io::Error::other("mount table too large"))?;
        // SAFETY: `buf` has room for `capacity` entries, and `bytes` is exactly that
        // size in bytes, so the kernel writes only inside the allocation.
        let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        let got = usize::try_from(got).unwrap_or(0);
        if got >= capacity {
            // The table may have grown between the calls. Retry with more room.
            capacity = capacity.saturating_mul(2);
            continue;
        }
        // SAFETY: the kernel initialized the first `got` entries, and `got < capacity`.
        unsafe { buf.set_len(got) };
        return Ok(buf
            .iter()
            .filter_map(|fs| c_chars_to_path(fs.f_mntonname.iter()))
            .collect());
    }
    Err(io::Error::other(
        "mount table kept changing during getfsstat",
    ))
}

/// `renameatx_np(..., RENAME_EXCL)`. A filesystem without support causes a refusal.
pub fn rename_exclusive(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> io::Result<()> {
    let from_c = cstring(from.as_bytes())?;
    let to_c = cstring(to.as_bytes())?;
    let raw = dir.as_raw_fd();
    // SAFETY: `raw` is a valid directory descriptor borrowed for the call, and both
    // strings are NUL-terminated and outlive the call. The kernel does not keep them.
    let rc =
        unsafe { libc::renameatx_np(raw, from_c.as_ptr(), raw, to_c.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTSUP | libc::EINVAL) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem does not support RENAME_EXCL; refusing a plain rename",
        )),
        _ => Err(io::Error::new(
            err.kind(),
            format!(
                "exclusive rename {:?} -> {:?}: {err}",
                from.to_string_lossy(),
                to.to_string_lossy()
            ),
        )),
    }
}

fn fchmodat_raw(
    dir: BorrowedFd<'_>,
    path: &CString,
    mode: u32,
    flags: libc::c_int,
) -> io::Result<()> {
    let mode = libc::mode_t::try_from(mode & 0o7777)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "mode out of range"))?;
    // SAFETY: `dir` is a valid descriptor borrowed for the call, and `path` is a
    // NUL-terminated string that outlives the call. The kernel does not keep it.
    let rc = unsafe { libc::fchmodat(dir.as_raw_fd(), path.as_ptr(), mode, flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Repairs a directory that cannot be opened (for example mode `0000`) and opens it.
///
/// No descriptor can be opened for such a directory, so the change goes through the name:
/// 1. `fstatat(AT_SYMLINK_NOFOLLOW)` and check type, device, owner and identity.
/// 2. `fchmodat(parent, "<name>/", mode, AT_SYMLINK_NOFOLLOW_ANY)`. The trailing slash
///    makes a regular file fail with `ENOTDIR`, and the flag makes a symlink fail with
///    `ELOOP`. Only if the flag is rejected with `EINVAL`, use the plain name with
///    `AT_SYMLINK_NOFOLLOW`. A trailing slash is never combined with that flag.
/// 3. Open the directory. The caller checks device and inode again.
pub(crate) fn repair_and_open_dir(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    exp: &RepairExpect,
) -> io::Result<OwnedFd> {
    let st = rfs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from)?;
    check_repair_target(&st, exp)?;
    let mode = repaired_mode(stat_mode(&st));

    let mut with_slash = name.as_bytes().to_vec();
    with_slash.push(b'/');
    let with_slash = cstring(&with_slash)?;
    match fchmodat_raw(parent, &with_slash, mode, AT_SYMLINK_NOFOLLOW_ANY) {
        Ok(()) => {}
        Err(err) if err.raw_os_error() == Some(libc::EINVAL) => {
            let plain = cstring(name.as_bytes())?;
            fchmodat_raw(parent, &plain, mode, libc::AT_SYMLINK_NOFOLLOW)?;
        }
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Err(refuse(
                PruneReason::UnsafePath,
                format!(
                    "{:?} was replaced by a non-directory before repair",
                    name.to_string_lossy()
                ),
            ));
        }
        Err(err) => return Err(err),
    }
    match rfs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => Err(refuse(
            PruneReason::UnsafePath,
            format!(
                "{:?} was replaced by a non-directory after repair",
                name.to_string_lossy()
            ),
        )),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_points_include_root_and_dev() {
        let mounts = mount_points().unwrap();
        assert!(mounts.iter().any(|m| m == Path::new("/")), "{mounts:?}");
        assert!(mounts.iter().any(|m| m == Path::new("/dev")), "{mounts:?}");
    }

    #[test]
    fn canonical_case_path_fixes_case() {
        let dir = std::env::temp_dir().join(format!("runleash-case-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("MixedCase")).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        let lower = canonical.join("mixedcase");
        if std::fs::symlink_metadata(&lower).is_ok() {
            let fixed = canonical_case_path(&lower).unwrap();
            assert_eq!(fixed.file_name(), Some(OsStr::new("MixedCase")));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
