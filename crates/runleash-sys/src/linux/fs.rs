//! Linux filesystem helpers (`renameat2`, `statx` mount ID, `/proc/self/mountinfo`)
//! (sections 4.4 and 4.7).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, AtFlags, Mode, OFlags, RenameFlags, StatxFlags};
use rustix::io::Errno;

use runleash_core::reason::PruneReason;

use crate::unix::safe_fs::{
    RepairExpect, check_repair_target, mode_from_u32, refuse, repaired_mode, stat_mode,
};

/// `STATX_ATTR_MOUNT_ROOT` from `linux/stat.h` (Linux 5.8).
const STATX_ATTR_MOUNT_ROOT: u64 = 0x0000_2000;

/// Suffix the kernel appends to the target of a link to a deleted object.
const DELETED_SUFFIX: &[u8] = b" (deleted)";

/// Mount identity of an open descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MountId {
    pub id: u64,
    /// True if the descriptor is the root of its mount. Only known with `statx`.
    pub is_mount_root: bool,
}

/// Decodes the octal escapes (`\040`, `\011`, `\012`, `\134`, ...) used in `mountinfo`.
#[must_use]
pub fn decode_mountinfo_escapes(field: &str) -> OsString {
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
    OsString::from_vec(out)
}

/// Parses `/proc/self/mountinfo` mount points, decoding octal escapes.
///
/// Field 5 of each line is the mount point. A line with fewer fields is malformed.
pub fn parse_mountinfo_paths(content: &str) -> io::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for (lineno, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(mount_point) = line.split(' ').nth(4) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed mountinfo line {}", lineno + 1),
            ));
        };
        if mount_point.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("empty mount point on mountinfo line {}", lineno + 1),
            ));
        }
        out.push(PathBuf::from(decode_mountinfo_escapes(mount_point)));
    }
    Ok(out)
}

/// Reads the `mnt_id` line of `/proc/self/fdinfo/<fd>` content.
#[must_use]
pub fn parse_fdinfo_mnt_id(content: &str) -> Option<u64> {
    content.lines().find_map(|line| {
        let rest = line.strip_prefix("mnt_id:")?;
        rest.trim().parse().ok()
    })
}

/// Removes the ` (deleted)` suffix that the kernel appends to links of deleted objects.
#[must_use]
pub fn strip_deleted_suffix(target: &OsStr) -> (PathBuf, bool) {
    let b = target.as_bytes();
    match b.strip_suffix(DELETED_SUFFIX) {
        Some(stripped) => (PathBuf::from(OsStr::from_bytes(stripped)), true),
        None => (PathBuf::from(target), false),
    }
}

/// All mount points visible to this process.
pub fn mount_points() -> io::Result<Vec<PathBuf>> {
    let content = std::fs::read_to_string("/proc/self/mountinfo")?;
    parse_mountinfo_paths(&content)
}

/// Current path of an open descriptor, from `/proc/self/fd`.
pub fn fd_path(fd: BorrowedFd<'_>) -> io::Result<PathBuf> {
    let target = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    let (path, deleted) = strip_deleted_suffix(target.as_os_str());
    if deleted || !path.is_absolute() {
        return Err(refuse(
            PruneReason::UnsafePath,
            format!("directory {} has no reachable path", target.display()),
        ));
    }
    Ok(path)
}

/// Linux paths are case-sensitive, so the canonical path is already the on-disk form.
#[allow(clippy::unnecessary_wraps)]
pub fn canonical_case_path(path: &Path) -> io::Result<PathBuf> {
    Ok(path.to_path_buf())
}

/// `renameat2(..., RENAME_NOREPLACE)`. A filesystem without support causes a refusal.
pub fn rename_exclusive(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> io::Result<()> {
    match rfs::renameat_with(dir, from, dir, to, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "filesystem does not support RENAME_NOREPLACE; refusing a plain rename",
        )),
        Err(e) => {
            let base = io::Error::from(e);
            Err(io::Error::new(
                base.kind(),
                format!(
                    "exclusive rename {:?} -> {:?}: {base}",
                    from.to_string_lossy(),
                    to.to_string_lossy()
                ),
            ))
        }
    }
}

/// Mount ID of an open descriptor: `statx(STATX_MNT_ID)`, then `/proc/self/fdinfo`.
///
/// If neither works, the result is a `MOUNT_BOUNDARY` refusal.
pub fn mount_id(fd: BorrowedFd<'_>) -> io::Result<MountId> {
    if let Ok(stx) = rfs::statx(
        fd,
        c"",
        AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW,
        StatxFlags::MNT_ID,
    ) {
        if stx.stx_mask & StatxFlags::MNT_ID.bits() != 0 {
            let is_mount_root = stx.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT != 0
                && stx.stx_attributes & STATX_ATTR_MOUNT_ROOT != 0;
            return Ok(MountId {
                id: stx.stx_mnt_id,
                is_mount_root,
            });
        }
    }
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd()));
    match fdinfo.ok().as_deref().and_then(parse_fdinfo_mnt_id) {
        Some(id) => Ok(MountId {
            id,
            is_mount_root: false,
        }),
        None => Err(refuse(
            PruneReason::MountBoundary,
            "cannot read the mount ID of a directory descriptor",
        )),
    }
}

/// Repairs a directory that cannot be opened (for example mode `0000`) and opens it.
///
/// 1. Open with `O_PATH | O_NOFOLLOW | O_DIRECTORY`, so a symlink or file fails.
/// 2. `fstat` the descriptor and check type, device, owner, identity and mount.
/// 3. `chmod` through `/proc/self/fd/<n>`, or `fchmodat2(AT_EMPTY_PATH)` without `/proc`.
/// 4. Open for reading with `openat(<n>, ".")`, which reaches the same inode.
pub(crate) fn repair_and_open_dir(
    parent: BorrowedFd<'_>,
    name: &OsStr,
    exp: &RepairExpect,
) -> io::Result<OwnedFd> {
    let path_fd = match rfs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return Err(refuse(
                PruneReason::UnsafePath,
                format!(
                    "{:?} was replaced by a non-directory before repair",
                    name.to_string_lossy()
                ),
            ));
        }
        Err(e) => return Err(io::Error::from(e)),
    };
    let st = rfs::fstat(&path_fd).map_err(io::Error::from)?;
    check_repair_target(&st, exp)?;
    let Some(root_mount) = exp.mount_id else {
        return Err(refuse(
            PruneReason::MountBoundary,
            format!("missing expected mount ID for {:?}", name.to_string_lossy()),
        ));
    };
    let info = mount_id(path_fd.as_fd())?;
    if info.id != root_mount || info.is_mount_root {
        return Err(refuse(
            PruneReason::MountBoundary,
            format!("{:?} is on another mount", name.to_string_lossy()),
        ));
    }
    let mode = repaired_mode(stat_mode(&st));
    chmod_path_fd(path_fd.as_fd(), mode)?;
    rfs::openat(
        &path_fd,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

fn chmod_path_fd(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    let proc_link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    match rfs::chmod(proc_link.as_str(), mode_from_u32(mode)) {
        Ok(()) => Ok(()),
        Err(Errno::NOENT | Errno::ACCESS | Errno::NOTDIR) => fchmodat2_empty_path(fd, mode),
        Err(e) => Err(io::Error::from(e)),
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn fchmodat2_empty_path(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    let empty = c"";
    // SAFETY: `fchmodat2` takes a valid descriptor (borrowed for the duration of the
    // call), a pointer to a NUL-terminated string that outlives the call, a mode and
    // flags. It does not retain the pointer. No memory is written by the kernel.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_fchmodat2,
            libc::c_long::from(fd.as_raw_fd()),
            empty.as_ptr(),
            libc::c_long::from(mode),
            libc::c_long::from(libc::AT_EMPTY_PATH),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS | libc::EINVAL) => Err(refuse(
            PruneReason::UnsafePath,
            "neither /proc nor fchmodat2 is available for permission repair",
        )),
        _ => Err(err),
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn fchmodat2_empty_path(_fd: BorrowedFd<'_>, _mode: u32) -> io::Result<()> {
    Err(refuse(
        PruneReason::UnsafePath,
        "/proc is not available for permission repair",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_octal_escapes() {
        assert_eq!(
            decode_mountinfo_escapes(r"/mnt/a\040b\011c\012d\134e"),
            OsString::from("/mnt/a b\tc\nd\\e")
        );
        assert_eq!(decode_mountinfo_escapes(r"/x\0"), OsString::from(r"/x\0"));
        assert_eq!(
            decode_mountinfo_escapes(r"/x\9999"),
            OsString::from(r"/x\9999")
        );
        assert_eq!(decode_mountinfo_escapes(r"\"), OsString::from(r"\"));
    }

    #[test]
    fn parses_mountinfo_with_space_and_backslash() {
        let content = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
             36 22 8:1 /src /home/u/dir\\040with\\040space\\134and\\134backslash rw - ext4 /dev/sda1 rw\n\
             37 22 0:30 / /proc rw,nosuid - proc proc rw\n";
        let mounts = parse_mountinfo_paths(content).unwrap();
        assert_eq!(
            mounts,
            vec![
                PathBuf::from("/"),
                PathBuf::from("/home/u/dir with space\\and\\backslash"),
                PathBuf::from("/proc"),
            ]
        );
    }

    #[test]
    fn rejects_malformed_mountinfo() {
        assert!(parse_mountinfo_paths("22 1 8:1 /\n").is_err());
        assert!(parse_mountinfo_paths("").unwrap().is_empty());
    }

    #[test]
    fn parses_fdinfo_mnt_id() {
        let content = "pos:\t0\nflags:\t02200000\nmnt_id:\t29\nino:\t1234\n";
        assert_eq!(parse_fdinfo_mnt_id(content), Some(29));
        assert_eq!(parse_fdinfo_mnt_id("pos:\t0\n"), None);
    }

    #[test]
    fn strips_deleted_suffix() {
        let (p, d) = strip_deleted_suffix(OsStr::new("/tmp/x (deleted)"));
        assert_eq!(p, PathBuf::from("/tmp/x"));
        assert!(d);
        let (p, d) = strip_deleted_suffix(OsStr::new("/tmp/x"));
        assert_eq!(p, PathBuf::from("/tmp/x"));
        assert!(!d);
    }

    #[test]
    fn mount_points_include_root() {
        let mounts = mount_points().unwrap();
        assert!(mounts.iter().any(|m| m == Path::new("/")));
    }

    #[test]
    fn mount_id_of_root_dir_is_readable() {
        let dir = std::fs::File::open("/").unwrap();
        let info = mount_id(dir.as_fd()).unwrap();
        assert!(info.id > 0);
    }
}
