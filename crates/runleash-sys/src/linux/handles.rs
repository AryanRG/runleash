//! Linux open-handle and memory-mapping probe via `/proc` (section 4.4).
//!
//! For each process of the current user, `/proc/<pid>/{cwd,root,exe,fd/*,maps}` are read
//! and compared with the fully resolved roots, by path component and by device and
//! inode. Directories are also matched through their `..` chain, which covers a root
//! that a process reaches through a bind mount. The calling process is never reported.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, Mode, OFlags};

use runleash_core::paths::{PathMatchOptions, path_components_inside};
use runleash_core::traits::{
    FileId, FileKind, HandleKind, HandleProbe, HandleReport, HandleUse, ProcId, ProcInfo,
};

use crate::linux::fs::strip_deleted_suffix;
use crate::unix::safe_fs::{stat_id, stat_kind};

/// Upper bound on the `..` walk for one directory.
const MAX_CHAIN_DEPTH: usize = 4096;

/// Linux `HandleProbe` scanning `/proc/<pid>/{cwd,root,exe,fd,maps}`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxHandleProbe;

/// Fields of `/proc/<pid>/stat` used by the probe.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StatFields {
    pub name: OsString,
    pub state: char,
    pub ppid: i32,
    pub pgrp: i32,
    pub session: i32,
    pub start_time: u64,
}

/// Parses `/proc/<pid>/stat`. The name is taken up to the **last** `)`, because it may
/// contain spaces and parentheses.
#[must_use]
pub fn parse_proc_stat(content: &[u8]) -> Option<StatFields> {
    let open = content.iter().position(|b| *b == b'(')?;
    let close = content.iter().rposition(|b| *b == b')')?;
    if close <= open {
        return None;
    }
    let name = OsStr::from_bytes(content.get(open + 1..close)?).to_os_string();
    let rest = std::str::from_utf8(content.get(close + 1..)?).ok()?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // `fields[0]` is field 3 (state), so field N is `fields[N - 3]`.
    let state = fields.first()?.chars().next()?;
    Some(StatFields {
        name,
        state,
        ppid: fields.get(1)?.parse().ok()?,
        pgrp: fields.get(2)?.parse().ok()?,
        session: fields.get(3)?.parse().ok()?,
        start_time: fields.get(19)?.parse().ok()?,
    })
}

/// Parses the real and effective user IDs from `/proc/<pid>/status`.
#[must_use]
pub fn parse_status_uids(content: &str) -> Option<(u32, u32)> {
    let line = content.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut it = line.split_whitespace();
    let real = it.next()?.parse().ok()?;
    let effective = it.next()?.parse().ok()?;
    Some((real, effective))
}

/// One file-backed line of `/proc/<pid>/maps`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MapEntry {
    pub path: PathBuf,
    /// Device and inode from the line. `None` when the inode is 0. On overlayfs the
    /// device is the one of the underlying layer and does not equal `st_dev`, so the
    /// probe matches mappings by path first and uses this only as an extra match.
    pub id: Option<FileId>,
    pub deleted: bool,
}

/// Encodes a device number like glibc `makedev`, which matches `st_dev`.
#[must_use]
pub const fn makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xffff_f000) << 32)
        | ((major & 0x0000_0fff) << 8)
        | ((minor & 0xffff_ff00) << 12)
        | (minor & 0x0000_00ff)
}

fn parse_map_dev(field: &str) -> Option<u64> {
    let (major, minor) = field.split_once(':')?;
    Some(makedev(
        u64::from_str_radix(major, 16).ok()?,
        u64::from_str_radix(minor, 16).ok()?,
    ))
}

/// Parses `/proc/<pid>/maps`, keeping only lines that name an absolute path.
///
/// The path is everything after the fifth field and may contain spaces. The suffix
/// ` (deleted)` is removed.
#[must_use]
pub fn parse_maps(content: &[u8]) -> Vec<MapEntry> {
    let mut out = Vec::new();
    for line in content.split(|b| *b == b'\n') {
        let mut rest = line;
        let mut fields: Vec<&[u8]> = Vec::with_capacity(5);
        for _ in 0..5 {
            let start = rest.iter().position(|b| *b != b' ').unwrap_or(rest.len());
            rest = rest.get(start..).unwrap_or_default();
            let end = rest.iter().position(|b| *b == b' ').unwrap_or(rest.len());
            fields.push(rest.get(..end).unwrap_or_default());
            rest = rest.get(end..).unwrap_or_default();
        }
        let start = rest.iter().position(|b| *b != b' ').unwrap_or(rest.len());
        let path = rest.get(start..).unwrap_or_default();
        if path.first() != Some(&b'/') {
            continue;
        }
        let (path, deleted) = strip_deleted_suffix(OsStr::from_bytes(path));
        let dev = fields
            .get(3)
            .and_then(|f| std::str::from_utf8(f).ok())
            .and_then(parse_map_dev);
        let inode = fields
            .get(4)
            .and_then(|f| std::str::from_utf8(f).ok())
            .and_then(|f| f.parse::<u64>().ok())
            .unwrap_or(0);
        let id = match (dev, inode) {
            (Some(device), inode) if inode != 0 => Some(FileId { device, inode }),
            _ => None,
        };
        out.push(MapEntry { path, id, deleted });
    }
    out
}

/// A root resolved to its canonical path and identity.
#[derive(Clone, Debug)]
struct Root {
    path: PathBuf,
    id: FileId,
}

fn resolve_roots(roots: &[PathBuf]) -> io::Result<Vec<Root>> {
    let mut out = Vec::new();
    for root in roots {
        let path = match fs::canonicalize(root) {
            Ok(p) => p,
            // A root that does not exist cannot be in use.
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let st = rfs::stat(&path).map_err(io::Error::from)?;
        out.push(Root {
            path,
            id: stat_id(&st),
        });
    }
    Ok(out)
}

/// How a read in `/proc/<pid>` failed.
enum ReadFailure {
    /// The process exited.
    Gone,
    /// The kernel refused, or the result could not be read.
    Denied,
}

fn classify(err: &io::Error) -> ReadFailure {
    match err.raw_os_error() {
        Some(libc::ENOENT | libc::ESRCH) => ReadFailure::Gone,
        _ => ReadFailure::Denied,
    }
}

/// Target of a `/proc` link, with identity where available.
struct LinkTarget {
    path: PathBuf,
    id: Option<FileId>,
    /// The link target and its ancestors through `..`, for directories.
    chain: Vec<FileId>,
}

fn dir_chain(link: &Path) -> Vec<FileId> {
    let mut chain = Vec::new();
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let Ok(mut fd) = rfs::open(link, flags, Mode::empty()) else {
        return chain;
    };
    for _ in 0..MAX_CHAIN_DEPTH {
        let Ok(st) = rfs::fstat(&fd) else { break };
        let id = stat_id(&st);
        chain.push(id);
        let Ok(parent): Result<OwnedFd, _> = rfs::openat(&fd, c"..", flags, Mode::empty()) else {
            break;
        };
        let Ok(pst) = rfs::fstat(&parent) else { break };
        if stat_id(&pst) == id {
            break;
        }
        fd = parent;
    }
    chain
}

fn read_link_target(link: &Path) -> Result<Option<LinkTarget>, ReadFailure> {
    let target = fs::read_link(link).map_err(|e| classify(&e))?;
    if !target.is_absolute() {
        // `pipe:[...]`, `socket:[...]`, `anon_inode:...` and similar.
        return Ok(None);
    }
    let (path, _deleted) = strip_deleted_suffix(target.as_os_str());
    // `stat` follows the magic link to the object itself, even if it was deleted.
    let st = rfs::stat(link).ok();
    let id = st.as_ref().map(stat_id);
    let chain = match st.as_ref().map(stat_kind) {
        Some(FileKind::Directory) => dir_chain(link),
        _ => Vec::new(),
    };
    Ok(Some(LinkTarget { path, id, chain }))
}

struct Matcher<'a> {
    roots: &'a [Root],
    opts: PathMatchOptions,
}

impl Matcher<'_> {
    fn matches(&self, path: &Path, id: Option<FileId>, chain: &[FileId]) -> bool {
        self.roots.iter().any(|root| {
            path_components_inside(path, &root.path, self.opts)
                || id == Some(root.id)
                || chain.contains(&root.id)
        })
    }
}

fn proc_info(pid: i32) -> Result<(ProcInfo, u32, u32), ReadFailure> {
    let stat = fs::read(format!("/proc/{pid}/stat")).map_err(|e| classify(&e))?;
    let fields = parse_proc_stat(&stat).ok_or(ReadFailure::Gone)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status")).map_err(|e| classify(&e))?;
    let (real, effective) = parse_status_uids(&status).ok_or(ReadFailure::Gone)?;
    let info = ProcInfo {
        id: ProcId {
            pid,
            start: Some(fields.start_time),
        },
        ppid: fields.ppid,
        pgid: fields.pgrp,
        sid: fields.session,
        uid: real,
        name: fields.name,
        zombie: matches!(fields.state, 'Z' | 'X'),
    };
    Ok((info, real, effective))
}

/// Inspects one process. Returns `None` when the process vanished or is not ours.
fn scan_process(pid: i32, uid: u32, matcher: &Matcher<'_>, report: &mut HandleReport) {
    let Ok((info, real, effective)) = proc_info(pid) else {
        return;
    };
    if (real != uid && effective != uid) || info.zombie {
        return;
    }
    let base = PathBuf::from(format!("/proc/{pid}"));
    let mut uses: Vec<HandleUse> = Vec::new();
    let mut seen: HashSet<(HandleKind, PathBuf)> = HashSet::new();
    let mut denied = false;
    let mut push =
        |uses: &mut Vec<HandleUse>, kind: HandleKind, path: PathBuf, id: Option<FileId>| {
            if seen.insert((kind, path.clone())) {
                uses.push(HandleUse {
                    proc: info.clone(),
                    path,
                    kind,
                    file_id: id,
                });
            }
        };

    for (name, kind) in [
        ("cwd", HandleKind::Cwd),
        ("root", HandleKind::Root),
        ("exe", HandleKind::Exe),
    ] {
        match read_link_target(&base.join(name)) {
            Ok(Some(t)) => {
                if matcher.matches(&t.path, t.id, &t.chain) {
                    push(&mut uses, kind, t.path, t.id);
                }
            }
            Ok(None) => {}
            Err(ReadFailure::Gone) => return,
            Err(ReadFailure::Denied) => denied = true,
        }
    }

    match fs::read_dir(base.join("fd")) {
        Ok(entries) => {
            for entry in entries.flatten() {
                match read_link_target(&entry.path()) {
                    Ok(Some(t)) => {
                        if matcher.matches(&t.path, t.id, &t.chain) {
                            push(&mut uses, HandleKind::OpenFd, t.path, t.id);
                        }
                    }
                    // The descriptor was closed meanwhile, or is not a path.
                    Ok(None) | Err(ReadFailure::Gone) => {}
                    Err(ReadFailure::Denied) => denied = true,
                }
            }
        }
        Err(err) => match classify(&err) {
            ReadFailure::Gone => return,
            ReadFailure::Denied => denied = true,
        },
    }

    match fs::read(base.join("maps")) {
        Ok(content) => {
            for entry in parse_maps(&content) {
                if matcher.matches(&entry.path, entry.id, &[]) {
                    push(&mut uses, HandleKind::Mapping, entry.path, entry.id);
                }
            }
        }
        Err(err) => match classify(&err) {
            ReadFailure::Gone => return,
            ReadFailure::Denied => denied = true,
        },
    }

    if denied {
        report.unreadable.push(info.clone());
    }
    report.uses.extend(uses);
}

impl HandleProbe for LinuxHandleProbe {
    fn users_of(&self, roots: &[PathBuf]) -> io::Result<HandleReport> {
        let roots = resolve_roots(roots)?;
        let mut report = HandleReport::default();
        if roots.is_empty() {
            return Ok(report);
        }
        let matcher = Matcher {
            roots: &roots,
            opts: PathMatchOptions::platform_default(),
        };
        let uid = rustix::process::geteuid().as_raw();
        let me = i32::try_from(std::process::id()).unwrap_or(-1);
        for entry in fs::read_dir("/proc")? {
            let Ok(entry) = entry else { continue };
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<i32>().ok())
            else {
                continue;
            };
            if pid == me {
                continue;
            }
            scan_process(pid, uid, &matcher, &mut report);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stat_with_parentheses_in_name() {
        let line = b"1234 (my (odd) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 10 18446744073709551615";
        let f = parse_proc_stat(line).unwrap();
        assert_eq!(f.name, OsString::from("my (odd) name"));
        assert_eq!(f.state, 'S');
        assert_eq!(f.ppid, 1);
        assert_eq!(f.pgrp, 1234);
        assert_eq!(f.session, 1234);
        assert_eq!(f.start_time, 98765);
        assert!(parse_proc_stat(b"").is_none());
        assert!(parse_proc_stat(b"12 (x) S 1").is_none());
    }

    #[test]
    fn parses_status_uids() {
        let s = "Name:\tx\nUid:\t1000\t1001\t1000\t1000\nGid:\t1\t1\t1\t1\n";
        assert_eq!(parse_status_uids(s), Some((1000, 1001)));
        assert_eq!(parse_status_uids("Name:\tx\n"), None);
    }

    #[test]
    fn parses_maps_lines() {
        let content = b"55d0-55d1 r--p 00000000 08:01 131 /usr/bin/cat\n\
7f00-7f01 r-xp 00001000 fd:01 4242                       /home/u/my lib/x.so (deleted)\n\
7f02-7f03 rw-p 00000000 00:00 0 \n\
7ffd-7ffe rw-p 00000000 00:00 0                          [stack]\n";
        let entries = parse_maps(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].path, PathBuf::from("/usr/bin/cat"));
        assert_eq!(
            entries[0].id,
            Some(FileId {
                device: makedev(8, 1),
                inode: 131
            })
        );
        assert!(!entries[0].deleted);
        assert_eq!(entries[1].path, PathBuf::from("/home/u/my lib/x.so"));
        assert!(entries[1].deleted);
        assert_eq!(
            entries[1].id,
            Some(FileId {
                device: makedev(0xfd, 1),
                inode: 4242
            })
        );
    }

    #[test]
    fn makedev_matches_libc_encoding() {
        for (major, minor) in [(8, 1), (0xfd, 1), (0x123, 0x4_5678), (0, 0x17)] {
            let expected: u64 = libc::makedev(major, minor);
            assert_eq!(makedev(u64::from(major), u64::from(minor)), expected);
        }
    }

    #[test]
    fn maps_lists_own_executable_with_its_inode() {
        // The device in `maps` is the device of the backing inode. On overlayfs that is
        // the underlying layer, which differs from `stat`, so only the inode is compared.
        let content = fs::read("/proc/self/maps").unwrap();
        let entries = parse_maps(&content);
        let exe = fs::canonicalize("/proc/self/exe").unwrap();
        let entry = entries.iter().find(|e| e.path == exe).unwrap();
        let st = rfs::stat(&exe).unwrap();
        assert_eq!(entry.id.map(|id| id.inode), Some(stat_id(&st).inode));
    }

    #[test]
    fn empty_roots_report_nothing() {
        let report = LinuxHandleProbe.users_of(&[]).unwrap();
        assert!(report.uses.is_empty());
    }
}
