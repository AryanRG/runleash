//! macOS open-handle and memory-mapping probe (section 4.3).
//!
//! 1. List processes of the current user with `proc_listpids(PROC_UID_ONLY)`.
//! 2. Read the working directory and root with `PROC_PIDVNODEPATHINFO`.
//! 3. Read the executable with `proc_pidpath`.
//! 4. List descriptors with `PROC_PIDLISTFDS`, then resolve vnodes with
//!    `proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO)`.
//! 5. Walk memory mappings with `PROC_PIDREGIONPATHINFO`. A loaded module keeps its
//!    mapping after its descriptor is closed, so this step is required.
//!
//! Paths are compared by component (case-insensitively), and vnode device and inode are
//! compared with the roots. `lsof` is not needed at run time. The calling process is
//! never reported.

use std::collections::HashSet;
use std::ffi::{OsStr, c_void};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use runleash_core::paths::{PathMatchOptions, path_components_inside};
use runleash_core::traits::{
    FileId, HandleKind, HandleProbe, HandleReport, HandleUse, ProcId, ProcInfo,
};

use crate::macos::fs::{c_chars_to_path, canonical_case_path};
use crate::unix::safe_fs::stat_id;

/// `PROC_UID_ONLY` from `<sys/proc_info.h>`.
const PROC_UID_ONLY: u32 = 4;
/// `PROC_PIDFDVNODEPATHINFO` from `<sys/proc_info.h>`.
const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
/// Upper bound on regions inspected per process.
const MAX_REGIONS: usize = 200_000;

/// `struct proc_fileinfo` from `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

/// `struct vnode_fdinfowithpath` from `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeFdInfoWithPath {
    pfi: ProcFileInfo,
    pvip: libc::vnode_info_path,
}

/// macOS `HandleProbe` backed by `libproc` APIs.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsHandleProbe;

#[derive(Clone, Debug)]
struct Root {
    path: PathBuf,
    id: FileId,
}

fn resolve_roots(roots: &[PathBuf]) -> io::Result<Vec<Root>> {
    let mut out = Vec::new();
    for root in roots {
        let path = match std::fs::canonicalize(root) {
            Ok(p) => p,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let path = canonical_case_path(&path)?;
        let st = rustix::fs::stat(&path).map_err(io::Error::from)?;
        out.push(Root {
            path,
            id: stat_id(&st),
        });
    }
    Ok(out)
}

/// Returns a zero-initialized plain C struct.
fn zeroed<T: Copy>() -> T {
    // SAFETY: only used for `repr(C)` libproc structs made of integers and integer
    // arrays, for which the all-zero bit pattern is a valid value.
    unsafe { MaybeUninit::<T>::zeroed().assume_init() }
}

fn c_size<T>() -> libc::c_int {
    libc::c_int::try_from(size_of::<T>()).unwrap_or(libc::c_int::MAX)
}

fn vnode_path(vip: &libc::vnode_info_path) -> Option<PathBuf> {
    c_chars_to_path(vip.vip_path.iter().flatten())
}

fn vnode_id(vip: &libc::vnode_info_path) -> FileId {
    FileId {
        device: u64::from(vip.vip_vi.vi_stat.vst_dev),
        inode: vip.vip_vi.vi_stat.vst_ino,
    }
}

fn list_user_pids(uid: u32) -> io::Result<Vec<libc::pid_t>> {
    // SAFETY: a null buffer with size 0 asks only for the required size in bytes.
    let needed = unsafe { libc::proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut capacity = usize::try_from(needed).unwrap_or(0) / size_of::<libc::pid_t>() + 64;
    for _ in 0..8 {
        let mut pids: Vec<libc::pid_t> = vec![0; capacity];
        let bytes = libc::c_int::try_from(capacity * size_of::<libc::pid_t>())
            .map_err(|_| io::Error::other("process list too large"))?;
        // SAFETY: `pids` holds `capacity` initialized entries, and `bytes` is exactly
        // that size, so the kernel writes only inside the buffer.
        let got = unsafe {
            libc::proc_listpids(
                PROC_UID_ONLY,
                uid,
                pids.as_mut_ptr().cast::<c_void>(),
                bytes,
            )
        };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = usize::try_from(got).unwrap_or(0) / size_of::<libc::pid_t>();
        if count >= capacity {
            capacity = capacity.saturating_mul(2);
            continue;
        }
        pids.truncate(count);
        pids.retain(|p| *p > 0);
        return Ok(pids);
    }
    Err(io::Error::other("process list kept growing"))
}

/// Calls `proc_pidinfo` for a fixed-size struct. Returns `None` with `errno` set on failure.
fn pidinfo<T: Copy>(pid: libc::pid_t, flavor: libc::c_int, arg: u64) -> Result<T, io::Error> {
    let mut value: T = zeroed();
    // SAFETY: `value` is a properly sized and aligned buffer for `T`, and the size passed
    // is `size_of::<T>()`, so the kernel writes only inside it.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            flavor,
            arg,
            std::ptr::from_mut(&mut value).cast::<c_void>(),
            c_size::<T>(),
        )
    };
    if got == c_size::<T>() {
        Ok(value)
    } else if got <= 0 {
        Err(io::Error::last_os_error())
    } else {
        Err(io::Error::other("short proc_pidinfo result"))
    }
}

fn c_name(chars: &[libc::c_char]) -> std::ffi::OsString {
    c_chars_to_path(chars.iter())
        .map(PathBuf::into_os_string)
        .unwrap_or_default()
}

fn proc_info(pid: libc::pid_t) -> Result<ProcInfo, io::Error> {
    // SAFETY: `getsid` has no memory-safety preconditions.
    let sid = unsafe { libc::getsid(pid) };
    match pidinfo::<libc::proc_bsdinfo>(pid, libc::PROC_PIDTBSDINFO, 1) {
        Ok(bsd) => {
            let name = if bsd.pbi_name[0] != 0 {
                c_name(&bsd.pbi_name)
            } else {
                c_name(&bsd.pbi_comm)
            };
            Ok(ProcInfo {
                id: ProcId {
                    pid,
                    start: Some(
                        bsd.pbi_start_tvsec
                            .saturating_mul(1_000_000)
                            .saturating_add(bsd.pbi_start_tvusec),
                    ),
                },
                ppid: i32::try_from(bsd.pbi_ppid).unwrap_or(0),
                pgid: i32::try_from(bsd.pbi_pgid).unwrap_or(0),
                sid,
                uid: bsd.pbi_uid,
                name,
                zombie: bsd.pbi_status == libc::SZOMB,
            })
        }
        Err(_) => {
            let short = pidinfo::<libc::proc_bsdshortinfo>(pid, libc::PROC_PIDT_SHORTBSDINFO, 1)?;
            Ok(ProcInfo {
                id: ProcId { pid, start: None },
                ppid: i32::try_from(short.pbsi_ppid).unwrap_or(0),
                pgid: i32::try_from(short.pbsi_pgid).unwrap_or(0),
                sid,
                uid: short.pbsi_uid,
                name: c_name(&short.pbsi_comm),
                zombie: short.pbsi_status == libc::SZOMB,
            })
        }
    }
}

fn is_gone(err: &io::Error) -> bool {
    err.raw_os_error() == Some(libc::ESRCH)
}

struct Matcher<'a> {
    roots: &'a [Root],
    opts: PathMatchOptions,
}

impl Matcher<'_> {
    fn matches(&self, path: &Path, id: Option<FileId>) -> bool {
        self.roots
            .iter()
            .any(|root| path_components_inside(path, &root.path, self.opts) || id == Some(root.id))
    }
}

struct Collector<'a> {
    info: &'a ProcInfo,
    matcher: &'a Matcher<'a>,
    seen: HashSet<(HandleKind, PathBuf)>,
    uses: Vec<HandleUse>,
}

impl Collector<'_> {
    fn offer(&mut self, kind: HandleKind, path: Option<PathBuf>, id: Option<FileId>) {
        let Some(path) = path else { return };
        if !self.matcher.matches(&path, id) {
            return;
        }
        if self.seen.insert((kind, path.clone())) {
            self.uses.push(HandleUse {
                proc: self.info.clone(),
                path,
                kind,
                file_id: id,
            });
        }
    }
}

fn exe_path(pid: libc::pid_t) -> Option<PathBuf> {
    let size = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).unwrap_or(4096);
    let mut buf = vec![0u8; size];
    let len = u32::try_from(size).unwrap_or(4096);
    // SAFETY: `buf` has `len` writable bytes. `proc_pidpath` writes at most that many.
    let got = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), len) };
    let got = usize::try_from(got).ok().filter(|g| *g > 0)?;
    buf.truncate(got);
    Some(PathBuf::from(OsStr::from_bytes(&buf)))
}

fn list_fds(pid: libc::pid_t) -> Result<Vec<libc::proc_fdinfo>, io::Error> {
    // SAFETY: a null buffer with size 0 asks only for the required size in bytes.
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(io::Error::last_os_error());
    }
    let capacity = usize::try_from(needed).unwrap_or(0) / size_of::<libc::proc_fdinfo>() + 32;
    let mut fds: Vec<libc::proc_fdinfo> = vec![zeroed(); capacity];
    let bytes = libc::c_int::try_from(capacity * size_of::<libc::proc_fdinfo>())
        .map_err(|_| io::Error::other("descriptor list too large"))?;
    // SAFETY: `fds` holds `capacity` initialized entries, and `bytes` is exactly that
    // size, so the kernel writes only inside the buffer.
    let got = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    };
    if got <= 0 {
        return Err(io::Error::last_os_error());
    }
    fds.truncate(usize::try_from(got).unwrap_or(0) / size_of::<libc::proc_fdinfo>());
    Ok(fds)
}

fn fd_vnode(pid: libc::pid_t, fd: i32) -> Option<VnodeFdInfoWithPath> {
    let mut info: VnodeFdInfoWithPath = zeroed();
    // SAFETY: `info` is a properly sized and aligned `vnode_fdinfowithpath`, and its
    // exact size is passed, so the kernel writes only inside it.
    let got = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDVNODEPATHINFO,
            std::ptr::from_mut(&mut info).cast::<c_void>(),
            c_size::<VnodeFdInfoWithPath>(),
        )
    };
    (got == c_size::<VnodeFdInfoWithPath>()).then_some(info)
}

/// Inspects one process. Denied steps mark it unreadable.
fn scan_process(pid: libc::pid_t, matcher: &Matcher<'_>, report: &mut HandleReport) {
    let info = match proc_info(pid) {
        Ok(info) => info,
        Err(err) if is_gone(&err) => return,
        Err(_) => return,
    };
    if info.zombie {
        return;
    }
    let mut denied = false;
    let mut c = Collector {
        info: &info,
        matcher,
        seen: HashSet::new(),
        uses: Vec::new(),
    };

    match pidinfo::<libc::proc_vnodepathinfo>(pid, libc::PROC_PIDVNODEPATHINFO, 0) {
        Ok(vpi) => {
            c.offer(
                HandleKind::Cwd,
                vnode_path(&vpi.pvi_cdir),
                Some(vnode_id(&vpi.pvi_cdir)),
            );
            c.offer(
                HandleKind::Root,
                vnode_path(&vpi.pvi_rdir),
                Some(vnode_id(&vpi.pvi_rdir)),
            );
        }
        Err(err) if is_gone(&err) => return,
        Err(_) => denied = true,
    }

    match exe_path(pid) {
        Some(path) => c.offer(HandleKind::Exe, Some(path), None),
        None => denied = true,
    }

    match list_fds(pid) {
        Ok(fds) => {
            let vnode_type = u32::try_from(libc::PROX_FDTYPE_VNODE).unwrap_or(1);
            for fd in fds.iter().filter(|f| f.proc_fdtype == vnode_type) {
                if let Some(v) = fd_vnode(pid, fd.proc_fd) {
                    c.offer(
                        HandleKind::OpenFd,
                        vnode_path(&v.pvip),
                        Some(vnode_id(&v.pvip)),
                    );
                }
            }
        }
        Err(err) if is_gone(&err) => return,
        Err(_) => denied = true,
    }

    let mut address: u64 = 0;
    for index in 0..MAX_REGIONS {
        match pidinfo::<libc::proc_regionwithpathinfo>(pid, libc::PROC_PIDREGIONPATHINFO, address) {
            Ok(region) => {
                let vip = &region.prp_vip;
                if let Some(path) = vnode_path(vip) {
                    c.offer(HandleKind::Mapping, Some(path), Some(vnode_id(vip)));
                }
                let next = region
                    .prp_prinfo
                    .pri_address
                    .saturating_add(region.prp_prinfo.pri_size);
                if next <= address {
                    break;
                }
                address = next;
            }
            Err(err) => {
                // The walk ends with an error past the last region. A failure on the
                // very first call means the mappings could not be read at all.
                if index == 0 && is_gone(&err) {
                    return;
                }
                if index == 0 && err.raw_os_error() == Some(libc::EPERM) {
                    denied = true;
                }
                break;
            }
        }
    }

    let uses = c.uses;
    if denied {
        report.unreadable.push(info.clone());
    }
    report.uses.extend(uses);
}

impl HandleProbe for MacOsHandleProbe {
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
        let me = libc::pid_t::try_from(std::process::id()).unwrap_or(-1);
        for pid in list_user_pids(uid)? {
            if pid == me {
                continue;
            }
            scan_process(pid, &matcher, &mut report);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_the_sdk() {
        // `sizeof(struct proc_fileinfo)` is 24 and `sizeof(struct vnode_info_path)` is
        // 1176 in the macOS SDK.
        assert_eq!(size_of::<ProcFileInfo>(), 24);
        assert_eq!(size_of::<libc::vnode_info_path>(), 1176);
        assert_eq!(size_of::<VnodeFdInfoWithPath>(), 1200);
    }

    #[test]
    fn lists_own_pid() {
        let uid = rustix::process::geteuid().as_raw();
        let pids = list_user_pids(uid).unwrap();
        let me = libc::pid_t::try_from(std::process::id()).unwrap();
        assert!(pids.contains(&me));
    }

    #[test]
    fn empty_roots_report_nothing() {
        let report = MacOsHandleProbe.users_of(&[]).unwrap();
        assert!(report.uses.is_empty());
    }
}
