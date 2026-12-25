//! macOS process enumeration, identity, pipe inspection, and verified signalling (section 4.3).

use std::ffi::{CStr, OsString, c_void};
use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::OnceLock;

use runleash_core::traits::{
    CommandLine, PipeId, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable, RunMarker,
    Signal,
};
use runleash_core::tree::RUN_ID_ENV_VAR;

/// `PROC_ALL_PIDS` from `<libproc.h>`.
const PROC_ALL_PIDS: u32 = 1;
/// `PROC_PIDFDPIPEINFO` from `<sys/proc_info.h>`.
const PROC_PIDFDPIPEINFO: libc::c_int = 6;
/// Maximum retry rounds when growing `libproc` output buffers.
const MAX_BUFFER_RETRIES: usize = 8;
/// Fallback buffer size for `KERN_PROCARGS2` if `KERN_ARGMAX` cannot be queried.
const FALLBACK_ARGMAX: usize = 256 * 1024;

/// `struct proc_fileinfo` from `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

/// `struct pipe_info` from `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct PipeInfo {
    pipe_stat: libc::vinfo_stat,
    pipe_handle: u64,
    pipe_peerhandle: u64,
    pipe_status: i32,
    rfu_1: i32,
}

/// `struct pipe_fdinfo` from `<sys/proc_info.h>`.
#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct PipeFdInfo {
    pfi: ProcFileInfo,
    pipeinfo: PipeInfo,
}

/// Marker trait for `repr(C)` structs for which the all-zero bit pattern is valid.
///
/// # Safety
///
/// Implementors must be plain C structs composed solely of integer fields and
/// fixed-size arrays of integers where all-zero bytes represent a valid value.
unsafe trait Zeroable: Copy {}

// SAFETY: `proc_bsdinfo` contains only integer fields and fixed-size `c_char` arrays.
unsafe impl Zeroable for libc::proc_bsdinfo {}
// SAFETY: `proc_bsdshortinfo` contains only integer fields and a fixed-size `c_char` array.
unsafe impl Zeroable for libc::proc_bsdshortinfo {}
// SAFETY: `proc_fdinfo` contains only integer fields (`proc_fd` and `proc_fdtype`).
unsafe impl Zeroable for libc::proc_fdinfo {}
// SAFETY: `PipeFdInfo` contains only integer fields and `vinfo_stat` (all integers).
unsafe impl Zeroable for PipeFdInfo {}
// SAFETY: `timeval` contains only integer fields (`tv_sec` and `tv_usec`).
unsafe impl Zeroable for libc::timeval {}

fn zeroed<T: Zeroable>() -> T {
    // SAFETY: `T: Zeroable` guarantees all-zero bytes form a valid `T`.
    unsafe { MaybeUninit::<T>::zeroed().assume_init() }
}

fn clear_errno() {
    // SAFETY: `__error()` returns a valid, aligned pointer to the calling thread's
    // thread-local `errno` storage on macOS.
    unsafe {
        *libc::__error() = 0;
    }
}

fn c_size<T>() -> libc::c_int {
    libc::c_int::try_from(size_of::<T>()).unwrap_or(libc::c_int::MAX)
}

fn c_chars_to_os_string(chars: &[libc::c_char]) -> OsString {
    let bytes: Vec<u8> = chars
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    OsString::from_vec(bytes)
}

fn read_sysctl_string(name: &CStr) -> io::Result<String> {
    let mut len: libc::size_t = 0;
    // SAFETY: `name` is a valid NUL-terminated C string; passing null `oldp` queries
    // the required buffer length for this read-only sysctl.
    let rc =
        unsafe { libc::sysctlbyname(name.as_ptr(), ptr::null_mut(), &mut len, ptr::null_mut(), 0) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty sysctl string",
        ));
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `name` is NUL-terminated and `buf` holds `len` writable bytes.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    if let Some(nul) = buf.iter().position(|&b| b == 0) {
        buf.truncate(nul);
    }
    let text = String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 sysctl string"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty sysctl string",
        ));
    }
    Ok(trimmed.to_owned())
}

fn read_boottime_id() -> io::Result<String> {
    let mut tv: libc::timeval = zeroed();
    let mut len = size_of::<libc::timeval>();
    let name = c"kern.boottime";
    // SAFETY: `name` is NUL-terminated and `tv` is a writable `libc::timeval` of size `len`.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut tv as *mut libc::timeval).cast::<c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if len < size_of::<libc::timeval>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short kern.boottime sysctl result",
        ));
    }
    Ok(format!("{}.{}", tv.tv_sec, tv.tv_usec))
}

/// Reads `kern.bootsessionuuid` (falling back to `kern.boottime`) for cross-boot
/// state invalidation (sections 4.3 and 4.5).
pub fn boot_id() -> io::Result<String> {
    if let Ok(uuid) = read_sysctl_string(c"kern.bootsessionuuid") {
        return Ok(uuid);
    }
    read_boottime_id()
}

/// Returns the kernel pipe identity (`pipe_handle`, with device 0) for an open pipe
/// descriptor held by the current process (sections 4.2 and 4.3).
pub fn pipe_id_for_fd<Fd: AsFd>(fd: Fd) -> io::Result<PipeId> {
    let pid = libc::c_int::try_from(std::process::id())
        .map_err(|_| io::Error::other("current pid exceeds c_int"))?;
    let mut info: PipeFdInfo = zeroed();
    clear_errno();
    // SAFETY: `info` is a valid, properly sized `PipeFdInfo` buffer for `PROC_PIDFDPIPEINFO`.
    let got = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd.as_fd().as_raw_fd(),
            PROC_PIDFDPIPEINFO,
            (&mut info as *mut PipeFdInfo).cast::<c_void>(),
            c_size::<PipeFdInfo>(),
        )
    };
    if got < c_size::<PipeFdInfo>() {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file descriptor is not a pipe",
            ));
        }
        return Err(err);
    }
    if info.pipeinfo.pipe_handle == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "kernel returned zero pipe_handle",
        ));
    }
    Ok(PipeId {
        device: 0,
        id: info.pipeinfo.pipe_handle,
    })
}

fn list_all_pids() -> io::Result<Vec<libc::pid_t>> {
    clear_errno();
    // SAFETY: Passing a null buffer with size 0 queries the required buffer size in bytes.
    let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, ptr::null_mut(), 0) };
    if needed <= 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(0) {
            return Err(err);
        }
        return Ok(Vec::new());
    }
    let mut capacity = usize::try_from(needed).unwrap_or(0) / size_of::<libc::pid_t>() + 64;
    for _ in 0..MAX_BUFFER_RETRIES {
        let mut pids: Vec<libc::pid_t> = vec![0; capacity];
        let bytes = capacity
            .checked_mul(size_of::<libc::pid_t>())
            .and_then(|b| libc::c_int::try_from(b).ok())
            .ok_or_else(|| io::Error::other("process list buffer size overflow"))?;
        clear_errno();
        // SAFETY: `pids` holds `capacity` initialized `pid_t` elements and `bytes` is its
        // exact byte length, so the kernel writes only within the allocated buffer.
        let got = unsafe {
            libc::proc_listpids(PROC_ALL_PIDS, 0, pids.as_mut_ptr().cast::<c_void>(), bytes)
        };
        if got <= 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(0) {
                return Err(err);
            }
            return Ok(Vec::new());
        }
        if got >= bytes {
            capacity = capacity
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("process list buffer size overflow"))?;
            continue;
        }
        let count = usize::try_from(got).unwrap_or(0) / size_of::<libc::pid_t>();
        pids.truncate(count);
        pids.retain(|&p| p > 0);
        return Ok(pids);
    }
    Err(io::Error::other(
        "process list kept outgrowing buffer after retries",
    ))
}

fn list_fds(pid: i32) -> Result<Vec<libc::proc_fdinfo>, ProbeError> {
    clear_errno();
    // SAFETY: Passing a null buffer with size 0 queries the required byte size for FD listing.
    let needed = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, ptr::null_mut(), 0) };
    if needed <= 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ESRCH) => Err(ProbeError::Gone),
            Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
            Some(0) => Ok(Vec::new()),
            _ => Err(ProbeError::Other(err)),
        };
    }

    let mut capacity = usize::try_from(needed).unwrap_or(0) / size_of::<libc::proc_fdinfo>() + 32;
    for _ in 0..MAX_BUFFER_RETRIES {
        let mut fds: Vec<libc::proc_fdinfo> = vec![zeroed(); capacity];
        let bytes = capacity
            .checked_mul(size_of::<libc::proc_fdinfo>())
            .and_then(|b| libc::c_int::try_from(b).ok())
            .ok_or_else(|| ProbeError::Other(io::Error::other("fd list buffer size overflow")))?;
        clear_errno();
        // SAFETY: `fds` holds `capacity` initialized `proc_fdinfo` entries and `bytes` is
        // its exact byte length, so the kernel writes only inside `fds`.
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
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH) => Err(ProbeError::Gone),
                Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
                Some(0) => Ok(Vec::new()),
                _ => Err(ProbeError::Other(err)),
            };
        }
        if got >= bytes {
            capacity = capacity.checked_mul(2).ok_or_else(|| {
                ProbeError::Other(io::Error::other("fd list buffer size overflow"))
            })?;
            continue;
        }
        let count = usize::try_from(got).unwrap_or(0) / size_of::<libc::proc_fdinfo>();
        fds.truncate(count);
        return Ok(fds);
    }

    Err(ProbeError::Other(io::Error::other(
        "fd list kept outgrowing buffer after retries",
    )))
}

fn read_proc_info(pid: i32) -> Result<ProcInfo, ProbeError> {
    if pid <= 0 {
        return Err(ProbeError::Gone);
    }

    let mut short: libc::proc_bsdshortinfo = zeroed();
    clear_errno();
    // SAFETY: `short` is a valid `proc_bsdshortinfo` buffer; passing non-zero `arg = 1`
    // ensures zombies are still reported instead of looking missing (section 4.3).
    let got_short = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDT_SHORTBSDINFO,
            1,
            (&mut short as *mut libc::proc_bsdshortinfo).cast::<c_void>(),
            c_size::<libc::proc_bsdshortinfo>(),
        )
    };
    if got_short < c_size::<libc::proc_bsdshortinfo>() {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ESRCH | 0) => Err(ProbeError::Gone),
            Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
            _ => Err(ProbeError::Other(err)),
        };
    }

    let mut full: libc::proc_bsdinfo = zeroed();
    clear_errno();
    // SAFETY: `full` is a valid `proc_bsdinfo` buffer; passing non-zero `arg = 1` keeps
    // zombies visible. This call is denied for other users' processes, in which case
    // `start` remains `None` (section 4.3).
    let got_full = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            1,
            (&mut full as *mut libc::proc_bsdinfo).cast::<c_void>(),
            c_size::<libc::proc_bsdinfo>(),
        )
    };

    let (start, name) = if got_full >= c_size::<libc::proc_bsdinfo>() {
        let start_us = full
            .pbi_start_tvsec
            .saturating_mul(1_000_000)
            .saturating_add(full.pbi_start_tvusec);
        let full_name = c_chars_to_os_string(&full.pbi_name);
        let chosen_name = if full_name.is_empty() {
            c_chars_to_os_string(&short.pbsi_comm)
        } else {
            full_name
        };
        (Some(start_us), chosen_name)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Err(ProbeError::Gone);
        }
        (None, c_chars_to_os_string(&short.pbsi_comm))
    };

    // SAFETY: `getsid` is a standard POSIX query with no pointer arguments; failure for a
    // zombie or vanished process returns -1 and is mapped to 0.
    let raw_sid = unsafe { libc::getsid(pid) };
    let sid = if raw_sid < 0 { 0 } else { raw_sid };

    Ok(ProcInfo {
        id: ProcId { pid, start },
        ppid: i32::try_from(short.pbsi_ppid).unwrap_or(0),
        pgid: i32::try_from(short.pbsi_pgid).unwrap_or(0),
        sid,
        uid: short.pbsi_uid,
        name,
        zombie: short.pbsi_status == libc::SZOMB,
    })
}

fn query_argmax() -> usize {
    static ARGMAX: OnceLock<usize> = OnceLock::new();
    *ARGMAX.get_or_init(|| {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut argmax: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>();
        // SAFETY: `mib` has 2 elements and `argmax` has size `len`; read-only `sysctl` query.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut argmax as *mut libc::c_int).cast::<c_void>(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 {
            usize::try_from(argmax)
                .ok()
                .filter(|&n| n >= 4096)
                .unwrap_or(FALLBACK_ARGMAX)
        } else {
            FALLBACK_ARGMAX
        }
    })
}

fn read_procargs2(pid: i32) -> Result<Vec<u8>, ProbeError> {
    let mut buf = vec![0u8; query_argmax()];
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len = buf.len();
    // SAFETY: `mib` has 3 elements and `buf` is a writable allocation of `len` bytes.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut len,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ESRCH | libc::EINVAL) => Err(ProbeError::Gone),
            Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
            _ => Err(ProbeError::Other(err)),
        };
    }
    buf.truncate(len);
    Ok(buf)
}

fn read_pid_path(pid: i32) -> Option<PathBuf> {
    let cap = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).unwrap_or(4096);
    let mut buf = vec![0u8; cap];
    let cap_u32 = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    // SAFETY: `buf` is a writable allocation of `cap_u32` bytes.
    let got = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), cap_u32) };
    if got <= 0 {
        return None;
    }
    let len = usize::try_from(got).ok()?;
    buf.truncate(len.min(buf.len()));
    if buf.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsString::from_vec(buf)))
}

/// Parsed fields extracted from a macOS `KERN_PROCARGS2` sysctl buffer.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParsedProcArgs {
    pub exe: Option<PathBuf>,
    pub args: Vec<OsString>,
    pub env_entries: Vec<Vec<u8>>,
}

/// Parses raw bytes returned by `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`.
///
/// Layout: `[argc: i32][exec_path\0][\0... padding][argv[0]\0 ... argv[argc-1]\0][envp...]`.
/// For restricted Apple platform binaries on modern macOS, nothing follows `argv`
/// (or only NUL bytes follow), yielding an empty `env_entries` vector.
#[must_use]
pub fn parse_procargs2(bytes: &[u8]) -> Option<ParsedProcArgs> {
    if bytes.len() < 4 {
        return None;
    }
    let argc_raw = i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let argc = usize::try_from(argc_raw).ok()?;

    let mut pos = 4usize;

    // 1. Saved executable path, NUL-terminated.
    let exec_end = bytes[pos..]
        .iter()
        .position(|&b| b == 0)
        .map_or(bytes.len(), |off| pos + off);
    let exe = if exec_end > pos {
        Some(PathBuf::from(OsString::from_vec(
            bytes[pos..exec_end].to_vec(),
        )))
    } else {
        None
    };
    pos = exec_end;

    // 2. Skip NUL padding between exec_path and argv[0].
    while pos < bytes.len() && bytes[pos] == 0 {
        pos += 1;
    }

    // 3. Read `argc` NUL-terminated argv strings (preserving empty arguments).
    let mut args = Vec::with_capacity(argc.min(1024));
    for _ in 0..argc {
        if pos >= bytes.len() {
            break;
        }
        let arg_end = bytes[pos..]
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes.len(), |off| pos + off);
        args.push(OsString::from_vec(bytes[pos..arg_end].to_vec()));
        pos = if arg_end < bytes.len() {
            arg_end + 1
        } else {
            bytes.len()
        };
    }

    // 4. Read environment entries after argv. Skip any alignment NULs, then collect
    // NUL-terminated `KEY=VALUE` entries until an empty entry or end of buffer.
    while pos < bytes.len() && bytes[pos] == 0 {
        pos += 1;
    }
    let mut env_entries = Vec::new();
    while pos < bytes.len() {
        let entry_end = bytes[pos..]
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes.len(), |off| pos + off);
        let entry = &bytes[pos..entry_end];
        if entry.is_empty() {
            break;
        }
        if entry
            .iter()
            .position(|&b| b == b'=')
            .is_some_and(|eq| eq > 0)
        {
            env_entries.push(entry.to_vec());
        }
        pos = if entry_end < bytes.len() {
            entry_end + 1
        } else {
            bytes.len()
        };
    }

    Some(ParsedProcArgs {
        exe,
        args,
        env_entries,
    })
}

/// Extracts `var_name` from parsed `KERN_PROCARGS2` environment entries.
///
/// An empty environment is always reported as `RunMarker::Unreadable`, never `Absent`
/// (sections 4.2 and 4.3).
#[must_use]
pub fn marker_from_procargs2(parsed: &ParsedProcArgs, var_name: &[u8]) -> RunMarker {
    if parsed.env_entries.is_empty() {
        return RunMarker::Unreadable;
    }
    for entry in &parsed.env_entries {
        if entry.len() > var_name.len()
            && entry.starts_with(var_name)
            && entry[var_name.len()] == b'='
        {
            return RunMarker::Value(OsString::from_vec(entry[var_name.len() + 1..].to_vec()));
        }
    }
    RunMarker::Absent
}

/// macOS `ProcessTable` implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsProcessTable;

impl MacOsProcessTable {
    fn verify_identity(&self, id: ProcId) -> Result<ProcInfo, ProbeError> {
        if id.pid <= 0 || id.start.is_none() {
            return Err(ProbeError::Denied);
        }
        let info = self.lookup(id.pid)?;
        if info.id != id {
            return Err(ProbeError::Gone);
        }
        Ok(info)
    }
}

impl ProcessTable for MacOsProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
        let pids = list_all_pids()?;
        let mut procs = Vec::with_capacity(pids.len());
        for pid in pids {
            match read_proc_info(pid) {
                Ok(info) => procs.push(info),
                Err(ProbeError::Gone | ProbeError::Denied | ProbeError::Other(_)) => {}
            }
        }
        Ok(procs)
    }

    fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
        read_proc_info(pid)
    }

    fn run_marker(&self, id: ProcId) -> RunMarker {
        if self.verify_identity(id).is_err() {
            return RunMarker::Unreadable;
        }
        let Ok(bytes) = read_procargs2(id.pid) else {
            return RunMarker::Unreadable;
        };
        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return RunMarker::Unreadable,
            Err(ProbeError::Denied) => return RunMarker::Unreadable,
            _ => {}
        }
        let Some(parsed) = parse_procargs2(&bytes) else {
            return RunMarker::Unreadable;
        };
        marker_from_procargs2(&parsed, RUN_ID_ENV_VAR.as_bytes())
    }

    fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError> {
        self.verify_identity(id)?;
        if pipes.is_empty() {
            return Ok(false);
        }

        let fds = list_fds(id.pid)?;
        let pipe_fdtype = u32::try_from(libc::PROX_FDTYPE_PIPE).unwrap_or(6);
        let mut matched = false;
        for fd_info in fds {
            if fd_info.proc_fdtype != pipe_fdtype {
                continue;
            }
            let mut info: PipeFdInfo = zeroed();
            clear_errno();
            // SAFETY: `info` is a valid `PipeFdInfo` buffer for `PROC_PIDFDPIPEINFO`.
            let got = unsafe {
                libc::proc_pidfdinfo(
                    id.pid,
                    fd_info.proc_fd,
                    PROC_PIDFDPIPEINFO,
                    (&mut info as *mut PipeFdInfo).cast::<c_void>(),
                    c_size::<PipeFdInfo>(),
                )
            };
            if got >= c_size::<PipeFdInfo>() && info.pipeinfo.pipe_handle != 0 {
                let candidate = PipeId {
                    device: 0,
                    id: info.pipeinfo.pipe_handle,
                };
                if pipes.contains(&candidate) {
                    matched = true;
                    break;
                }
            }
        }

        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return Err(ProbeError::Gone),
            Err(ProbeError::Denied) => return Err(ProbeError::Gone),
            _ => {}
        }
        Ok(matched)
    }

    fn command(&self, id: ProcId) -> Option<CommandLine> {
        if self.verify_identity(id).is_err() {
            return None;
        }
        let parsed = read_procargs2(id.pid)
            .ok()
            .and_then(|bytes| parse_procargs2(&bytes));
        let mut exe = parsed.as_ref().and_then(|p| p.exe.clone());
        let args = parsed.map(|p| p.args).unwrap_or_default();
        if exe.is_none() {
            exe = read_pid_path(id.pid);
        }

        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return None,
            Err(ProbeError::Denied) => return None,
            _ => {}
        }
        if exe.is_none() && args.is_empty() {
            return None;
        }
        Some(CommandLine { exe, args })
    }
}

fn to_libc_signal(signal: Signal) -> libc::c_int {
    match signal {
        Signal::Interrupt => libc::SIGINT,
        Signal::Terminate => libc::SIGTERM,
        Signal::Continue => libc::SIGCONT,
        Signal::Stop => libc::SIGSTOP,
        Signal::Kill => libc::SIGKILL,
    }
}

/// macOS `ProcessControl` implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsProcessControl;

impl ProcessControl for MacOsProcessControl {
    fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
        if pgid <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to signal invalid process group",
            ));
        }
        // SAFETY: `pgid > 1` is validated above and `to_libc_signal` produces a valid POSIX
        // signal number.
        let rc = unsafe { libc::killpg(pgid, to_libc_signal(signal)) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError> {
        if id.pid <= 1 || id.start.is_none() {
            return Err(ProbeError::Denied);
        }
        let info = MacOsProcessTable.lookup(id.pid)?;
        if info.id != id {
            return Err(ProbeError::Gone);
        }
        // SAFETY: Identity (`pid` + start time) was just verified above, `id.pid > 1`, and
        // `to_libc_signal` returns a valid POSIX signal number.
        let rc = unsafe { libc::kill(id.pid, to_libc_signal(signal)) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH) => Err(ProbeError::Gone),
                Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
                _ => Err(ProbeError::Other(err)),
            };
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::process::{Child, Command, Stdio};

    use super::*;

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn build_procargs2(exec: &[u8], args: &[&[u8]], env: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        let argc = i32::try_from(args.len()).unwrap();
        buf.extend_from_slice(&argc.to_ne_bytes());
        buf.extend_from_slice(exec);
        buf.extend_from_slice(b"\0\0\0\0");
        for arg in args {
            buf.extend_from_slice(arg);
            buf.push(0);
        }
        for e in env {
            buf.extend_from_slice(e);
            buf.push(0);
        }
        buf
    }

    #[test]
    fn parse_procargs2_handles_withheld_environment_as_unreadable() {
        let raw = build_procargs2(b"/bin/sleep", &[b"/bin/sleep", b"30"], &[]);
        let parsed = parse_procargs2(&raw).unwrap();
        assert_eq!(parsed.exe, Some(PathBuf::from("/bin/sleep")));
        assert_eq!(
            parsed.args,
            vec![OsString::from("/bin/sleep"), OsString::from("30")]
        );
        assert!(parsed.env_entries.is_empty());
        assert_eq!(
            marker_from_procargs2(&parsed, RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Unreadable
        );
    }

    #[test]
    fn parse_procargs2_extracts_marker_and_absent() {
        let with_marker = build_procargs2(
            b"/usr/local/bin/tool",
            &[b"tool", b"--flag", b""],
            &[b"PATH=/usr/bin", b"RUNLEASH_RUN_ID=run-mac-1"],
        );
        let parsed = parse_procargs2(&with_marker).unwrap();
        assert_eq!(parsed.args.len(), 3);
        assert_eq!(parsed.args[2].as_os_str(), OsStr::new(""));
        assert_eq!(
            marker_from_procargs2(&parsed, RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Value(OsString::from("run-mac-1"))
        );

        let without_marker = build_procargs2(
            b"/usr/local/bin/tool",
            &[b"tool"],
            &[b"PATH=/usr/bin", b"HOME=/Users/dev"],
        );
        let parsed_no = parse_procargs2(&without_marker).unwrap();
        assert_eq!(
            marker_from_procargs2(&parsed_no, RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Absent
        );
    }

    #[test]
    fn live_lookup_snapshot_and_signal_against_bin_sleep() {
        let table = MacOsProcessTable;
        let ctl = MacOsProcessControl;

        let child = ChildGuard(
            Command::new("/bin/sleep")
                .arg("30")
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn /bin/sleep"),
        );
        let pid = i32::try_from(child.0.id()).unwrap();

        let info = table.lookup(pid).expect("lookup /bin/sleep");
        assert_eq!(info.id.pid, pid);
        assert!(info.id.start.is_some());
        assert!(!info.zombie);

        let snap = table.snapshot().expect("snapshot");
        assert!(snap.iter().any(|p| p.id == info.id));

        let cmd = table.command(info.id).expect("command");
        assert!(!cmd.args.is_empty());

        // Wrong start time must not signal the child.
        let wrong_id = ProcId {
            pid,
            start: Some(info.id.start.unwrap().wrapping_add(1)),
        };
        assert!(matches!(
            ctl.signal_process(wrong_id, Signal::Kill),
            Err(ProbeError::Gone)
        ));

        // Missing start time must be denied.
        assert!(matches!(
            ctl.signal_process(ProcId { pid, start: None }, Signal::Kill),
            Err(ProbeError::Denied)
        ));

        ctl.signal_process(info.id, Signal::Kill)
            .expect("signal child");
        drop(child);
    }

    #[test]
    fn boot_id_reads_non_empty_string() {
        let id = boot_id().expect("read boot_id");
        assert!(!id.is_empty());
    }
}
