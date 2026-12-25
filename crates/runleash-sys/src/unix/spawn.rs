//! Workload and guardian process spawning, waitid/waitpid wrappers, and descriptor
//! helpers (sections 3.3.4, 3.3.6, 4.6, and 5.2).
//!
//! Between `fork` and `execve`, only async-signal-safe syscalls are invoked and no heap
//! allocations occur. Every descriptor created here has `FD_CLOEXEC` set; only the
//! child's explicit stdio descriptors (for workloads) or the four fixed guardian
//! descriptors (`3..=6`) clear `FD_CLOEXEC` via `dup2` immediately before `execve`.

use core::fmt;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use runleash_core::traits::{FileId, PipeId};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{self as rfs, Mode, OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_setfd, read, write};
use rustix::process::{Pid, Signal as RustixSignal, WaitId, WaitOptions, WaitidOptions};

use crate::unix::safe_fs::{mode_from_u32, stat_id};

/// Fixed inherited descriptor numbers in the hidden `runleash guardian` process (section 4.6).
pub const GUARDIAN_CTRL_READ_FD: RawFd = 3;
pub const GUARDIAN_READY_WRITE_FD: RawFd = 4;
pub const GUARDIAN_SLOT_LOCK_FD: RawFd = 5;
pub const GUARDIAN_RUN_LOCK_FD: RawFd = 6;

/// Minimum FD number used when duplicating parent descriptors prior to `fork()` so
/// child `dup2` into `0..=6` can never overwrite a source or reporting descriptor.
const SAFE_TEMP_FD_BASE: RawFd = 10;

/// Exec result pipe stage: setup failed prior to `execve` (maps to `INTERNAL`, exit 125).
const STAGE_SETUP: u32 = 1;
/// Exec result pipe stage: `execve` failed (maps to `SPAWN_FAILED`, exit 127/126).
const STAGE_EXEC: u32 = 2;

/// Linux `statfs.f_type` magic values for in-memory filesystems (section 3.3.4).
#[cfg(target_os = "linux")]
const LINUX_TMPFS_MAGIC: u64 = 0x0102_1994;
#[cfg(target_os = "linux")]
const LINUX_RAMFS_MAGIC: u64 = 0x8584_58F6;

/// Creates a Unix pipe with `FD_CLOEXEC` set on both descriptors.
pub fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read_end, write_end) = rustix::pipe::pipe().map_err(io::Error::from)?;
    fcntl_setfd(&read_end, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    fcntl_setfd(&write_end, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    Ok((read_end, write_end))
}

/// Duplicates `fd` with `FD_CLOEXEC` set.
pub fn dup_cloexec(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    fcntl_dupfd_cloexec(fd, 0).map_err(io::Error::from)
}

/// Sets or clears `O_NONBLOCK` on an open file descriptor.
pub fn set_nonblocking<Fd: AsFd>(fd: Fd, nonblocking: bool) -> io::Result<()> {
    let mut flags = fcntl_getfl(&fd).map_err(io::Error::from)?;
    if nonblocking {
        flags.insert(OFlags::NONBLOCK);
    } else {
        flags.remove(OFlags::NONBLOCK);
    }
    fcntl_setfl(&fd, flags).map_err(io::Error::from)?;
    Ok(())
}

/// Starts a new session and returns the new session ID (which equals the caller's PID).
pub fn setsid() -> io::Result<i32> {
    let sid = rustix::process::setsid().map_err(io::Error::from)?;
    Ok(sid.as_raw_nonzero().get())
}

/// Returns `true` if standard input is attached to a terminal (section 3.3.6).
#[must_use]
pub fn is_stdin_tty() -> bool {
    io::stdin().is_terminal()
}

/// Marks the calling process as a Linux child subreaper (section 4.4). No-op on macOS.
pub fn set_child_subreaper() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::process::set_child_subreaper()
    }
    #[cfg(target_os = "macos")]
    {
        Ok(())
    }
}

/// Returns the platform boot identifier for cross-boot state invalidation (sections 4.3, 4.4).
pub fn boot_id() -> io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::process::boot_id()
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::process::boot_id()
    }
}

/// Returns the kernel pipe identity for an open pipe descriptor (sections 4.2, 4.3, 4.4).
pub fn pipe_id_for_fd<Fd: AsFd>(fd: Fd) -> io::Result<PipeId> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::process::pipe_id_for_fd(fd)
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::process::pipe_id_for_fd(fd)
    }
}

/// Returns `true` if `path` resides on an in-memory filesystem (`tmpfs` or `ramfs`) on Linux
/// (section 3.3.4). Always returns `false` on macOS.
pub fn is_in_memory_fs(path: &Path) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let st = rfs::statfs(path).map_err(io::Error::from)?;
        let f_type = u64::try_from(st.f_type).unwrap_or(0);
        Ok(f_type == LINUX_TMPFS_MAGIC || f_type == LINUX_RAMFS_MAGIC)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = path;
        Ok(false)
    }
}

/// Creates a private directory at `path` with mode `0o700` via `mkdir` (failing if it
/// already exists), enforces `0o700` via `fchmod` regardless of umask, and returns its
/// verified [`FileId`] (section 3.3.4).
pub fn create_private_dir_exclusive(path: &Path) -> io::Result<FileId> {
    let mode = mode_from_u32(0o700);
    rfs::mkdir(path, mode).map_err(io::Error::from)?;
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rfs::open(path, flags, Mode::empty()).map_err(io::Error::from)?;
    rfs::fchmod(&fd, mode).map_err(io::Error::from)?;
    let st = rfs::fstat(&fd).map_err(io::Error::from)?;
    Ok(stat_id(&st))
}

/// Simplified poll result without exposing `rustix` types to downstream crates.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PollStatus {
    pub ready: bool,
    pub err: bool,
    pub hup: bool,
}

/// Polls `fd` for readability (`POLLIN`) up to `timeout_ms`.
pub fn poll_readable(fd: BorrowedFd<'_>, timeout_ms: i32) -> io::Result<PollStatus> {
    let revents = poll_fd(fd, PollFlags::IN, timeout_ms)?;
    Ok(PollStatus {
        ready: revents.contains(PollFlags::IN),
        err: revents.contains(PollFlags::ERR) || revents.contains(PollFlags::NVAL),
        hup: revents.contains(PollFlags::HUP),
    })
}

/// Polls `fd` for writability (`POLLOUT`) up to `timeout_ms`.
pub fn poll_writable(fd: BorrowedFd<'_>, timeout_ms: i32) -> io::Result<PollStatus> {
    let revents = poll_fd(fd, PollFlags::OUT, timeout_ms)?;
    Ok(PollStatus {
        ready: revents.contains(PollFlags::OUT),
        err: revents.contains(PollFlags::ERR) || revents.contains(PollFlags::NVAL),
        hup: revents.contains(PollFlags::HUP),
    })
}

/// Polls a single descriptor for `events` up to `timeout_ms` (`-1` for infinite, `0` for
/// immediate poll). Returns the returned `revents` flags (empty on timeout).
pub fn poll_fd(fd: BorrowedFd<'_>, events: PollFlags, timeout_ms: i32) -> io::Result<PollFlags> {
    loop {
        let mut fds = [PollFd::new(&fd, events)];
        match poll(&mut fds, timeout_ms) {
            Ok(0) => return Ok(PollFlags::empty()),
            Ok(_) => return Ok(fds[0].revents()),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Reads from a descriptor, retrying on `EINTR`.
pub fn read_fd(fd: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match read(fd, buf) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Writes to a descriptor once, retrying on `EINTR`.
pub fn write_fd(fd: BorrowedFd<'_>, buf: &[u8]) -> io::Result<usize> {
    loop {
        match write(fd, buf) {
            Ok(n) => return Ok(n),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Normalized exit status of a child process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChildWaitStatus {
    Exited(i32),
    Signaled(i32),
}

/// Blocks until child `pid` exits using `waitid(P_PID, pid, WEXITED | WNOWAIT)`, keeping
/// the child's zombie uncollected so its PID stays reserved (sections 4.6 and 5.2).
pub fn wait_child_nowait(pid: i32) -> io::Result<ChildWaitStatus> {
    let Some(rpid) = Pid::from_raw(pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid child pid {pid}"),
        ));
    };
    loop {
        match rustix::process::waitid(
            WaitId::Pid(rpid),
            WaitidOptions::EXITED | WaitidOptions::NOWAIT,
        ) {
            Ok(Some(status)) => {
                if let Some(converted) = convert_waitid_status(status) {
                    return Ok(converted);
                }
                // On macOS, `waitid(P_PID, pid, WEXITED | WNOWAIT)` can wake up with a
                // non-exit status (such as `CLD_STOPPED`) when the child receives `SIGSTOP`.
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            Ok(None) => {
                // On macOS, `waitid(P_PID, pid, WEXITED | WNOWAIT)` can also return
                // `si_pid == 0` (`Ok(None)`) when the child receives `SIGSTOP`.
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Non-blockingly checks whether child `pid` has exited using
/// `waitid(P_PID, pid, WEXITED | WNOWAIT | WNOHANG)`, preserving its zombie.
pub fn try_wait_child_nowait(pid: i32) -> io::Result<Option<ChildWaitStatus>> {
    let Some(rpid) = Pid::from_raw(pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid child pid {pid}"),
        ));
    };
    loop {
        match rustix::process::waitid(
            WaitId::Pid(rpid),
            WaitidOptions::EXITED | WaitidOptions::NOWAIT | WaitidOptions::NOHANG,
        ) {
            Ok(Some(status)) => return Ok(convert_waitid_status(status)),
            Ok(None) => return Ok(None),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Collects (reaps) a specific child `pid` via `waitpid(pid, ...)`.
///
/// Never calls `waitpid(-1, ...)`, so the leader's zombie cannot be collected accidentally
/// while reaping adopted subreaper children (sections 4.5 and 5.2).
pub fn reap_child_pid(pid: i32, nonblocking: bool) -> io::Result<Option<ChildWaitStatus>> {
    let Some(rpid) = Pid::from_raw(pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid child pid {pid}"),
        ));
    };
    let opts = if nonblocking {
        WaitOptions::NOHANG
    } else {
        WaitOptions::empty()
    };
    loop {
        match rustix::process::waitpid(Some(rpid), opts) {
            Ok(Some(status)) => {
                if let Some(code) = status.exit_status() {
                    return Ok(Some(ChildWaitStatus::Exited(code as i32)));
                }
                if let Some(sig) = status.terminating_signal() {
                    return Ok(Some(ChildWaitStatus::Signaled(sig as i32)));
                }
                return Ok(Some(ChildWaitStatus::Exited(0)));
            }
            Ok(None) => return Ok(None),
            Err(Errno::INTR) => continue,
            Err(err) => return Err(io::Error::from(err)),
        }
    }
}

/// Sends `SIGKILL` directly to an uncollected direct child (used exclusively by the
/// supervisor to terminate a stuck guardian after the run is already finished, section 4.6).
pub fn sigkill_direct_child(pid: i32) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to SIGKILL invalid child pid",
        ));
    }
    let Some(rpid) = Pid::from_raw(pid) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid child pid",
        ));
    };
    rustix::process::kill_process(rpid, RustixSignal::Kill).map_err(io::Error::from)
}

fn convert_waitid_status(status: rustix::process::WaitidStatus) -> Option<ChildWaitStatus> {
    if let Some(code) = status.exit_status() {
        Some(ChildWaitStatus::Exited(code as i32))
    } else if let Some(sig) = status.terminating_signal() {
        Some(ChildWaitStatus::Signaled(sig as i32))
    } else {
        None
    }
}

/// Inherited descriptors owned by the hidden `runleash guardian` process (section 4.6).
#[derive(Debug)]
pub struct GuardianInheritedFds {
    pub ctrl_read: OwnedFd,
    pub ready_write: OwnedFd,
    pub slot_lock: OwnedFd,
    pub run_lock: OwnedFd,
}

impl GuardianInheritedFds {
    /// Adopts the four fixed descriptors (`3..=6`) inherited from the supervisor, sets
    /// `FD_CLOEXEC` on each, and verifies that every descriptor is open.
    pub fn adopt_from_process() -> io::Result<Self> {
        let ctrl_read = adopt_fd_cloexec(GUARDIAN_CTRL_READ_FD, "guardian control pipe")?;
        let ready_write = adopt_fd_cloexec(GUARDIAN_READY_WRITE_FD, "guardian ready pipe")?;
        let slot_lock = adopt_fd_cloexec(GUARDIAN_SLOT_LOCK_FD, "guardian slot lock")?;
        let run_lock = adopt_fd_cloexec(GUARDIAN_RUN_LOCK_FD, "guardian run lock")?;
        Ok(Self {
            ctrl_read,
            ready_write,
            slot_lock,
            run_lock,
        })
    }
}

fn adopt_fd_cloexec(raw: RawFd, label: &str) -> io::Result<OwnedFd> {
    if raw < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {label} fd {raw}"),
        ));
    }
    // SAFETY: `fcntl(raw, F_GETFD)` accepts any integer descriptor and returns `-1` with
    // `EBADF` when `raw` is not open, allowing us to verify openness without constructing
    // a `BorrowedFd` or `OwnedFd` for a closed descriptor.
    let rc = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return Err(io::Error::other(format!("missing {label} fd {raw}: {err}")));
    }
    // SAFETY: `raw >= 0` was verified open by `fcntl(F_GETFD) >= 0` above and belongs
    // exclusively to this guardian process, which calls `adopt_from_process` at most once.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    fcntl_setfd(&owned, FdFlags::CLOEXEC)
        .map_err(|err| io::Error::other(format!("set CLOEXEC on {label} fd {raw}: {err}")))?;
    Ok(owned)
}

/// Read-only private memory mapping of a regular file, unmapped on drop.
#[derive(Debug)]
pub struct ReadOnlyFileMap {
    ptr: *mut libc::c_void,
    len: usize,
}

impl ReadOnlyFileMap {
    /// Opens `path` read-only and maps its contents with `PROT_READ` and `MAP_PRIVATE`.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let len = usize::try_from(file_len).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "file length exceeds usize")
        })?;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot map empty file",
            ));
        }
        // SAFETY: `file` is a valid open descriptor of length `len > 0`. `PROT_READ` with
        // `MAP_PRIVATE` maps clean file-backed pages, and `MAP_FAILED` is checked immediately.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    /// Faults in one byte per 4 KiB page (plus the final byte) and returns their sum.
    #[must_use]
    pub fn touch_pages(&self) -> u64 {
        let base = self.ptr.cast::<u8>();
        let mut sum = 0u64;
        let mut offset = 0usize;
        while offset < self.len {
            // SAFETY: `offset < self.len` stays within the live mapping `[ptr, ptr + len)`.
            let byte = unsafe { ptr::read_volatile(base.add(offset)) };
            sum = sum.wrapping_add(u64::from(byte));
            offset = offset.saturating_add(4096);
        }
        // SAFETY: `self.len > 0` is enforced by `Self::open`, so `self.len - 1 < self.len`.
        let last = unsafe { ptr::read_volatile(base.add(self.len - 1)) };
        sum.wrapping_add(u64::from(last))
    }
}

impl Drop for ReadOnlyFileMap {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap` in `Self::open`
        // and are unmapped once when `self` is dropped.
        let _ = unsafe { libc::munmap(self.ptr, self.len) };
    }
}

/// Configuration for launching a workload leader in its own session (sections 3.3.6 and 4.6).
#[derive(Debug)]
pub struct WorkloadSpawnConfig<'a> {
    pub program: &'a OsStr,
    pub args: &'a [OsString],
    pub cwd: &'a Path,
    pub env: &'a [(OsString, OsString)],
    pub stdin_to_dev_null: bool,
    pub stdout_write: BorrowedFd<'a>,
    pub stderr_write: BorrowedFd<'a>,
    pub guardian_ctrl_write: BorrowedFd<'a>,
}

/// Result of launching a workload leader in a new session.
#[derive(Debug)]
pub struct SpawnedWorkload {
    pub pid: i32,
}

/// Error returned when launching a workload fails, distinguishing setup failures from
/// `execve` failures (section 4.6).
///
/// When `fork()` succeeded before the failure, `pid` holds the uncollected child PID so
/// the caller can keep the failed child's zombie reserved until the guardian exits,
/// preventing PID reuse while `LEADER <pid>` may be in flight (R3).
#[derive(Debug)]
pub enum SpawnError {
    /// Failed before `execve` (or parent-side setup failed): maps to `INTERNAL` (exit 125).
    Setup { source: io::Error, pid: Option<i32> },
    /// `execve` failed in the child: maps to `SPAWN_FAILED` (exit 127 for `ENOENT`, 126 else).
    Exec {
        raw_errno: i32,
        exit_code: i32,
        source: io::Error,
        pid: Option<i32>,
    },
}

impl SpawnError {
    /// Returns the uncollected child PID if `fork()` succeeded before failing.
    #[must_use]
    pub const fn child_pid(&self) -> Option<i32> {
        match self {
            Self::Setup { pid, .. } | Self::Exec { pid, .. } => *pid,
        }
    }
}

impl fmt::Display for SpawnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setup { source, .. } => write!(f, "workload setup failed: {source}"),
            Self::Exec { source, .. } => write!(f, "failed to exec workload: {source}"),
        }
    }
}

impl std::error::Error for SpawnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Setup { source, .. } | Self::Exec { source, .. } => Some(source),
        }
    }
}

/// Spawns the hidden `runleash guardian --run-dir <run_dir>` subprocess in its own session
/// with `/dev/null` stdio and ONLY the four specified descriptors inherited on fds `3..=6`
/// (section 4.6).
pub fn spawn_guardian_process(
    exe: &Path,
    run_dir: &Path,
    ctrl_read: BorrowedFd<'_>,
    ready_write: BorrowedFd<'_>,
    slot_lock: BorrowedFd<'_>,
    run_lock: BorrowedFd<'_>,
    env: &[(OsString, OsString)],
) -> io::Result<i32> {
    let exe_cstr = os_to_cstring(exe.as_os_str())?;
    let arg_sub = CString::new("guardian")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid arg"))?;
    let arg_flag = CString::new("--run-dir")
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid arg"))?;
    let arg_dir = os_to_cstring(run_dir.as_os_str())?;
    let argv_ptrs: [*const libc::c_char; 5] = [
        exe_cstr.as_ptr(),
        arg_sub.as_ptr(),
        arg_flag.as_ptr(),
        arg_dir.as_ptr(),
        ptr::null(),
    ];

    let (env_storage, envp_ptrs) = build_envp(env)?;
    let _keep_env = &env_storage;

    let dev_null = open_dev_null_cloexec(OFlags::RDWR)?;
    let src_dev_null =
        fcntl_dupfd_cloexec(&dev_null, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;
    let src_ctrl = fcntl_dupfd_cloexec(ctrl_read, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;
    let src_ready = fcntl_dupfd_cloexec(ready_write, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;
    let src_slot = fcntl_dupfd_cloexec(slot_lock, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;
    let src_run = fcntl_dupfd_cloexec(run_lock, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;

    let (res_read, res_write_raw) = cloexec_pipe()?;
    let res_write =
        fcntl_dupfd_cloexec(&res_write_raw, SAFE_TEMP_FD_BASE).map_err(io::Error::from)?;
    drop(res_write_raw);

    let dev_null_raw = src_dev_null.as_raw_fd();
    let ctrl_raw = src_ctrl.as_raw_fd();
    let ready_raw = src_ready.as_raw_fd();
    let slot_raw = src_slot.as_raw_fd();
    let run_raw = src_run.as_raw_fd();
    let res_write_fd = res_write.as_raw_fd();

    // SAFETY: All strings, pointer arrays, and temporary descriptors were allocated before
    // `fork()`. Inside the child branch only async-signal-safe POSIX syscalls are called
    // (`setsid`, `dup2`, `sigemptyset`, `sigprocmask`, `signal`, `execve`, `write`, `_exit`).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        // SAFETY: Child process immediately after `fork()`. Only async-signal-safe syscalls.
        unsafe {
            if libc::setsid() < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }
            for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                if dup2_retry(dev_null_raw, target) < 0 {
                    write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
                }
            }
            for (src, dst) in [
                (ctrl_raw, GUARDIAN_CTRL_READ_FD),
                (ready_raw, GUARDIAN_READY_WRITE_FD),
                (slot_raw, GUARDIAN_SLOT_LOCK_FD),
                (run_raw, GUARDIAN_RUN_LOCK_FD),
            ] {
                if dup2_retry(src, dst) < 0 {
                    write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
                }
            }
            reset_signals_async_signal_safe();
            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            write_exec_result_and_exit(res_write_fd, STAGE_EXEC, last_errno_raw());
        }
    }

    // Parent: close write end of result pipe and all temporary child dups immediately.
    drop(res_write);
    drop(src_dev_null);
    drop(src_ctrl);
    drop(src_ready);
    drop(src_slot);
    drop(src_run);
    drop(dev_null);

    match read_exec_result(res_read.as_fd())? {
        None => Ok(pid),
        Some((stage, raw_errno)) => {
            let _ = reap_child_pid(pid, false);
            let err = io::Error::from_raw_os_error(raw_errno);
            Err(io::Error::new(
                err.kind(),
                format!("guardian failed in stage {stage}: {err}"),
            ))
        }
    }
}

/// Spawns a workload leader in a new session, atomically registering `LEADER <pid>\n` on
/// `guardian_ctrl_write` BEFORE `execve` and reporting setup vs exec failures over an
/// 8-byte close-on-exec result pipe (sections 3.3.6 and 4.6).
pub fn spawn_workload_in_session(
    cfg: &WorkloadSpawnConfig<'_>,
) -> Result<SpawnedWorkload, SpawnError> {
    let pre_fork_err = |source: io::Error| SpawnError::Setup { source, pid: None };
    let cwd_cstr = os_to_cstring(cfg.cwd.as_os_str()).map_err(pre_fork_err)?;
    let (candidate_storage, candidate_ptrs) =
        build_exec_candidates(cfg.program, cfg.env).map_err(pre_fork_err)?;
    let (argv_storage, argv_ptrs) = build_argv(cfg.program, cfg.args).map_err(pre_fork_err)?;
    let (env_storage, envp_ptrs) = build_envp(cfg.env).map_err(pre_fork_err)?;
    let _keep = (&candidate_storage, &argv_storage, &env_storage);

    let stdin_null = if cfg.stdin_to_dev_null {
        let f = open_dev_null_cloexec(OFlags::RDONLY).map_err(pre_fork_err)?;
        let duped = fcntl_dupfd_cloexec(&f, SAFE_TEMP_FD_BASE)
            .map_err(|e| pre_fork_err(io::Error::from(e)))?;
        Some(duped)
    } else {
        None
    };

    let src_stdout = fcntl_dupfd_cloexec(cfg.stdout_write, SAFE_TEMP_FD_BASE)
        .map_err(|e| pre_fork_err(io::Error::from(e)))?;
    let src_stderr = fcntl_dupfd_cloexec(cfg.stderr_write, SAFE_TEMP_FD_BASE)
        .map_err(|e| pre_fork_err(io::Error::from(e)))?;
    let src_ctrl = fcntl_dupfd_cloexec(cfg.guardian_ctrl_write, SAFE_TEMP_FD_BASE)
        .map_err(|e| pre_fork_err(io::Error::from(e)))?;

    let (res_read, res_write_raw) = cloexec_pipe().map_err(pre_fork_err)?;
    let res_write = fcntl_dupfd_cloexec(&res_write_raw, SAFE_TEMP_FD_BASE)
        .map_err(|e| pre_fork_err(io::Error::from(e)))?;
    drop(res_write_raw);

    let stdin_null_raw: RawFd = stdin_null.as_ref().map_or(-1, AsRawFd::as_raw_fd);
    let stdout_raw = src_stdout.as_raw_fd();
    let stderr_raw = src_stderr.as_raw_fd();
    let ctrl_raw = src_ctrl.as_raw_fd();
    let res_write_fd = res_write.as_raw_fd();

    // SAFETY: All strings, candidate paths, argv/envp arrays, and temp descriptors were
    // allocated prior to `fork()`. Inside the child branch only async-signal-safe POSIX
    // syscalls are invoked (`setsid`, `getpid`, `write`, `dup2`, `chdir`, `sigemptyset`,
    // `sigprocmask`, `signal`, `execve`, `_exit`), with zero heap allocations.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(pre_fork_err(io::Error::last_os_error()));
    }

    if pid == 0 {
        // SAFETY: Child process immediately after `fork()`. Only async-signal-safe syscalls.
        unsafe {
            if libc::setsid() < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }

            // Write `LEADER <pid>\n` to the guardian control pipe BEFORE `execve` so no
            // window exists in which the workload runs unregistered (section 4.6).
            let mut frame = [0u8; 32];
            let frame_len = format_leader_frame(libc::getpid(), &mut frame);
            if let Err(err_no) = write_all_eintr(ctrl_raw, &frame[..frame_len]) {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, err_no);
            }

            if stdin_null_raw >= 0 && dup2_retry(stdin_null_raw, libc::STDIN_FILENO) < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }
            if dup2_retry(stdout_raw, libc::STDOUT_FILENO) < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }
            if dup2_retry(stderr_raw, libc::STDERR_FILENO) < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }

            if libc::chdir(cwd_cstr.as_ptr()) < 0 {
                write_exec_result_and_exit(res_write_fd, STAGE_SETUP, last_errno_raw());
            }

            reset_signals_async_signal_safe();

            let mut saw_eacces = false;
            let mut last_exec_err = libc::ENOENT;
            for &cand in &candidate_ptrs {
                libc::execve(cand, argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                let err_no = last_errno_raw();
                if err_no == libc::ENOENT || err_no == libc::ENOTDIR {
                    last_exec_err = err_no;
                    continue;
                }
                if err_no == libc::EACCES {
                    saw_eacces = true;
                    continue;
                }
                write_exec_result_and_exit(res_write_fd, STAGE_EXEC, err_no);
            }
            let final_err = if saw_eacces {
                libc::EACCES
            } else {
                last_exec_err
            };
            write_exec_result_and_exit(res_write_fd, STAGE_EXEC, final_err);
        }
    }

    // Parent: close child-side duplicates and exec result pipe write end immediately.
    drop(res_write);
    drop(stdin_null);
    drop(src_stdout);
    drop(src_stderr);
    drop(src_ctrl);

    // Do NOT reap `pid` here on failure: the child may have already sent `LEADER <pid>`
    // to the guardian, so the caller must keep `pid` reserved as a zombie until the
    // guardian has processed `SPAWN_FAILED` and exited (R3).
    match read_exec_result(res_read.as_fd()) {
        Ok(None) => Ok(SpawnedWorkload { pid }),
        Ok(Some((STAGE_EXEC, raw_errno))) => {
            let exit_code = if raw_errno == libc::ENOENT { 127 } else { 126 };
            Err(SpawnError::Exec {
                raw_errno,
                exit_code,
                source: io::Error::from_raw_os_error(raw_errno),
                pid: Some(pid),
            })
        }
        Ok(Some((_stage, raw_errno))) => Err(SpawnError::Setup {
            source: io::Error::from_raw_os_error(raw_errno),
            pid: Some(pid),
        }),
        Err(source) => Err(SpawnError::Setup {
            source,
            pid: Some(pid),
        }),
    }
}

fn open_dev_null_cloexec(rw: OFlags) -> io::Result<OwnedFd> {
    rfs::open(
        "/dev/null",
        rw | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(io::Error::from)
}

fn os_to_cstring(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "string contains interior NUL byte",
        )
    })
}

fn build_argv(
    program: &OsStr,
    args: &[OsString],
) -> io::Result<(Vec<CString>, Vec<*const libc::c_char>)> {
    let mut storage = Vec::with_capacity(args.len() + 1);
    storage.push(os_to_cstring(program)?);
    for arg in args {
        storage.push(os_to_cstring(arg.as_os_str())?);
    }
    let mut ptrs: Vec<*const libc::c_char> = storage.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(ptr::null());
    Ok((storage, ptrs))
}

fn build_envp(
    env: &[(OsString, OsString)],
) -> io::Result<(Vec<CString>, Vec<*const libc::c_char>)> {
    let mut storage = Vec::with_capacity(env.len());
    for (k, v) in env {
        let mut entry = Vec::with_capacity(k.as_bytes().len() + 1 + v.as_bytes().len());
        entry.extend_from_slice(k.as_bytes());
        entry.push(b'=');
        entry.extend_from_slice(v.as_bytes());
        let cstr = CString::new(entry).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment entry contains interior NUL byte",
            )
        })?;
        storage.push(cstr);
    }
    let mut ptrs: Vec<*const libc::c_char> = storage.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(ptr::null());
    Ok((storage, ptrs))
}

fn build_exec_candidates(
    program: &OsStr,
    env: &[(OsString, OsString)],
) -> io::Result<(Vec<CString>, Vec<*const libc::c_char>)> {
    let prog_bytes = program.as_bytes();
    if prog_bytes.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    if prog_bytes.contains(&b'/') {
        let c = os_to_cstring(program)?;
        let ptr = c.as_ptr();
        return Ok((vec![c], vec![ptr]));
    }

    let path_val: &[u8] = env
        .iter()
        .rev()
        .find(|(k, _)| k.as_bytes() == b"PATH")
        .map_or(b"/usr/bin:/bin".as_slice(), |(_, v)| v.as_bytes());

    let mut storage = Vec::new();
    for dir in path_val.split(|&b| b == b':') {
        let mut full = Vec::with_capacity(dir.len() + 1 + prog_bytes.len());
        if dir.is_empty() {
            full.extend_from_slice(b"./");
        } else {
            full.extend_from_slice(dir);
            if !dir.ends_with(b"/") {
                full.push(b'/');
            }
        }
        full.extend_from_slice(prog_bytes);
        if let Ok(c) = CString::new(full) {
            storage.push(c);
        }
    }
    let ptrs: Vec<*const libc::c_char> = storage.iter().map(|s| s.as_ptr()).collect();
    Ok((storage, ptrs))
}

/// Reads the 8-byte `(stage, errno)` record from the `exec` result pipe.
/// Returns `Ok(None)` on EOF (`execve` succeeded and closed the `CLOEXEC` write end).
fn read_exec_result(fd: BorrowedFd<'_>) -> io::Result<Option<(u32, i32)>> {
    let mut buf = [0u8; 8];
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = read_fd(fd, &mut buf[filled..])?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("truncated exec result frame ({filled} bytes)"),
            ));
        }
        filled += n;
    }
    let stage = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let raw_errno = i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    Ok(Some((stage, raw_errno)))
}

/// Formats `LEADER <pid>\n` into `buf` using zero allocations (async-signal-safe).
fn format_leader_frame(pid: i32, buf: &mut [u8; 32]) -> usize {
    const PREFIX: &[u8] = b"LEADER ";
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut pos = PREFIX.len();

    let mut digits = [0u8; 12];
    let mut count = 0usize;
    let mut n = if pid < 0 { 0u32 } else { pid as u32 };
    if n == 0 {
        digits[0] = b'0';
        count = 1;
    } else {
        while n > 0 {
            digits[count] = b'0' + (n % 10) as u8;
            n /= 10;
            count += 1;
        }
    }
    while count > 0 {
        count -= 1;
        buf[pos] = digits[count];
        pos += 1;
    }
    buf[pos] = b'\n';
    pos + 1
}

/// Reads thread-local `errno` without allocating (async-signal-safe).
unsafe fn last_errno_raw() -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location()` returns a valid pointer to the thread-local errno.
        unsafe { *libc::__errno_location() }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `__error()` returns a valid pointer to the thread-local errno on macOS.
        unsafe { *libc::__error() }
    }
}

/// Retries `dup2(oldfd, newfd)` on `EINTR` (async-signal-safe).
unsafe fn dup2_retry(oldfd: RawFd, newfd: RawFd) -> libc::c_int {
    loop {
        // SAFETY: `dup2` is async-signal-safe and `oldfd` was duplicated above `SAFE_TEMP_FD_BASE`.
        let rc = unsafe { libc::dup2(oldfd, newfd) };
        if rc < 0 {
            // SAFETY: Reads thread-local errno immediately after a failed `dup2`.
            if unsafe { last_errno_raw() } == libc::EINTR {
                continue;
            }
        }
        return rc;
    }
}

/// Writes all of `data` to `fd`, retrying only on `EINTR` (async-signal-safe).
unsafe fn write_all_eintr(fd: RawFd, data: &[u8]) -> Result<(), i32> {
    let mut offset = 0usize;
    while offset < data.len() {
        // SAFETY: `write` is async-signal-safe and `data[offset..]` is valid readable memory.
        let n = unsafe {
            libc::write(
                fd,
                data[offset..].as_ptr().cast::<libc::c_void>(),
                data.len() - offset,
            )
        };
        if n < 0 {
            // SAFETY: Reads thread-local errno immediately after failed `write`.
            let err_no = unsafe { last_errno_raw() };
            if err_no == libc::EINTR {
                continue;
            }
            return Err(err_no);
        }
        if n == 0 {
            return Err(libc::EPIPE);
        }
        offset += n as usize;
    }
    Ok(())
}

/// Resets signal dispositions to `SIG_DFL` and installs an empty signal mask
/// (sections 3.3.6 and 5.4; async-signal-safe).
unsafe fn reset_signals_async_signal_safe() {
    const SIGNALS: [libc::c_int; 11] = [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGTSTP,
        libc::SIGPIPE,
        libc::SIGCHLD,
        libc::SIGTTIN,
        libc::SIGTTOU,
        libc::SIGALRM,
        libc::SIGUSR1,
    ];
    for sig in SIGNALS {
        // SAFETY: `signal(sig, SIG_DFL)` is POSIX async-signal-safe.
        let _ = unsafe { libc::signal(sig, libc::SIG_DFL) };
    }
    let mut empty = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `sigemptyset` initializes `empty` and `sigprocmask` is async-signal-safe.
    unsafe {
        if libc::sigemptyset(empty.as_mut_ptr()) == 0 {
            let _ = libc::sigprocmask(libc::SIG_SETMASK, empty.as_ptr(), ptr::null_mut());
        }
    }
}

/// Writes the 8-byte `(stage, errno)` record to `res_write_fd` and exits via `_exit(127)`.
unsafe fn write_exec_result_and_exit(res_write_fd: RawFd, stage: u32, raw_errno: i32) -> ! {
    let mut payload = [0u8; 8];
    payload[0..4].copy_from_slice(&stage.to_le_bytes());
    payload[4..8].copy_from_slice(&raw_errno.to_le_bytes());
    // SAFETY: `write_all_eintr` and `_exit` are async-signal-safe; ignoring write errors
    // is safe because closing the pipe on `_exit` informs the parent anyway.
    let _ = unsafe { write_all_eintr(res_write_fd, &payload) };
    // SAFETY: `_exit` terminates the forked child without running parent atexit/flush hooks.
    unsafe { libc::_exit(127) }
}

/// Resolves the default shell for `--shell` when no explicit path is provided:
/// `bash` if present on `PATH`, otherwise `sh` (section 3.3.1).
#[must_use]
pub fn resolve_default_shell(path_env: Option<&OsStr>) -> PathBuf {
    let paths = path_env.unwrap_or_else(|| OsStr::new("/usr/bin:/bin"));
    for dir in std::env::split_paths(paths) {
        let candidate = dir.join("bash");
        if is_executable_file(&candidate) {
            return candidate;
        }
    }
    PathBuf::from("sh")
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o111) != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_leader_frame_formats_pid_without_allocation() {
        let mut buf = [0u8; 32];
        let n = format_leader_frame(4242, &mut buf);
        assert_eq!(&buf[..n], b"LEADER 4242\n");

        let n0 = format_leader_frame(0, &mut buf);
        assert_eq!(&buf[..n0], b"LEADER 0\n");
    }

    #[test]
    fn cloexec_pipe_and_spawn_workload_register_leader_and_detect_exec_errors() {
        let (ctrl_r, ctrl_w) = cloexec_pipe().unwrap();
        let (out_r, out_w) = cloexec_pipe().unwrap();
        let (err_r, err_w) = cloexec_pipe().unwrap();

        let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let cwd = std::env::current_dir().unwrap();

        // 1. Successful spawn of `/bin/sh -c 'echo hi'`
        let spawned = spawn_workload_in_session(&WorkloadSpawnConfig {
            program: OsStr::new("/bin/sh"),
            args: &[OsString::from("-c"), OsString::from("echo hi")],
            cwd: &cwd,
            env: &env,
            stdin_to_dev_null: true,
            stdout_write: out_w.as_fd(),
            stderr_write: err_w.as_fd(),
            guardian_ctrl_write: ctrl_w.as_fd(),
        })
        .unwrap();
        drop(out_w);
        drop(err_w);

        // Verify `LEADER <pid>\n` was written to the control pipe before exec.
        let mut frame = [0u8; 64];
        let n = read_fd(ctrl_r.as_fd(), &mut frame).unwrap();
        assert_eq!(
            std::str::from_utf8(&frame[..n]).unwrap(),
            format!("LEADER {}\n", spawned.pid)
        );

        // waitid(WNOWAIT) observes exit while preserving the zombie until reap_child_pid.
        let status_nowait = wait_child_nowait(spawned.pid).unwrap();
        assert_eq!(status_nowait, ChildWaitStatus::Exited(0));
        let status_reaped = reap_child_pid(spawned.pid, false).unwrap();
        assert_eq!(status_reaped, Some(ChildWaitStatus::Exited(0)));

        let mut out_buf = [0u8; 32];
        let out_n = read_fd(out_r.as_fd(), &mut out_buf).unwrap();
        assert_eq!(&out_buf[..out_n], b"hi\n");
        drop(err_r);

        // 2. Missing command returns SpawnError::Exec with exit_code 127 and keeps the
        //    failed child uncollected so the caller can reap it after the guardian exits.
        let (_or2, ow2) = cloexec_pipe().unwrap();
        let (_er2, ew2) = cloexec_pipe().unwrap();
        let missing = spawn_workload_in_session(&WorkloadSpawnConfig {
            program: OsStr::new("/nonexistent-runleash-binary-xyz"),
            args: &[],
            cwd: &cwd,
            env: &env,
            stdin_to_dev_null: true,
            stdout_write: ow2.as_fd(),
            stderr_write: ew2.as_fd(),
            guardian_ctrl_write: ctrl_w.as_fd(),
        })
        .unwrap_err();
        let failed_pid = match missing {
            SpawnError::Exec {
                exit_code: 127,
                pid: Some(p),
                ..
            } => p,
            other => panic!(
                "expected SpawnError::Exec {{ exit_code: 127, pid: Some(_) }}, got {other:?}"
            ),
        };
        assert!(failed_pid > 1);
        // Zombie is still reserved until caller explicitly collects it.
        assert_eq!(
            wait_child_nowait(failed_pid).unwrap(),
            ChildWaitStatus::Exited(127)
        );
        assert_eq!(
            reap_child_pid(failed_pid, false).unwrap(),
            Some(ChildWaitStatus::Exited(127))
        );
    }

    #[test]
    fn adopt_fd_cloexec_rejects_closed_or_negative_fd_and_sets_cloexec_on_open_fd() {
        assert!(adopt_fd_cloexec(-1, "negative").is_err());

        // Open a pipe, close one end to get a guaranteed-closed fd number, and ensure
        // `adopt_fd_cloexec` fails cleanly without UB.
        let (r, w) = cloexec_pipe().unwrap();
        let closed_raw = r.as_raw_fd();
        drop(r);
        assert!(adopt_fd_cloexec(closed_raw, "closed").is_err());

        // Duplicate an open fd without CLOEXEC, hand raw fd to `adopt_fd_cloexec`, and
        // verify FD_CLOEXEC is set on the returned OwnedFd.
        let duped = rustix::io::dup(&w).unwrap();
        let raw_open = std::os::fd::IntoRawFd::into_raw_fd(duped);
        let adopted = adopt_fd_cloexec(raw_open, "open").unwrap();
        let flags = rustix::io::fcntl_getfd(&adopted).unwrap();
        assert!(flags.contains(FdFlags::CLOEXEC));
        drop(adopted);
        drop(w);
    }

    #[test]
    fn wait_child_nowait_survives_sigstop_until_exit() {
        let (_ctrl_r, ctrl_w) = cloexec_pipe().unwrap();
        let (_out_r, out_w) = cloexec_pipe().unwrap();
        let (_err_r, err_w) = cloexec_pipe().unwrap();
        let env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let cwd = std::env::current_dir().unwrap();

        let spawned = spawn_workload_in_session(&WorkloadSpawnConfig {
            program: OsStr::new("/bin/sleep"),
            args: &[OsString::from("10")],
            cwd: &cwd,
            env: &env,
            stdin_to_dev_null: true,
            stdout_write: out_w.as_fd(),
            stderr_write: err_w.as_fd(),
            guardian_ctrl_write: ctrl_w.as_fd(),
        })
        .unwrap();
        let pid = spawned.pid;

        let waiter = std::thread::spawn(move || wait_child_nowait(pid));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let rpid = Pid::from_raw(pid).unwrap();
        rustix::process::kill_process(rpid, RustixSignal::Stop).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(80));
        // Still running (stopped), must not have exited yet.
        assert_eq!(reap_child_pid(pid, true).unwrap(), None);
        sigkill_direct_child(pid).unwrap();

        let status = waiter.join().unwrap().unwrap();
        assert_eq!(status, ChildWaitStatus::Signaled(libc::SIGKILL));
        assert_eq!(
            reap_child_pid(pid, false).unwrap(),
            Some(ChildWaitStatus::Signaled(libc::SIGKILL))
        );
    }
}
