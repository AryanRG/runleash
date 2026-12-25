//! Workload and guardian process spawning (section 4.6; implemented in Milestone 7).

use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::ptr;

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{FdFlags, fcntl_setfd};

/// Creates a Unix pipe with `FD_CLOEXEC` set on both descriptors.
pub fn cloexec_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (read_end, write_end) = rustix::pipe::pipe().map_err(io::Error::from)?;
    fcntl_setfd(&read_end, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    fcntl_setfd(&write_end, FdFlags::CLOEXEC).map_err(io::Error::from)?;
    Ok((read_end, write_end))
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

/// Result of launching a workload leader in a new session.
#[derive(Debug)]
pub struct SpawnedWorkload {
    pub pid: i32,
}

/// Stub launcher for starting a workload in a new session.
pub fn spawn_workload() -> io::Result<SpawnedWorkload> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "workload spawn not yet implemented",
    ))
}
