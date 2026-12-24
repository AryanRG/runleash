//! Workload and guardian process spawning (section 4.6; implemented in Milestone 7).

use std::io;
use std::os::fd::{AsFd, OwnedFd};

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
