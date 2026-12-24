//! Signal setup utilities (sections 3.8.6 and 5.4).

use std::io;

/// Configures `SIGPIPE` to be ignored so writes to closed pipes return `EPIPE`
/// rather than terminating the process.
pub fn ignore_sigpipe() -> io::Result<()> {
    // SAFETY: Installing `SIG_IGN` for `SIGPIPE` is a standard POSIX operation
    // with no user callback and no memory safety invariants violated.
    let prev = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
    if prev == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Stub handle for self-pipe signal delivery (implemented in Milestone 7).
#[derive(Debug)]
pub struct SignalPipe {
    _private: (),
}

impl SignalPipe {
    /// Installs supervisor signal handlers backed by a self-pipe.
    pub fn install() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "signal pipe not yet implemented",
        ))
    }
}
