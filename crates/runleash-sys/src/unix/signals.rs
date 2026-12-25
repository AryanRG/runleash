//! Signal setup and self-pipe signal delivery for supervisor and guardian
//! (sections 3.8.6, 4.6, and 5.4).

use core::fmt;
use std::io;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGPIPE, SIGQUIT, SIGTERM, SIGTSTP};
use signal_hook::iterator::{Handle, Signals};

/// Signals handled by the supervisor for graceful-to-hard cancellation (section 5.4).
pub const SUPERVISOR_CANCEL_SIGNALS: [libc::c_int; 4] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT];

/// Configures `SIGPIPE` to be ignored so writes to closed pipes return `EPIPE`
/// rather than terminating the process.
pub fn ignore_sigpipe() -> io::Result<()> {
    ignore_signal(SIGPIPE)
}

/// Configures `sig` to be ignored (`SIG_IGN`).
pub fn ignore_signal(sig: libc::c_int) -> io::Result<()> {
    // SAFETY: Installing `SIG_IGN` is a standard POSIX operation with no user callback
    // and no memory safety invariants violated.
    let prev = unsafe { libc::signal(sig, libc::SIG_IGN) };
    if prev == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Restores `sig` to its default OS action (`SIG_DFL`).
pub fn default_signal(sig: libc::c_int) -> io::Result<()> {
    // SAFETY: Installing `SIG_DFL` is a standard POSIX operation with no user callback.
    let prev = unsafe { libc::signal(sig, libc::SIG_DFL) };
    if prev == libc::SIG_ERR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Installs the guardian's initial signal disposition while idle (section 4.6):
/// ignores `SIGPIPE`, `SIGINT`, `SIGHUP`, `SIGQUIT`, and `SIGTSTP`, while keeping
/// `SIGTERM` at its default action so an idle guardian can still be stopped cleanly.
pub fn install_guardian_idle_signals() -> io::Result<()> {
    for sig in [SIGPIPE, SIGINT, SIGHUP, SIGQUIT, SIGTSTP] {
        ignore_signal(sig)?;
    }
    default_signal(SIGTERM)?;
    Ok(())
}

/// Ignores `SIGTERM` once the guardian has received a workload leader PID (section 4.6).
pub fn ignore_guardian_sigterm() -> io::Result<()> {
    ignore_signal(SIGTERM)
}

/// Cloneable handle that closes a [`SignalPipe`] and unblocks any listener thread.
#[derive(Clone)]
pub struct SignalPipeHandle {
    inner: Handle,
}

impl fmt::Debug for SignalPipeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalPipeHandle").finish_non_exhaustive()
    }
}

impl SignalPipeHandle {
    /// Closes the signal iterator so any thread blocked in `wait_next` or `spawn_listener`
    /// exits promptly.
    pub fn close(&self) {
        self.inner.close();
    }
}

/// Self-pipe signal receiver for the supervisor (section 5.4).
///
/// Backed by `signal-hook`'s async-signal-safe self-pipe:
/// - `SIGINT`, `SIGTERM`, `SIGHUP`, and `SIGQUIT` are delivered as signal numbers.
/// - `SIGTSTP` is ignored so suspending the supervisor cannot leave the workload ungoverned.
/// - `SIGPIPE` is ignored so closed output/control pipes yield `EPIPE`.
pub struct SignalPipe {
    signals: Signals,
}

impl fmt::Debug for SignalPipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalPipe").finish_non_exhaustive()
    }
}

impl SignalPipe {
    /// Installs supervisor signal handlers before joining the slot queue (section 5.4).
    pub fn install() -> io::Result<Self> {
        // An inherited SIG_IGN auto-reaps children on Linux. Both waitid watchers
        // need waitable children, and the leader's zombie must reserve its PID (R3).
        default_signal(libc::SIGCHLD)?;
        ignore_signal(SIGPIPE)?;
        ignore_signal(SIGTSTP)?;
        let signals = Signals::new(SUPERVISOR_CANCEL_SIGNALS)?;
        Ok(Self { signals })
    }

    /// Returns a handle that can close this `SignalPipe` from another thread.
    #[must_use]
    pub fn handle(&self) -> SignalPipeHandle {
        SignalPipeHandle {
            inner: self.signals.handle(),
        }
    }

    /// Non-blockingly drains the next queued cancellation signal, if any.
    pub fn try_recv(&mut self) -> Option<i32> {
        self.signals.pending().next()
    }

    /// Spawns a background listener thread that forwards every received cancellation signal
    /// to `tx` until the pipe handle is closed or `tx` disconnects.
    pub fn spawn_listener(mut self, tx: mpsc::Sender<i32>) -> io::Result<JoinHandle<()>> {
        thread::Builder::new()
            .name("runleash-signals".to_owned())
            .spawn(move || {
                for sig in self.signals.forever() {
                    if tx.send(sig).is_err() {
                        break;
                    }
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_sigpipe_and_guardian_signals_succeed() {
        ignore_sigpipe().unwrap();
        install_guardian_idle_signals().unwrap();
        ignore_guardian_sigterm().unwrap();
        default_signal(SIGTERM).unwrap();
    }

    #[test]
    fn signal_pipe_handle_closes_listener_cleanly() {
        let pipe = SignalPipe::install().unwrap();
        let handle = pipe.handle();
        let (tx, _rx) = mpsc::channel();
        let join = pipe.spawn_listener(tx).unwrap();
        handle.close();
        join.join().unwrap();
    }
}
