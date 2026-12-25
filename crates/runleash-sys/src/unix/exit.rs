//! Immediate process termination and single-syscall stdout writes for the hook watchdog
//! (section 3.8.6).

use std::io;

/// Immediately terminates the current process with `code` via `_exit(2)`,
/// bypassing atexit handlers, stdio flushing, and destructors that could block on locks.
pub fn exit_immediate(code: i32) -> ! {
    // SAFETY: `_exit` is async-signal-safe and immediately terminates the process
    // with the given exit status without invoking user-space cleanup handlers.
    unsafe {
        libc::_exit(code);
    }
}

/// Writes `buf` to standard output (fd 1) using a single `write(2)` syscall,
/// retrying only on `EINTR`. Intended for hook outputs <= 8 KiB (section 3.8.6).
pub fn write_stdout_single(buf: &[u8]) -> io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    loop {
        // SAFETY: `buf.as_ptr()` is valid for `buf.len()` readable bytes for the
        // duration of the `write` syscall on `STDOUT_FILENO`.
        let n = unsafe { libc::write(libc::STDOUT_FILENO, buf.as_ptr().cast(), buf.len()) };
        if n >= 0 {
            return usize::try_from(n)
                .map_err(|_| io::Error::other("negative write count after non-negative check"));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

/// Returns `true` if real and effective user IDs or group IDs differ, indicating
/// setuid or setgid execution (section 5.9).
#[must_use]
pub fn is_setuid_or_setgid() -> bool {
    ids_indicate_setuid_or_setgid(
        rustix::process::getuid().as_raw(),
        rustix::process::geteuid().as_raw(),
        rustix::process::getgid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Pure comparison helper for [`is_setuid_or_setgid`].
#[must_use]
pub const fn ids_indicate_setuid_or_setgid(uid: u32, euid: u32, gid: u32, egid: u32) -> bool {
    uid != euid || gid != egid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_process_is_not_setuid_or_setgid() {
        assert!(!is_setuid_or_setgid());
    }

    #[test]
    fn ids_check_detects_mismatched_uid_or_gid() {
        assert!(!ids_indicate_setuid_or_setgid(1000, 1000, 1000, 1000));
        assert!(ids_indicate_setuid_or_setgid(1000, 0, 1000, 1000));
        assert!(ids_indicate_setuid_or_setgid(0, 1000, 1000, 1000));
        assert!(ids_indicate_setuid_or_setgid(1000, 1000, 1000, 0));
        assert!(ids_indicate_setuid_or_setgid(1000, 1000, 500, 1000));
    }
}
