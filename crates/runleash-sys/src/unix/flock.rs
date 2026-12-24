//! Non-blocking `flock` lock wrappers (section 3.3.3; implemented in Milestone 6).

use std::io;
use std::path::Path;

/// Advisory file lock backed by `flock(2)` with `O_CLOEXEC`.
#[derive(Debug)]
pub struct FileLock {
    _private: (),
}

impl FileLock {
    pub fn try_lock_exclusive(_path: &Path) -> io::Result<Option<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file lock not yet implemented",
        ))
    }

    pub fn try_lock_shared(_path: &Path) -> io::Result<Option<Self>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "file lock not yet implemented",
        ))
    }
}
