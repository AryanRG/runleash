//! macOS filesystem helpers (`renameatx_np`, `F_GETPATH`, permission repair)
//! (sections 3.5.3, 4.3, and 4.7; implemented in Milestone 4).

use std::io;
use std::path::{Path, PathBuf};

/// Resolves the canonical on-disk case path using `fcntl(F_GETPATH)`.
pub fn canonical_case_path(_path: &Path) -> io::Result<PathBuf> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "macos::fs::canonical_case_path not yet implemented",
    ))
}
