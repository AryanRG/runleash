//! Linux filesystem helpers (`renameat2`, `statx` mount ID, `/proc/self/mountinfo`)
//! (sections 4.4 and 4.7; implemented in Milestone 4).

use std::io;
use std::path::PathBuf;

/// Parses `/proc/self/mountinfo` mount points, decoding octal escapes.
pub fn parse_mountinfo_paths(_content: &str) -> io::Result<Vec<PathBuf>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "linux::fs::parse_mountinfo_paths not yet implemented",
    ))
}
