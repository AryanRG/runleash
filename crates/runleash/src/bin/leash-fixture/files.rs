//! Filesystem fixture helpers for open handles, mappings, and directory races.

use std::io;
use std::path::Path;

/// Entry point for file-oriented fixture modes (expanded in Milestones 4, 9, and 10).
pub fn run_files_fixture(_touch: Option<&Path>) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "leash-fixture files mode not yet implemented",
    ))
}
