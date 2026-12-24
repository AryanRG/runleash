//! Guardian process main loop and control pipe protocol (section 4.6).

use std::io;
use std::path::Path;

/// Runs the hidden guardian process for a single run directory.
pub fn run_guardian(_run_dir: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::guardian not yet implemented",
    ))
}
