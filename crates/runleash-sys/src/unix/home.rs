//! Password-database home directory lookup (section 3.7.3; implemented in Milestone 1).

use std::io;
use std::path::PathBuf;

/// Origin of the resolved home directory.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HomeSource {
    Passwd,
    Getent,
    EnvHome,
}

/// Resolved user home directory and its source.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedHome {
    pub path: PathBuf,
    pub source: HomeSource,
}

/// Resolves the current user's home directory per section 3.7.3.
pub fn lookup_home() -> io::Result<ResolvedHome> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "home directory lookup not yet implemented",
    ))
}
