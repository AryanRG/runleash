//! State directory layout, phase transitions, run records, and retention (sections 3.3.3, 3.7.3).

use std::io;
use std::path::{Path, PathBuf};

/// Phase of a run record. Phases move forward only: `Running -> Reaping -> Finished`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RunPhase {
    Running,
    Reaping,
    Finished,
}

/// Paths inside the `runleash` state directory.
#[derive(Clone, Debug)]
pub struct StateLayout {
    pub root: PathBuf,
}

impl StateLayout {
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn ensure_private_dirs(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "governor::state not yet implemented",
        ))
    }

    pub fn read_phase(&self, _run_dir: &Path) -> io::Result<Option<RunPhase>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "governor::state::read_phase not yet implemented",
        ))
    }
}
