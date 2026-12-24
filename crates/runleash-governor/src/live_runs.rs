//! Read-only inspection of live runs and waiters for `prune` and `check` (section 3.3.3).

use std::io;
use std::path::PathBuf;

use runleash_core::traits::{LiveRuns, SlotCounts, SlotProbe};

/// State-directory-backed implementation of `LiveRuns` and `SlotProbe`.
#[derive(Clone, Debug)]
pub struct StateLiveRuns {
    pub state_dir: PathBuf,
}

impl StateLiveRuns {
    #[must_use]
    pub fn new(state_dir: PathBuf) -> Self {
        Self { state_dir }
    }
}

impl LiveRuns for StateLiveRuns {
    fn working_directories(&self) -> io::Result<Vec<PathBuf>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "StateLiveRuns::working_directories not yet implemented",
        ))
    }
}

impl SlotProbe for StateLiveRuns {
    fn slot_counts(&self, _configured_slots: usize) -> io::Result<SlotCounts> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "StateLiveRuns::slot_counts not yet implemented",
        ))
    }
}
