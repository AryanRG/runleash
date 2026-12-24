//! Artifact and worktree discovery scanner (section 3.5; Milestone 9).

use std::io;
use std::path::PathBuf;

use runleash_core::schema::prune::PruneReport;
use runleash_core::traits::{GitInspector, HandleProbe, LiveRuns, SafeFs};

/// Scans requested roots without modifying anything outside state (invariant P1).
pub fn scan_roots<F, H, G, L>(
    _fs: &F,
    _handles: &H,
    _git: &G,
    _live_runs: &L,
    _roots: &[PathBuf],
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::scan not yet implemented",
    ))
}
