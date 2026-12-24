//! Journaled artifact and worktree deletion and crash recovery (sections 3.5.7, 3.5.8; M10).

use std::io;

use runleash_core::schema::prune::PruneReport;
use runleash_core::traits::{GitInspector, HandleProbe, Journal, LiveRuns, SafeFs};

/// Executes a verified prune plan with rename-recheck-delete and journaled recovery.
pub fn apply_plan<F, H, G, L, J>(
    _fs: &F,
    _handles: &H,
    _git: &G,
    _live_runs: &L,
    _journal: &mut J,
    _plan: &PruneReport,
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
    J: Journal,
{
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::apply not yet implemented",
    ))
}
