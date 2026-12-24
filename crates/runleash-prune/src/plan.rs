//! Plan creation, serialization, and narrowing intersection (sections 3.5.7 and P5).

use std::io;

use runleash_core::schema::prune::PruneReport;

/// Intersects a fresh scan with a saved plan so a plan can only narrow deletions (P5).
pub fn intersect_with_plan(_fresh: &PruneReport, _saved: &PruneReport) -> io::Result<PruneReport> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::plan not yet implemented",
    ))
}
