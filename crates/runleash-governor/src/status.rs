//! Read-only status snapshot collection for `runleash status` (section 3.6).

use std::io;
use std::path::Path;

use runleash_core::schema::status::StatusReportDoc;

/// Collects active, waiting, recent, and orphaned runs from the state directory.
pub fn collect_status(_state_dir: &Path, _recent_limit: usize) -> io::Result<StatusReportDoc> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::status not yet implemented",
    ))
}
