//! Workload thread caps and `RUNLEASH_RUN_ID` environment preparation (section 3.3.5).

use std::collections::BTreeMap;
use std::io;

/// Builds the workload environment map with thread caps and markers.
pub fn build_workload_env() -> io::Result<BTreeMap<String, String>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::environment not yet implemented",
    ))
}
