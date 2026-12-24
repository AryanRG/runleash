//! Nested-run detection and leftover protection (section 5.6).

use std::io;

/// Classification of the current process's `RUNLEASH_RUN_ID` state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NestedMode {
    TopLevel,
    NestedLive,
    StaleLeftover,
    StaleCopiedMarker,
}

/// Inspects whether this invocation is inside an existing run.
pub fn detect_nested_mode() -> io::Result<NestedMode> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::nested not yet implemented",
    ))
}
