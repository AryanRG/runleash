//! Output pipe relays with log cap truncation and kill enforcement (section 3.3.6).

use std::io;

/// Summary of bytes relayed to the run output log.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RelaySummary {
    pub bytes_written: u64,
    pub truncated: bool,
}

/// Stub placeholder for starting output stream relays.
pub fn start_relays() -> io::Result<RelaySummary> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::relay not yet implemented",
    ))
}
