//! Supervisor lifecycle orchestrating queue, guardian, workload, sampling, and reap
//! (section 3.3.2).

use std::io;

use runleash_core::schema::run::RunReceipt;

/// Runs the supervisor state machine for a governed workload.
pub fn run_supervisor() -> io::Result<RunReceipt> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::supervisor not yet implemented",
    ))
}
