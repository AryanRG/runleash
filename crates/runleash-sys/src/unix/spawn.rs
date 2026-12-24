//! Workload and guardian process spawning (section 4.6; implemented in Milestone 7).

use std::io;

/// Result of launching a workload leader in a new session.
#[derive(Debug)]
pub struct SpawnedWorkload {
    pub pid: i32,
}

/// Stub launcher for starting a workload in a new session.
pub fn spawn_workload() -> io::Result<SpawnedWorkload> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "workload spawn not yet implemented",
    ))
}
