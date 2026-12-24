//! Process workload fixtures (memory allocation, forking, signal ignoring, log floods).

use std::io;

/// Entry point for process-oriented fixture modes (expanded in Milestones 3 and 7).
pub fn run_process_fixture(_alloc_mib: usize) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "leash-fixture process mode not yet implemented",
    ))
}
