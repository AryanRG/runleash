//! Read-only Linux cgroup v2 memory scope inspection (section 4.4; implemented in Milestone 2).

use std::io;

use runleash_core::traits::MemoryScope;

/// Reads finite cgroup v2 memory scopes applying to the current process.
pub fn read_cgroup_scopes(_host_total_bytes: u64) -> io::Result<Vec<MemoryScope>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "linux::cgroup::read_cgroup_scopes not yet implemented",
    ))
}
