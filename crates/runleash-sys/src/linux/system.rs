//! Linux system memory, PSI, swap, cgroup scopes, and disk free probes
//! (section 4.4; implemented in Milestone 2).

use std::io;
use std::path::Path;

use runleash_core::traits::{MemoryScope, SystemProbe};

/// Linux `SystemProbe` reading `/proc/meminfo`, `/proc/pressure/memory`,
/// cgroup v2 scopes, and `statvfs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxSystemProbe;

impl SystemProbe for LinuxSystemProbe {
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxSystemProbe::memory_scopes not yet implemented",
        ))
    }

    fn total_memory(&self) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxSystemProbe::total_memory not yet implemented",
        ))
    }

    fn disk_free(&self, _path: &Path) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxSystemProbe::disk_free not yet implemented",
        ))
    }
}
