//! macOS system memory pressure, swap, total RAM, and disk probes
//! (section 4.3; implemented in Milestone 2).

use std::io;
use std::path::Path;

use runleash_core::traits::{MemoryScope, SystemProbe};

/// macOS `SystemProbe` backed by `sysctlbyname` and `statfs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsSystemProbe;

impl SystemProbe for MacOsSystemProbe {
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsSystemProbe::memory_scopes not yet implemented",
        ))
    }

    fn total_memory(&self) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsSystemProbe::total_memory not yet implemented",
        ))
    }

    fn disk_free(&self, _path: &Path) -> io::Result<u64> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsSystemProbe::disk_free not yet implemented",
        ))
    }
}
