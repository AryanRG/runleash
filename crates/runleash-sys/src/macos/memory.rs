//! macOS per-process physical footprint memory probe (section 4.3; implemented in Milestone 3).

use std::io;

use runleash_core::traits::{MemoryProbe, MemorySample, ProbeError, ProcId};

/// macOS `MemoryProbe` backed by `proc_pid_rusage(RUSAGE_INFO_V4)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsMemoryProbe;

impl MemoryProbe for MacOsMemoryProbe {
    fn name(&self) -> &'static str {
        "macos-phys-footprint"
    }

    fn sample(&self, _id: ProcId) -> Result<MemorySample, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsMemoryProbe::sample not yet implemented",
        )))
    }
}
