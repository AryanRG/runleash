//! Linux per-process memory probe backed by `/proc/<pid>/smaps_rollup`
//! (section 4.4; implemented in Milestone 3).

use std::io;

use runleash_core::traits::{MemoryProbe, MemorySample, ProbeError, ProcId};

/// Linux `MemoryProbe` reading `Pss_Anon + Pss_Shmem + SwapPss`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxMemoryProbe;

impl MemoryProbe for LinuxMemoryProbe {
    fn name(&self) -> &'static str {
        "linux-pss-anon-shmem-swap"
    }

    fn sample(&self, _id: ProcId) -> Result<MemorySample, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxMemoryProbe::sample not yet implemented",
        )))
    }
}
