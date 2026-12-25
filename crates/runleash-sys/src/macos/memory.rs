//! macOS per-process physical footprint memory probe (section 4.3).

use std::io;
use std::mem::MaybeUninit;

use runleash_core::traits::{MemoryProbe, MemorySample, ProbeError, ProcId, ProcessTable};

use crate::macos::process::MacOsProcessTable;

/// macOS `MemoryProbe` backed by `proc_pid_rusage(RUSAGE_INFO_V4)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsMemoryProbe;

impl MemoryProbe for MacOsMemoryProbe {
    fn name(&self) -> &'static str {
        "macos-phys-footprint"
    }

    fn sample(&self, id: ProcId) -> Result<MemorySample, ProbeError> {
        if id.pid <= 0 || id.start.is_none() {
            return Err(ProbeError::Denied);
        }

        let info = MacOsProcessTable.lookup(id.pid)?;
        if info.id != id || info.zombie {
            return Err(ProbeError::Gone);
        }

        // SAFETY: `libc::rusage_info_v4` is a plain C struct composed solely of integer
        // fields and a `[u8; 16]` array, so all-zero bytes represent a valid value.
        let mut rusage: libc::rusage_info_v4 = unsafe { MaybeUninit::zeroed().assume_init() };

        // SAFETY: `proc_pid_rusage` takes `rusage_info_t *buffer` (an opaque pointer to the
        // `rusage_info_v4` struct in C `<libproc.h>`). Casting `&mut rusage` to
        // `*mut libc::rusage_info_t` passes the address of `rusage`, which matches
        // `RUSAGE_INFO_V4` in size and alignment.
        let rc = unsafe {
            libc::proc_pid_rusage(
                id.pid,
                libc::RUSAGE_INFO_V4,
                (&mut rusage as *mut libc::rusage_info_v4).cast::<libc::rusage_info_t>(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ESRCH) => Err(ProbeError::Gone),
                Some(libc::EPERM | libc::EACCES) => Err(ProbeError::Denied),
                _ => Err(ProbeError::Other(err)),
            };
        }

        match MacOsProcessTable.lookup(id.pid) {
            Ok(after) if after.id != id => return Err(ProbeError::Gone),
            Err(ProbeError::Denied) => return Err(ProbeError::Gone),
            _ => {}
        }

        let physical_now = rusage.ri_phys_footprint;
        let lifetime_peak = rusage.ri_lifetime_max_phys_footprint.max(physical_now);

        Ok(MemorySample {
            physical_now,
            lifetime_peak: Some(lifetime_peak),
            degraded: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_sample_reads_current_process_footprint_and_peak() {
        let pid = i32::try_from(std::process::id()).unwrap();
        let info = MacOsProcessTable.lookup(pid).unwrap();
        let probe = MacOsMemoryProbe;
        let sample = probe.sample(info.id).unwrap();
        assert!(sample.physical_now > 0);
        let peak = sample.lifetime_peak.expect("macOS reports lifetime_peak");
        assert!(
            peak >= sample.physical_now,
            "expected lifetime_peak ({peak}) >= physical_now ({})",
            sample.physical_now
        );
        assert!(!sample.degraded);

        assert!(matches!(
            probe.sample(ProcId { pid, start: None }),
            Err(ProbeError::Denied)
        ));
    }
}
