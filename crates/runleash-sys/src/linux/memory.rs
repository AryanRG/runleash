//! Linux per-process memory probe backed by `/proc/<pid>/smaps_rollup` (section 4.4).

use std::fs;
use std::io;

use runleash_core::traits::{MemoryProbe, MemorySample, ProbeError, ProcId, ProcessTable};

use crate::linux::process::{LinuxProcessTable, map_io_to_probe_error};

/// Probe identifier when `Pss_Anon` and `Pss_Shmem` are available (Linux 5.3+).
pub const PROBE_PSS_ANON_SHMEM_SWAP: &str = "linux-pss-anon-shmem-swap";

/// Probe identifier when falling back to `Pss + SwapPss` or `VmRSS + VmSwap`.
pub const PROBE_PSS_SWAP: &str = "linux-pss-swap";

/// Parses a single `<Key>: <num> kB` line from `/proc/<pid>/smaps_rollup` or `status`
/// and returns the value in kibibytes.
fn parse_kb_value(rest: &str) -> Option<u64> {
    let mut tokens = rest.split_ascii_whitespace();
    let num: u64 = tokens.next()?.parse().ok()?;
    Some(num)
}

/// Parses `/proc/<pid>/smaps_rollup` text according to the section 4.4 formula:
///
/// - If `Pss_Anon` and `Pss_Shmem` are present (Linux 5.3+):
///   `physical_now = Pss_Anon + Pss_Shmem + SwapPss`, `degraded = false`.
/// - Otherwise if `Pss` is present:
///   `physical_now = Pss + SwapPss`, `degraded = true`.
/// - Empty text (0 bytes or whitespace only) means the process dropped its memory map
///   while exiting and returns `ProbeError::Gone`.
/// - Non-empty text lacking the expected fields returns `ProbeError::Other`.
pub fn parse_smaps_rollup(text: &str) -> Result<MemorySample, ProbeError> {
    if text.trim().is_empty() {
        return Err(ProbeError::Gone);
    }

    let mut pss: Option<u64> = None;
    let mut pss_anon: Option<u64> = None;
    let mut pss_shmem: Option<u64> = None;
    let mut swap_pss: Option<u64> = None;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "Pss" => pss = parse_kb_value(rest),
            "Pss_Anon" => pss_anon = parse_kb_value(rest),
            "Pss_Shmem" => pss_shmem = parse_kb_value(rest),
            "SwapPss" => swap_pss = parse_kb_value(rest),
            _ => {}
        }
    }

    let swap = swap_pss.unwrap_or(0);
    if let (Some(anon), Some(shmem)) = (pss_anon, pss_shmem) {
        let total_kb = anon.saturating_add(shmem).saturating_add(swap);
        return Ok(MemorySample {
            physical_now: total_kb.saturating_mul(1024),
            lifetime_peak: None,
            degraded: false,
        });
    }

    if let Some(total_pss) = pss {
        let total_kb = total_pss.saturating_add(swap);
        return Ok(MemorySample {
            physical_now: total_kb.saturating_mul(1024),
            lifetime_peak: None,
            degraded: true,
        });
    }

    Err(ProbeError::Other(io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed smaps_rollup: missing Pss fields",
    )))
}

/// Parses `VmRSS + VmSwap` from `/proc/<pid>/status` (section 4.4).
///
/// Missing `VmRSS` lines or empty text are handled as `ProbeError::Gone` (exiting
/// process or kernel thread with no memory map). The returned sample is marked degraded.
pub fn parse_status_memory(text: &str) -> Result<MemorySample, ProbeError> {
    if text.trim().is_empty() {
        return Err(ProbeError::Gone);
    }

    let mut vm_rss: Option<u64> = None;
    let mut vm_swap: Option<u64> = None;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "VmRSS" => vm_rss = parse_kb_value(rest),
            "VmSwap" => vm_swap = parse_kb_value(rest),
            _ => {}
        }
    }

    let Some(rss) = vm_rss else {
        return Err(ProbeError::Gone);
    };
    let total_kb = rss.saturating_add(vm_swap.unwrap_or(0));
    Ok(MemorySample {
        physical_now: total_kb.saturating_mul(1024),
        lifetime_peak: None,
        degraded: true,
    })
}

/// Returns the receipt probe name corresponding to a sample's degraded flag (section 4.4).
#[must_use]
pub const fn probe_name_for_sample(sample: MemorySample) -> &'static str {
    if sample.degraded {
        PROBE_PSS_SWAP
    } else {
        PROBE_PSS_ANON_SHMEM_SWAP
    }
}

/// Linux `MemoryProbe` reading `Pss_Anon + Pss_Shmem + SwapPss` from `/proc/<pid>/smaps_rollup`,
/// falling back to `VmRSS + VmSwap` from `/proc/<pid>/status` when `smaps_rollup` returns a
/// permission error.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxMemoryProbe;

impl LinuxMemoryProbe {
    /// Reads the cheap `VmRSS + VmSwap` upper-bound estimate from `/proc/<pid>/status`
    /// used by the adaptive sampler skip heuristic (section 4.4).
    pub fn sample_fast_estimate(&self, id: ProcId) -> Result<u64, ProbeError> {
        verify_live_non_zombie(id)?;
        let sample = read_status_memory(id.pid)?;
        reverify_identity(id)?;
        Ok(sample.physical_now)
    }
}

fn verify_live_non_zombie(id: ProcId) -> Result<(), ProbeError> {
    if id.pid <= 0 || id.start.is_none() {
        return Err(ProbeError::Denied);
    }
    let info = LinuxProcessTable.lookup(id.pid)?;
    if info.id != id || info.zombie {
        return Err(ProbeError::Gone);
    }
    Ok(())
}

fn reverify_identity(id: ProcId) -> Result<(), ProbeError> {
    match LinuxProcessTable.lookup(id.pid) {
        Ok(after) if after.id != id => Err(ProbeError::Gone),
        Err(ProbeError::Denied) => Err(ProbeError::Gone),
        _ => Ok(()),
    }
}

fn read_status_memory(pid: i32) -> Result<MemorySample, ProbeError> {
    let text = fs::read_to_string(format!("/proc/{pid}/status")).map_err(map_io_to_probe_error)?;
    parse_status_memory(&text)
}

impl MemoryProbe for LinuxMemoryProbe {
    fn name(&self) -> &'static str {
        PROBE_PSS_ANON_SHMEM_SWAP
    }

    fn sample(&self, id: ProcId) -> Result<MemorySample, ProbeError> {
        verify_live_non_zombie(id)?;

        let smaps_path = format!("/proc/{}/smaps_rollup", id.pid);
        let sample = match fs::read_to_string(&smaps_path) {
            Ok(text) => parse_smaps_rollup(&text)?,
            Err(err) => match map_io_to_probe_error(err) {
                ProbeError::Denied => read_status_memory(id.pid)?,
                other => return Err(other),
            },
        };

        reverify_identity(id)?;
        Ok(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_MODERN_SMAPS: &str = "\
55f5575e9000-7ffebd5d1000 ---p 00000000 00:00 0 [rollup]
Rss:                 728 kB
Pss:                 500 kB
Pss_Dirty:           108 kB
Pss_Anon:            100 kB
Pss_File:            350 kB
Pss_Shmem:            50 kB
Swap:                 40 kB
SwapPss:              25 kB
";

    const SAMPLE_OLD_KERNEL_SMAPS: &str = "\
55f5575e9000-7ffebd5d1000 ---p 00000000 00:00 0 [rollup]
Rss:                 728 kB
Pss:                 200 kB
SwapPss:              30 kB
";

    #[test]
    fn parse_smaps_rollup_excludes_pss_file_on_modern_kernel() {
        let sample = parse_smaps_rollup(SAMPLE_MODERN_SMAPS).unwrap();
        assert_eq!(sample.physical_now, (100 + 50 + 25) * 1024);
        assert_eq!(sample.lifetime_peak, None);
        assert!(!sample.degraded);
        assert_eq!(probe_name_for_sample(sample), PROBE_PSS_ANON_SHMEM_SWAP);
    }

    #[test]
    fn parse_smaps_rollup_falls_back_to_pss_plus_swap_pss_when_split_missing() {
        let sample = parse_smaps_rollup(SAMPLE_OLD_KERNEL_SMAPS).unwrap();
        assert_eq!(sample.physical_now, (200 + 30) * 1024);
        assert_eq!(sample.lifetime_peak, None);
        assert!(sample.degraded);
        assert_eq!(probe_name_for_sample(sample), PROBE_PSS_SWAP);
    }

    #[test]
    fn parse_smaps_rollup_treats_empty_file_as_gone_and_garbage_as_other() {
        assert!(matches!(parse_smaps_rollup(""), Err(ProbeError::Gone)));
        assert!(matches!(
            parse_smaps_rollup("   \n\t\n"),
            Err(ProbeError::Gone)
        ));
        assert!(matches!(
            parse_smaps_rollup("NotAValidHeader\nRss: 100 kB\n"),
            Err(ProbeError::Other(_))
        ));
    }

    #[test]
    fn parse_status_memory_reads_rss_plus_swap_and_treats_missing_rss_as_gone() {
        let status = "Name:\tsleep\nVmRSS:\t   400 kB\nVmSwap:\t    12 kB\n";
        let sample = parse_status_memory(status).unwrap();
        assert_eq!(sample.physical_now, (400 + 12) * 1024);
        assert_eq!(sample.lifetime_peak, None);
        assert!(sample.degraded);

        let no_rss = "Name:\tkworker\nState:\tI (idle)\n";
        assert!(matches!(parse_status_memory(no_rss), Err(ProbeError::Gone)));
        assert!(matches!(parse_status_memory(""), Err(ProbeError::Gone)));
    }

    #[test]
    fn live_sample_reads_current_process_memory() {
        let pid = i32::try_from(std::process::id()).unwrap();
        let info = LinuxProcessTable.lookup(pid).unwrap();
        let probe = LinuxMemoryProbe;
        let sample = probe.sample(info.id).unwrap();
        assert!(sample.physical_now > 0);
        assert_eq!(sample.lifetime_peak, None);

        let est = probe.sample_fast_estimate(info.id).unwrap();
        assert!(est > 0);

        // Missing start time must return Denied.
        assert!(matches!(
            probe.sample(ProcId { pid, start: None }),
            Err(ProbeError::Denied)
        ));
    }
}
