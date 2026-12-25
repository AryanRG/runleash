//! Linux system memory, PSI, swap, cgroup scopes, load average, and disk free
//! probes (section 4.4).

use std::fs;
use std::io;
use std::path::Path;

use runleash_core::traits::{MemoryScope, ScopeKind, SwapReading, SystemProbe};

use crate::linux::cgroup::{self, HostMemoryContext};

/// Parsed subset of `/proc/meminfo`, converted from `kB` to bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemInfo {
    pub mem_total: Option<u64>,
    pub mem_available: Option<u64>,
    pub swap_total: Option<u64>,
    pub swap_free: Option<u64>,
}

/// System load averages from `/proc/loadavg`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LoadAverage {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Parses `MemTotal`, `MemAvailable`, `SwapTotal`, and `SwapFree` from
/// `/proc/meminfo`, converting `kB` values to bytes with saturating arithmetic.
#[must_use]
pub fn parse_meminfo(content: &str) -> MemInfo {
    let mut mem_total = None;
    let mut mem_available = None;
    let mut swap_total = None;
    let mut swap_free = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        match key {
            "MemTotal:" => mem_total = parse_meminfo_kb(&mut parts),
            "MemAvailable:" => mem_available = parse_meminfo_kb(&mut parts),
            "SwapTotal:" => swap_total = parse_meminfo_kb(&mut parts),
            "SwapFree:" => swap_free = parse_meminfo_kb(&mut parts),
            _ => {}
        }
    }

    MemInfo {
        mem_total,
        mem_available,
        swap_total,
        swap_free,
    }
}

fn parse_meminfo_kb(parts: &mut std::str::SplitWhitespace<'_>) -> Option<u64> {
    let value_str = parts.next()?;
    if value_str.is_empty() || !value_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value = value_str.parse::<u64>().ok()?;
    match parts.next() {
        Some("kB") if parts.next().is_none() => Some(value.saturating_mul(1024)),
        _ => None,
    }
}

/// Parses the first three finite, non-negative load averages from `/proc/loadavg`.
#[must_use]
pub fn parse_loadavg(content: &str) -> Option<LoadAverage> {
    let mut parts = content.split_whitespace();
    let one = parse_nonneg_finite_f64(parts.next()?)?;
    let five = parse_nonneg_finite_f64(parts.next()?)?;
    let fifteen = parse_nonneg_finite_f64(parts.next()?)?;
    Some(LoadAverage { one, five, fifteen })
}

fn parse_nonneg_finite_f64(raw: &str) -> Option<f64> {
    if raw.starts_with('-') {
        return None;
    }
    let value = raw.parse::<f64>().ok()?;
    if value.is_finite() && value >= 0.0 {
        Some(value)
    } else {
        None
    }
}

/// Reads and parses `/proc/loadavg`.
pub fn read_loadavg() -> io::Result<LoadAverage> {
    let content = fs::read_to_string("/proc/loadavg")?;
    parse_loadavg(&content)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid /proc/loadavg contents"))
}

/// Builds the host `MemoryScope` from optional `/proc/meminfo` and
/// `/proc/pressure/memory` contents, marking any missing or invalid sensor in
/// `degraded`.
#[must_use]
pub fn build_host_scope(meminfo: Option<&str>, psi: Option<&str>) -> MemoryScope {
    let mut degraded = Vec::new();
    let (total, available, swap) = match meminfo {
        None => {
            degraded.push("meminfo_unavailable");
            degraded.push("swap_unavailable");
            (0, None, None)
        }
        Some(text) => {
            let parsed = parse_meminfo(text);
            if parsed.mem_total.is_none() || parsed.mem_available.is_none() {
                degraded.push("meminfo_unavailable");
            }
            let swap = match (parsed.swap_total, parsed.swap_free) {
                (Some(swap_total), Some(swap_free)) => Some(SwapReading {
                    total: swap_total,
                    used: swap_total.saturating_sub(swap_free),
                }),
                _ => {
                    degraded.push("swap_unavailable");
                    None
                }
            };
            (parsed.mem_total.unwrap_or(0), parsed.mem_available, swap)
        }
    };

    let pressure = match psi.and_then(cgroup::parse_psi_memory) {
        Some(reading) => Some(reading),
        None => {
            degraded.push("psi_unavailable");
            None
        }
    };

    MemoryScope {
        kind: ScopeKind::Host,
        total,
        available,
        pressure,
        swap,
        degraded,
    }
}

/// Linux `SystemProbe` reading `/proc/meminfo`, `/proc/pressure/memory`,
/// cgroup v2 scopes, and `statvfs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxSystemProbe;

impl SystemProbe for LinuxSystemProbe {
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
        let meminfo = fs::read_to_string("/proc/meminfo").ok();
        let psi = fs::read_to_string("/proc/pressure/memory").ok();
        let mut host_scope = build_host_scope(meminfo.as_deref(), psi.as_deref());

        let host_ctx = HostMemoryContext {
            total_bytes: host_scope.total,
            available_bytes: host_scope.available,
            swap: host_scope.swap,
        };

        match cgroup::discover_cgroup_scopes(&host_ctx) {
            Ok(discovery) => {
                for tag in discovery.degraded {
                    if !host_scope.degraded.contains(&tag) {
                        host_scope.degraded.push(tag);
                    }
                }
                let mut scopes = Vec::with_capacity(1 + discovery.scopes.len());
                scopes.push(host_scope);
                scopes.extend(discovery.scopes);
                Ok(scopes)
            }
            Err(_) => {
                if !host_scope.degraded.contains(&"cgroup_unavailable") {
                    host_scope.degraded.push("cgroup_unavailable");
                }
                Ok(vec![host_scope])
            }
        }
    }

    fn total_memory(&self) -> io::Result<u64> {
        let scopes = self.memory_scopes()?;
        scopes
            .iter()
            .map(|scope| scope.total)
            .filter(|&total| total > 0)
            .min()
            .ok_or_else(|| io::Error::other("unable to determine total system memory"))
    }

    fn disk_free(&self, path: &Path) -> io::Result<u64> {
        let stat = rustix::fs::statvfs(path).map_err(io::Error::from)?;
        let block_size = if stat.f_frsize != 0 {
            stat.f_frsize
        } else {
            stat.f_bsize
        };
        Ok(stat.f_bavail.saturating_mul(block_size))
    }
}

#[cfg(test)]
mod tests {
    use runleash_core::traits::PressureReading;

    use super::*;

    #[test]
    fn parse_meminfo_variants() {
        let normal = "\
MemTotal:       33554432 kB
MemFree:         8388608 kB
MemAvailable:   16777216 kB
SwapTotal:       4194304 kB
SwapFree:        1048576 kB
";
        assert_eq!(
            parse_meminfo(normal),
            MemInfo {
                mem_total: Some(33_554_432 * 1024),
                mem_available: Some(16_777_216 * 1024),
                swap_total: Some(4_194_304 * 1024),
                swap_free: Some(1_048_576 * 1024),
            }
        );

        let swapless = "\
MemTotal: 1024 kB
MemAvailable: 512 kB
SwapTotal: 0 kB
SwapFree: 0 kB
";
        assert_eq!(
            parse_meminfo(swapless),
            MemInfo {
                mem_total: Some(1024 * 1024),
                mem_available: Some(512 * 1024),
                swap_total: Some(0),
                swap_free: Some(0),
            }
        );

        let missing_avail = "\
MemTotal: 1024 kB
SwapTotal: 0 kB
SwapFree: 0 kB
";
        assert_eq!(
            parse_meminfo(missing_avail),
            MemInfo {
                mem_total: Some(1024 * 1024),
                mem_available: None,
                swap_total: Some(0),
                swap_free: Some(0),
            }
        );

        let malformed = "\
MemTotal: notanumber kB
MemAvailable: 1024 MB
SwapTotal: 100 kB extra
SwapFree: -5 kB
";
        assert_eq!(
            parse_meminfo(malformed),
            MemInfo {
                mem_total: None,
                mem_available: None,
                swap_total: None,
                swap_free: None,
            }
        );
    }

    #[test]
    fn parse_loadavg_variants() {
        assert_eq!(
            parse_loadavg("0.52 0.58 0.59 1/123 4567\n"),
            Some(LoadAverage {
                one: 0.52,
                five: 0.58,
                fifteen: 0.59,
            })
        );
        assert_eq!(
            parse_loadavg("0 1.5 2.25"),
            Some(LoadAverage {
                one: 0.0,
                five: 1.5,
                fifteen: 2.25,
            })
        );
        assert!(parse_loadavg("0.1 0.2").is_none());
        assert!(parse_loadavg("-0.1 0.2 0.3").is_none());
        assert!(parse_loadavg("-0.0 0.2 0.3").is_none());
        assert!(parse_loadavg("NaN 0.2 0.3").is_none());
        assert!(parse_loadavg("inf 0.2 0.3").is_none());
        assert!(parse_loadavg("bad 0.2 0.3").is_none());
    }

    #[test]
    fn parse_host_psi_variants() {
        let valid = "\
some avg10=1.20 avg60=0.40 avg300=0.10 total=100
full avg10=0.30 avg60=0.10 avg300=0.05 total=50
";
        assert_eq!(
            cgroup::parse_psi_memory(valid),
            Some(PressureReading::Psi {
                some: 1.2,
                full: 0.3
            })
        );
        assert!(cgroup::parse_psi_memory("some avg10=1.20\n").is_none());
        assert!(cgroup::parse_psi_memory("some avg10=bad\nfull avg10=0.0\n").is_none());
    }

    #[test]
    fn build_host_scope_fallbacks() {
        let meminfo = "\
MemTotal: 1000 kB
MemAvailable: 600 kB
SwapTotal: 500 kB
SwapFree: 200 kB
";
        let psi = "some avg10=0.50\nfull avg10=0.10\n";

        let full_scope = build_host_scope(Some(meminfo), Some(psi));
        assert_eq!(full_scope.kind, ScopeKind::Host);
        assert_eq!(full_scope.total, 1000 * 1024);
        assert_eq!(full_scope.available, Some(600 * 1024));
        assert_eq!(
            full_scope.pressure,
            Some(PressureReading::Psi {
                some: 0.5,
                full: 0.1
            })
        );
        assert_eq!(
            full_scope.swap,
            Some(SwapReading {
                total: 500 * 1024,
                used: 300 * 1024,
            })
        );
        assert!(full_scope.degraded.is_empty());

        let no_psi = build_host_scope(Some(meminfo), None);
        assert_eq!(no_psi.available, Some(600 * 1024));
        assert_eq!(no_psi.pressure, None);
        assert_eq!(no_psi.degraded, vec!["psi_unavailable"]);

        let missing_all = build_host_scope(None, None);
        assert_eq!(missing_all.kind, ScopeKind::Host);
        assert_eq!(missing_all.total, 0);
        assert_eq!(missing_all.available, None);
        assert_eq!(missing_all.pressure, None);
        assert_eq!(missing_all.swap, None);
        assert!(missing_all.degraded.contains(&"meminfo_unavailable"));
        assert!(missing_all.degraded.contains(&"psi_unavailable"));
        assert!(missing_all.degraded.contains(&"swap_unavailable"));

        let missing_avail_and_swap = build_host_scope(Some("MemTotal: 1000 kB\n"), None);
        assert_eq!(missing_avail_and_swap.total, 1000 * 1024);
        assert_eq!(missing_avail_and_swap.available, None);
        assert_eq!(missing_avail_and_swap.swap, None);
        assert!(
            missing_avail_and_swap
                .degraded
                .contains(&"meminfo_unavailable")
        );
        assert!(
            missing_avail_and_swap
                .degraded
                .contains(&"swap_unavailable")
        );
        assert!(missing_avail_and_swap.degraded.contains(&"psi_unavailable"));
    }

    #[test]
    fn live_linux_system_probe_and_loadavg() {
        let probe = LinuxSystemProbe;
        let scopes = probe.memory_scopes().unwrap();
        assert!(!scopes.is_empty());
        assert_eq!(scopes[0].kind, ScopeKind::Host);
        assert!(scopes[0].total > 0);

        let total = probe.total_memory().unwrap();
        assert!(total > 0);

        let free = probe.disk_free(Path::new("/")).unwrap();
        assert!(free > 0);

        let missing = probe.disk_free(Path::new("/nonexistent-runleash-path-for-test"));
        assert_eq!(missing.unwrap_err().kind(), io::ErrorKind::NotFound);

        let loadavg = read_loadavg().unwrap();
        assert!(loadavg.one.is_finite() && loadavg.one >= 0.0);
        assert!(loadavg.five.is_finite() && loadavg.five >= 0.0);
        assert!(loadavg.fifteen.is_finite() && loadavg.fifteen >= 0.0);
    }
}
