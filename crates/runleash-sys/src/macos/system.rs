//! macOS system memory pressure, swap, total RAM, load average, and disk probes (section 4.3).

use std::ffi::CStr;
use std::io;
use std::mem::{self, MaybeUninit};
use std::path::Path;
use std::ptr;

use runleash_core::traits::{
    MemoryScope, PressureLevel, PressureReading, ScopeKind, SwapReading, SystemProbe,
};

/// Host load averages over 1, 5, and 15 minutes.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct LoadAverage {
    pub one: f64,
    pub five: f64,
    pub fifteen: f64,
}

/// Layout matching Darwin `<sys/sysctl.h>` `struct loadavg`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct RawLoadAvg {
    ldavg: [u32; 3],
    fscale: libc::c_long,
}

/// Decodes `kern.memorystatus_vm_pressure_level` into a [`PressureLevel`].
///
/// Darwin reports 1 (normal), 2 (warning), or 4 (critical); any other value
/// is rejected as unrecognized.
#[must_use]
pub fn decode_pressure_level(raw: i32) -> Option<PressureLevel> {
    match raw {
        1 => Some(PressureLevel::Normal),
        2 => Some(PressureLevel::Warning),
        4 => Some(PressureLevel::Critical),
        _ => None,
    }
}

/// Decodes fixed-point load averages from Darwin `struct loadavg`.
#[must_use]
pub fn decode_loadavg(ldavg: [u32; 3], fscale: i64) -> Option<LoadAverage> {
    if fscale <= 0 {
        return None;
    }
    let scale = fscale as f64;
    let one = f64::from(ldavg[0]) / scale;
    let five = f64::from(ldavg[1]) / scale;
    let fifteen = f64::from(ldavg[2]) / scale;
    if !one.is_finite() || !five.is_finite() || !fifteen.is_finite() {
        return None;
    }
    Some(LoadAverage { one, five, fifteen })
}

/// Reads a fixed-size C POD value via `sysctlbyname`.
///
/// Callers must pass only plain-old-data types `T` for which every initialized
/// byte pattern of length `size_of::<T>()` is valid.
fn sysctl_byname_pod<T: Copy>(name: &CStr) -> io::Result<T> {
    let mut value = MaybeUninit::<T>::zeroed();
    let mut size: libc::size_t = mem::size_of::<T>();
    // SAFETY: `name` is a NUL-terminated C string, `value` provides `size`
    // writable bytes matching `T`, `size` is a valid writable `size_t`, and
    // `newp`/`newlen` are null and zero for a read-only query.
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            value.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != mem::size_of::<T>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "sysctl {} returned {size} bytes, expected {}",
                name.to_string_lossy(),
                mem::size_of::<T>()
            ),
        ));
    }
    // SAFETY: `sysctlbyname` returned 0 and wrote exactly `size_of::<T>()`
    // bytes into `value`. Callers only pass C POD types (`u64`, `c_int`,
    // `xsw_usage`, `RawLoadAvg`) for which any initialized byte pattern is valid.
    let out = unsafe { value.assume_init() };
    Ok(out)
}

fn read_memsize() -> io::Result<u64> {
    sysctl_byname_pod::<u64>(c"hw.memsize")
}

fn read_pressure_level() -> io::Result<PressureLevel> {
    let raw = sysctl_byname_pod::<libc::c_int>(c"kern.memorystatus_vm_pressure_level")?;
    decode_pressure_level(raw).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unrecognized kern.memorystatus_vm_pressure_level: {raw}"),
        )
    })
}

fn read_swap_usage() -> io::Result<SwapReading> {
    let xsw = sysctl_byname_pod::<libc::xsw_usage>(c"vm.swapusage")?;
    Ok(SwapReading {
        total: xsw.xsu_total,
        used: xsw.xsu_used,
    })
}

/// Reads the host 1, 5, and 15 minute load averages via `vm.loadavg`.
pub fn read_loadavg() -> io::Result<LoadAverage> {
    let raw = sysctl_byname_pod::<RawLoadAvg>(c"vm.loadavg")?;
    decode_loadavg(raw.ldavg, raw.fscale).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid vm.loadavg payload: fscale={}", raw.fscale),
        )
    })
}

/// macOS `SystemProbe` backed by `sysctlbyname` and `statvfs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsSystemProbe;

impl SystemProbe for MacOsSystemProbe {
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
        let mut degraded = Vec::new();

        let total = match read_memsize() {
            Ok(bytes) if bytes > 0 => bytes,
            _ => {
                degraded.push("memsize_unavailable");
                0
            }
        };

        let pressure = match read_pressure_level() {
            Ok(level) => Some(PressureReading::Level(level)),
            Err(_) => {
                degraded.push("pressure_unavailable");
                None
            }
        };

        let swap = match read_swap_usage() {
            Ok(reading) => Some(reading),
            Err(_) => {
                degraded.push("swap_unavailable");
                None
            }
        };

        Ok(vec![MemoryScope {
            kind: ScopeKind::Host,
            total,
            available: None,
            pressure,
            swap,
            degraded,
        }])
    }

    fn total_memory(&self) -> io::Result<u64> {
        let bytes = read_memsize()?;
        if bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hw.memsize returned 0 bytes",
            ));
        }
        Ok(bytes)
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
    use super::*;

    #[test]
    fn decode_pressure_level_maps_known_darwin_values() {
        assert_eq!(decode_pressure_level(1), Some(PressureLevel::Normal));
        assert_eq!(decode_pressure_level(2), Some(PressureLevel::Warning));
        assert_eq!(decode_pressure_level(4), Some(PressureLevel::Critical));
        for raw in [0, 3, 5, -1] {
            assert_eq!(decode_pressure_level(raw), None);
        }
    }

    #[test]
    fn decode_loadavg_scales_fixed_point_values() {
        let avg = decode_loadavg([2048, 3072, 1024], 2048).expect("valid loadavg");
        assert!((avg.one - 1.0).abs() < 1e-12);
        assert!((avg.five - 1.5).abs() < 1e-12);
        assert!((avg.fifteen - 0.5).abs() < 1e-12);
    }

    #[test]
    fn decode_loadavg_rejects_non_positive_scale() {
        assert_eq!(decode_loadavg([2048, 2048, 2048], 0), None);
        assert_eq!(decode_loadavg([2048, 2048, 2048], -2048), None);
    }

    #[test]
    fn total_memory_is_positive() {
        let total = MacOsSystemProbe.total_memory().expect("hw.memsize");
        assert!(total > 0);
    }

    #[test]
    fn memory_scopes_returns_host_scope() {
        let scopes = MacOsSystemProbe.memory_scopes().expect("memory scopes");
        assert_eq!(scopes.len(), 1);
        let scope = &scopes[0];
        assert_eq!(scope.kind, ScopeKind::Host);
        assert!(scope.total > 0);
        assert!(scope.available.is_none());
        assert!(scope.pressure.is_some());
    }

    #[test]
    fn read_loadavg_returns_finite_non_negative_values() {
        let avg = read_loadavg().expect("vm.loadavg");
        assert!(avg.one.is_finite() && avg.one >= 0.0);
        assert!(avg.five.is_finite() && avg.five >= 0.0);
        assert!(avg.fifteen.is_finite() && avg.fifteen >= 0.0);
    }

    #[test]
    fn disk_free_root_is_positive() {
        let free = MacOsSystemProbe
            .disk_free(Path::new("/"))
            .expect("statvfs /");
        assert!(free > 0);
    }

    #[test]
    fn disk_free_missing_path_returns_not_found() {
        let err = MacOsSystemProbe
            .disk_free(Path::new("/nonexistent-runleash-path-12345"))
            .expect_err("missing path should fail");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }
}
