#![forbid(unsafe_code)]

//! Safe workspace artifact and worktree scanner, dependency graph builder,
//! planner, and journaled reaper (section 3.5).
//!
//! All filesystem access inside scanned trees goes exclusively through `SafeFs`.

pub mod apply;
pub mod git;
pub mod graph;
pub mod journal;
pub mod plan;
pub mod repo;
pub mod scan;
pub mod signatures;

use core::ops::ControlFlow;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use runleash_core::traits::SafeFs;

/// Maximum byte size allowed when reading marker, manifest, or config files
/// through `SafeFs::read_regular_file_capped` (sections 3.5.2 and 4.7).
pub const MAX_READ_BYTES: usize = 1024 * 1024;

/// Standard 43-byte signature prefix of a `CACHEDIR.TAG` file.
pub const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// Encodes a path into a lossy UTF-8 string plus optional standard base64 of the
/// exact OS bytes when the path is not valid UTF-8 (section 3.1).
#[must_use]
pub fn encode_path_doc(path: &Path) -> (String, Option<String>) {
    match path.to_str() {
        Some(s) => (s.to_owned(), None),
        None => (
            path.to_string_lossy().into_owned(),
            Some(base64_encode(path.as_os_str().as_bytes())),
        ),
    }
}

/// Standard RFC 4648 base64 encoder with `=` padding.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Formats a Unix epoch timestamp in nanoseconds as a UTC RFC 3339 string
/// (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_rfc3339_utc(timestamp_ns: i128) -> Option<String> {
    let secs = timestamp_ns.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);

    let (year, month, day) = civil_from_days(days)?;
    if !(0..=9999).contains(&year) {
        return None;
    }

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> `(year, month, day)`).
fn civil_from_days(days_since_epoch: i128) -> Option<(i64, u32, u32)> {
    let z = days_since_epoch.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i128::from(m <= 2);
    let year_i64 = i64::try_from(year).ok()?;
    let month_u32 = u32::try_from(m).ok()?;
    let day_u32 = u32::try_from(d).ok()?;
    Some((year_i64, month_u32, day_u32))
}

/// Reads all immediate child names of `dir` via `SafeFs::read_dir` and returns them sorted.
pub(crate) fn read_dir_sorted<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    fs.read_dir(dir, &mut |name| {
        names.push(name.to_os_string());
        ControlFlow::Continue(())
    })?;
    names.sort();
    Ok(names)
}

/// Deterministic 64-bit FNV-1a hash used for stable item identifiers.
#[must_use]
pub(crate) fn fnv1a_64(parts: &[&[u8]]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in *part {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_encodes_rfc4648_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn rfc3339_formats_known_timestamps() {
        assert_eq!(
            format_rfc3339_utc(0),
            Some("1970-01-01T00:00:00Z".to_owned())
        );
        // 2026-01-15T10:02:13Z = 1_768_471_333 seconds
        assert_eq!(
            format_rfc3339_utc(1_768_471_333_i128 * 1_000_000_000),
            Some("2026-01-15T10:02:13Z".to_owned())
        );
        // Leap day: 2024-02-29T23:59:59Z = 1_709_251_199 seconds
        assert_eq!(
            format_rfc3339_utc(1_709_251_199_i128 * 1_000_000_000),
            Some("2024-02-29T23:59:59Z".to_owned())
        );
    }
}
