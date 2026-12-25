//! Binary size and duration parsing and formatting (section 3.1).

use core::fmt;
use std::time::Duration;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const TIB: u64 = 1024 * GIB;
const PIB: u64 = 1024 * TIB;

const MS_PER_SEC: u64 = 1_000;
const MS_PER_MIN: u64 = 60 * MS_PER_SEC;
const MS_PER_HOUR: u64 = 60 * MS_PER_MIN;
const MS_PER_DAY: u64 = 24 * MS_PER_HOUR;

/// Error returned when parsing a human-readable size or duration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum UnitParseError {
    Unsupported,
    InvalidFormat(String),
    Overflow(String),
}

impl fmt::Display for UnitParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("unit parsing not yet implemented"),
            Self::InvalidFormat(val) => write!(f, "invalid size or duration: `{val}`"),
            Self::Overflow(val) => write!(f, "size or duration overflows range: `{val}`"),
        }
    }
}

impl std::error::Error for UnitParseError {}

/// Parses a binary size such as `512MiB`, `4GiB`, `4G`, `1.5GiB`, or `0` into bytes.
///
/// All units are binary powers of 1024 (section 3.1).
pub fn parse_size(input: &str) -> Result<u64, UnitParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(UnitParseError::InvalidFormat(input.to_owned()));
    }

    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_digit() {
        return Err(UnitParseError::InvalidFormat(input.to_owned()));
    }

    // Split numeric prefix (ASCII digits and at most one decimal point) from unit suffix.
    let mut num_end = 0;
    let mut dot_pos: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b.is_ascii_digit() {
            num_end = idx + 1;
        } else if b == b'.' && dot_pos.is_none() {
            dot_pos = Some(idx);
            num_end = idx + 1;
        } else {
            break;
        }
    }

    let num_str = &trimmed[..num_end];
    let unit_part = trimmed[num_end..].trim_start();

    let multiplier = parse_size_unit(unit_part)
        .ok_or_else(|| UnitParseError::InvalidFormat(input.to_owned()))?;

    if let Some(dot) = dot_pos {
        let int_str = &num_str[..dot];
        let frac_str = &num_str[dot + 1..];
        if int_str.is_empty() || frac_str.is_empty() || multiplier == 1 {
            return Err(UnitParseError::InvalidFormat(input.to_owned()));
        }

        let whole: u128 = int_str
            .parse()
            .map_err(|_| UnitParseError::Overflow(input.to_owned()))?;
        let mult_u128 = u128::from(multiplier);
        let whole_bytes = whole
            .checked_mul(mult_u128)
            .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;

        // Strip trailing zeros in the fractional part to avoid unnecessary scaling overflow.
        let frac_trimmed = frac_str.trim_end_matches('0');
        let frac_bytes = if frac_trimmed.is_empty() {
            0u128
        } else {
            if frac_trimmed.len() > 18 {
                return Err(UnitParseError::InvalidFormat(input.to_owned()));
            }
            let frac_val: u128 = frac_trimmed
                .parse()
                .map_err(|_| UnitParseError::InvalidFormat(input.to_owned()))?;
            let denom = 10u128
                .checked_pow(
                    u32::try_from(frac_trimmed.len())
                        .map_err(|_| UnitParseError::InvalidFormat(input.to_owned()))?,
                )
                .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;
            let numer = frac_val
                .checked_mul(mult_u128)
                .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;
            numer / denom
        };

        let total = whole_bytes
            .checked_add(frac_bytes)
            .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;
        u64::try_from(total).map_err(|_| UnitParseError::Overflow(input.to_owned()))
    } else {
        let value: u64 = num_str
            .parse()
            .map_err(|_| UnitParseError::Overflow(input.to_owned()))?;
        value
            .checked_mul(multiplier)
            .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))
    }
}

fn parse_size_unit(unit: &str) -> Option<u64> {
    if unit.is_empty() {
        return Some(1);
    }
    match unit.to_ascii_lowercase().as_str() {
        "b" => Some(1),
        "k" | "ki" | "kib" | "kb" => Some(KIB),
        "m" | "mi" | "mib" | "mb" => Some(MIB),
        "g" | "gi" | "gib" | "gb" => Some(GIB),
        "t" | "ti" | "tib" | "tb" => Some(TIB),
        "p" | "pi" | "pib" | "pb" => Some(PIB),
        _ => None,
    }
}

/// Parses a duration such as `500ms`, `90s`, `30m`, `2h`, `7d`, `1h30m`, or `0`.
///
/// Bare `"0"` is accepted as zero duration. Any non-zero duration requires a unit suffix
/// (`ms`, `s`, `m`, `h`, or `d`). Compound durations must list units in strictly decreasing
/// order without duplicates. Overflowing `u64` milliseconds returns `UnitParseError::Overflow`.
pub fn parse_duration(input: &str) -> Result<Duration, UnitParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(UnitParseError::InvalidFormat(input.to_owned()));
    }

    if trimmed == "0" {
        return Ok(Duration::ZERO);
    }

    let bytes = trimmed.as_bytes();
    let mut pos = 0;
    let mut total_ms: u64 = 0;
    let mut last_rank: Option<u8> = None;

    while pos < bytes.len() {
        let digit_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == digit_start {
            return Err(UnitParseError::InvalidFormat(input.to_owned()));
        }
        let num_str = &trimmed[digit_start..pos];

        let unit_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_alphabetic() {
            pos += 1;
        }
        if pos == unit_start {
            return Err(UnitParseError::InvalidFormat(input.to_owned()));
        }
        let unit_str = &trimmed[unit_start..pos];

        let (mult_ms, rank) = match unit_str {
            "d" => (MS_PER_DAY, 4u8),
            "h" => (MS_PER_HOUR, 3u8),
            "m" => (MS_PER_MIN, 2u8),
            "s" => (MS_PER_SEC, 1u8),
            "ms" => (1u64, 0u8),
            _ => return Err(UnitParseError::InvalidFormat(input.to_owned())),
        };

        if let Some(prev_rank) = last_rank {
            if rank >= prev_rank {
                return Err(UnitParseError::InvalidFormat(input.to_owned()));
            }
        }
        last_rank = Some(rank);

        let value: u64 = num_str
            .parse()
            .map_err(|_| UnitParseError::Overflow(input.to_owned()))?;
        let part_ms = value
            .checked_mul(mult_ms)
            .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;
        total_ms = total_ms
            .checked_add(part_ms)
            .ok_or_else(|| UnitParseError::Overflow(input.to_owned()))?;
    }

    Ok(Duration::from_millis(total_ms))
}

/// Formats a byte count into an exact binary size string that round-trips through `parse_size`.
#[must_use]
pub fn format_size(bytes: u64) -> String {
    if bytes == 0 {
        return "0B".to_owned();
    }
    if bytes % PIB == 0 {
        return format!("{}PiB", bytes / PIB);
    }
    if bytes % TIB == 0 {
        return format!("{}TiB", bytes / TIB);
    }
    if bytes % GIB == 0 {
        return format!("{}GiB", bytes / GIB);
    }
    if bytes % MIB == 0 {
        return format!("{}MiB", bytes / MIB);
    }
    if bytes % KIB == 0 {
        return format!("{}KiB", bytes / KIB);
    }
    format!("{bytes}B")
}

/// Formats a `Duration` into a human-readable string that round-trips through `parse_duration`
/// for all millisecond-precision durations fitting in `u64` milliseconds.
#[must_use]
pub fn format_duration(duration: Duration) -> String {
    let total_ms = duration.as_millis();
    if total_ms == 0 {
        return "0".to_owned();
    }

    let mut rem = total_ms;
    let mut out = String::new();

    let units: &[(u128, &str)] = &[
        (u128::from(MS_PER_DAY), "d"),
        (u128::from(MS_PER_HOUR), "h"),
        (u128::from(MS_PER_MIN), "m"),
        (u128::from(MS_PER_SEC), "s"),
        (1, "ms"),
    ];

    for &(unit_ms, suffix) in units {
        if rem >= unit_ms {
            let count = rem / unit_ms;
            rem %= unit_ms;
            out.push_str(&count.to_string());
            out.push_str(suffix);
        }
    }

    out
}

/// Converts a `Duration` to integer milliseconds for JSON rendering, saturating at `u64::MAX`.
#[must_use]
pub fn duration_to_ms_u64(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parse_size_valid_binary_units() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("0B").unwrap(), 0);
        assert_eq!(parse_size("0GiB").unwrap(), 0);
        assert_eq!(parse_size("42").unwrap(), 42);
        assert_eq!(parse_size("1024B").unwrap(), 1024);
        assert_eq!(parse_size("1024b").unwrap(), 1024);
        assert_eq!(parse_size("1K").unwrap(), KIB);
        assert_eq!(parse_size("1Ki").unwrap(), KIB);
        assert_eq!(parse_size("1KiB").unwrap(), KIB);
        assert_eq!(parse_size("1KB").unwrap(), KIB);
        assert_eq!(parse_size("512MiB").unwrap(), 512 * MIB);
        assert_eq!(parse_size("64M").unwrap(), 64 * MIB);
        assert_eq!(parse_size("64mib").unwrap(), 64 * MIB);
        assert_eq!(parse_size("4GiB").unwrap(), 4 * GIB);
        assert_eq!(parse_size("4G").unwrap(), 4 * GIB);
        assert_eq!(parse_size("4g").unwrap(), 4 * GIB);
        assert_eq!(parse_size("4GB").unwrap(), 4 * GIB);
        assert_eq!(parse_size("2TiB").unwrap(), 2 * TIB);
        assert_eq!(parse_size("2T").unwrap(), 2 * TIB);
        assert_eq!(parse_size("1PiB").unwrap(), PIB);
        assert_eq!(parse_size("1P").unwrap(), PIB);
        assert_eq!(parse_size(" 4 GiB ").unwrap(), 4 * GIB);
        assert_eq!(parse_size("1.5GiB").unwrap(), GIB + 512 * MIB);
        assert_eq!(parse_size("0.5MiB").unwrap(), 512 * KIB);
        assert_eq!(parse_size("2.0GiB").unwrap(), 2 * GIB);
        assert_eq!(parse_size(&u64::MAX.to_string()).unwrap(), u64::MAX);
    }

    #[test]
    fn parse_size_rejects_invalid_and_overflow() {
        for bad in [
            "",
            "   ",
            "-4GiB",
            "+4GiB",
            "GiB",
            ".5GiB",
            "1.GiB",
            "1.2.3GiB",
            "1.5",
            "1.5B",
            "4 0GiB",
            "4foo",
            "4EiB",
            "10ms",
            "NaNGiB",
            "1.0000000000000000001GiB",
        ] {
            assert!(
                matches!(parse_size(bad), Err(UnitParseError::InvalidFormat(_))),
                "expected InvalidFormat for `{bad}`, got {:?}",
                parse_size(bad)
            );
        }

        for huge in [
            "18446744073709551616",
            "16384PiB",
            "99999999999999999999GiB",
            "16384.5PiB",
        ] {
            assert!(
                matches!(parse_size(huge), Err(UnitParseError::Overflow(_))),
                "expected Overflow for `{huge}`, got {:?}",
                parse_size(huge)
            );
        }
    }

    #[test]
    fn parse_duration_valid_cases() {
        assert_eq!(parse_duration("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("0ms").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("0s").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("0m").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("0h").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("0d").unwrap(), Duration::ZERO);
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("30m").unwrap(), Duration::from_secs(30 * 60));
        assert_eq!(
            parse_duration("2h").unwrap(),
            Duration::from_secs(2 * 60 * 60)
        );
        assert_eq!(
            parse_duration("7d").unwrap(),
            Duration::from_secs(7 * 24 * 60 * 60)
        );
        assert_eq!(
            parse_duration("1h30m").unwrap(),
            Duration::from_secs(90 * 60)
        );
        assert_eq!(
            parse_duration("2m10s").unwrap(),
            Duration::from_secs(2 * 60 + 10)
        );
        assert_eq!(
            parse_duration("1d2h3m4s5ms").unwrap(),
            Duration::from_millis(
                MS_PER_DAY + 2 * MS_PER_HOUR + 3 * MS_PER_MIN + 4 * MS_PER_SEC + 5
            )
        );
        assert_eq!(
            parse_duration(" 45m ").unwrap(),
            Duration::from_secs(45 * 60)
        );
    }

    #[test]
    fn parse_duration_rejects_invalid_and_overflow() {
        for bad in [
            "", "   ", "30", "-5s", "+5s", "1.5s", "s", "ms", "5w", "5y", "5ns", "5us", "1M",
            "10S", "1s2s", "30s1m", "1m 30s", "1h30", "1h-30m",
        ] {
            assert!(
                matches!(parse_duration(bad), Err(UnitParseError::InvalidFormat(_))),
                "expected InvalidFormat for `{bad}`, got {:?}",
                parse_duration(bad)
            );
        }

        for huge in [
            "18446744073709551616ms",
            "99999999999999999999s",
            "213503982335d",
        ] {
            assert!(
                matches!(parse_duration(huge), Err(UnitParseError::Overflow(_))),
                "expected Overflow for `{huge}`, got {:?}",
                parse_duration(huge)
            );
        }
    }

    #[test]
    fn format_size_and_duration_examples() {
        assert_eq!(format_size(0), "0B");
        assert_eq!(format_size(4 * GIB), "4GiB");
        assert_eq!(format_size(64 * MIB), "64MiB");
        assert_eq!(format_size(512 * KIB), "512KiB");
        assert_eq!(format_size(1536), "1536B");

        assert_eq!(format_duration(Duration::ZERO), "0");
        assert_eq!(format_duration(Duration::from_millis(500)), "500ms");
        assert_eq!(format_duration(Duration::from_secs(30 * 60)), "30m");
        assert_eq!(format_duration(Duration::from_secs(2 * 3600)), "2h");
        assert_eq!(format_duration(Duration::from_secs(7 * 86400)), "7d");
        assert_eq!(format_duration(Duration::from_secs(90)), "1m30s");
    }

    proptest! {
        #[test]
        fn prop_size_format_round_trips(bytes in any::<u64>()) {
            let formatted = format_size(bytes);
            prop_assert_eq!(parse_size(&formatted), Ok(bytes));
        }

        #[test]
        fn prop_duration_format_round_trips(ms in any::<u64>()) {
            let dur = Duration::from_millis(ms);
            let formatted = format_duration(dur);
            prop_assert_eq!(parse_duration(&formatted), Ok(dur));
        }

        #[test]
        fn prop_parse_size_never_panics_on_arbitrary_strings(
            s in "\\PC{0,128}",
            semi in "[0-9. \\t+-]{0,24}[a-zA-Z]{0,6}",
        ) {
            if let Ok(bytes) = parse_size(&s) {
                prop_assert_eq!(parse_size(&format_size(bytes)), Ok(bytes));
            }
            if let Ok(bytes) = parse_size(&semi) {
                prop_assert_eq!(parse_size(&format_size(bytes)), Ok(bytes));
            }
        }

        #[test]
        fn prop_parse_duration_never_panics_on_arbitrary_strings(
            s in "\\PC{0,128}",
            semi in "([0-9]{0,12}[a-zA-Z]{0,3}){0,6}",
        ) {
            if let Ok(dur) = parse_duration(&s) {
                prop_assert_eq!(parse_duration(&format_duration(dur)), Ok(dur));
            }
            if let Ok(dur) = parse_duration(&semi) {
                prop_assert_eq!(parse_duration(&format_duration(dur)), Ok(dur));
            }
        }
    }
}
