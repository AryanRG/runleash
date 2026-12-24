//! Binary size and duration parsing and formatting (section 3.1; implemented in Milestone 1).

use core::fmt;
use std::time::Duration;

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

/// Parses a binary size such as `512MiB`, `4GiB`, or `4G` into bytes.
pub fn parse_size(_input: &str) -> Result<u64, UnitParseError> {
    Err(UnitParseError::Unsupported)
}

/// Parses a duration such as `90s`, `30m`, `2h`, `7d`, or `0`.
pub fn parse_duration(_input: &str) -> Result<Duration, UnitParseError> {
    Err(UnitParseError::Unsupported)
}
