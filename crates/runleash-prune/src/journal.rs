//! Append-only JSONL journal record encoding and recovery state helpers (section 3.5.7).

use std::io;

use runleash_core::traits::JournalRecord;

/// Parses a single JSONL journal line into a `JournalRecord`.
pub fn decode_record(line: &str) -> io::Result<JournalRecord> {
    serde_json::from_str(line).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Serializes a `JournalRecord` into a single JSONL line (without trailing newline).
pub fn encode_record(record: &JournalRecord) -> io::Result<String> {
    serde_json::to_string(record).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}
