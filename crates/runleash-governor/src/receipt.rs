//! Disk-full-safe receipt writing and reserve file handling (sections 3.3.9 and 5.5).

use std::io;
use std::path::Path;

use runleash_core::schema::run::RunReceipt;

/// Writes a `runleash.run/v1` receipt atomically with no-replace semantics.
pub fn write_receipt(_path: &Path, _receipt: &RunReceipt) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::receipt not yet implemented",
    ))
}
