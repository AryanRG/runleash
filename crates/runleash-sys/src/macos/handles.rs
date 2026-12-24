//! macOS open-handle and memory-mapping probe (section 4.3; implemented in Milestone 4).

use std::io;
use std::path::PathBuf;

use runleash_core::traits::{HandleProbe, HandleReport};

/// macOS `HandleProbe` backed by `libproc` APIs.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsHandleProbe;

impl HandleProbe for MacOsHandleProbe {
    fn users_of(&self, _roots: &[PathBuf]) -> io::Result<HandleReport> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsHandleProbe::users_of not yet implemented",
        ))
    }
}
