//! Linux open-handle and memory-mapping probe via `/proc` (section 4.4; implemented in Milestone 4).

use std::io;
use std::path::PathBuf;

use runleash_core::traits::{HandleProbe, HandleReport};

/// Linux `HandleProbe` scanning `/proc/<pid>/{cwd,root,exe,fd,maps}`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxHandleProbe;

impl HandleProbe for LinuxHandleProbe {
    fn users_of(&self, _roots: &[PathBuf]) -> io::Result<HandleReport> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxHandleProbe::users_of not yet implemented",
        ))
    }
}
