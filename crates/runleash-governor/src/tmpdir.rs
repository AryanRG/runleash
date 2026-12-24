//! Private per-run temporary directory creation and descriptor-based cleanup (section 3.3.4).

use std::io;
use std::path::PathBuf;

use runleash_core::traits::FileId;

/// Created private temp directory and its verified identity.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RunTmpDir {
    pub path: PathBuf,
    pub id: FileId,
    pub in_memory: bool,
}

/// Allocates a private `0700` temp directory under the resolved temp root.
pub fn create_run_tmp_dir() -> io::Result<RunTmpDir> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::tmpdir not yet implemented",
    ))
}
