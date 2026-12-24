//! In-memory fake `HandleProbe` for open-handle and working-directory refusal tests.

use std::io;
use std::path::PathBuf;

use runleash_core::traits::{HandleProbe, HandleReport};

/// In-memory fake `HandleProbe`.
#[derive(Clone, Debug, Default)]
pub struct FakeHandleProbe {
    pub report: HandleReport,
}

impl FakeHandleProbe {
    #[must_use]
    pub fn new(report: HandleReport) -> Self {
        Self { report }
    }
}

impl HandleProbe for FakeHandleProbe {
    fn users_of(&self, _roots: &[PathBuf]) -> io::Result<HandleReport> {
        Ok(self.report.clone())
    }
}
