//! Fake `SystemProbe` for deterministic `check` and capacity policy tests.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::traits::{MemoryScope, SystemProbe};

/// In-memory fake `SystemProbe`.
#[derive(Clone, Debug, Default)]
pub struct FakeSystemProbe {
    pub scopes: Vec<MemoryScope>,
    pub default_disk_free_bytes: u64,
    pub disk_free_by_path: HashMap<PathBuf, u64>,
}

impl FakeSystemProbe {
    #[must_use]
    pub fn new(scopes: Vec<MemoryScope>, default_disk_free_bytes: u64) -> Self {
        Self {
            scopes,
            default_disk_free_bytes,
            disk_free_by_path: HashMap::new(),
        }
    }
}

impl SystemProbe for FakeSystemProbe {
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>> {
        if self.scopes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no fake memory scopes configured",
            ));
        }
        Ok(self.scopes.clone())
    }

    fn total_memory(&self) -> io::Result<u64> {
        self.scopes
            .iter()
            .map(|s| s.total)
            .min()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no fake memory scopes"))
    }

    fn disk_free(&self, path: &Path) -> io::Result<u64> {
        Ok(self
            .disk_free_by_path
            .get(path)
            .copied()
            .unwrap_or(self.default_disk_free_bytes))
    }
}
