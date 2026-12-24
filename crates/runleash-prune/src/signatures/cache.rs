//! Named test and linter cache signature verification (section 3.5.2; Milestone 9).

use std::io;

use runleash_core::traits::SafeFs;

/// Checks whether `dir` matches a recognized cache signature via `SafeFs`.
pub fn check_cache<F: SafeFs>(_fs: &F, _dir: &F::Dir) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::signatures::cache not yet implemented",
    ))
}
