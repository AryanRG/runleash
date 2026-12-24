//! Python virtual environment signature verification (section 3.5.2; implemented in Milestone 9).

use std::io;

use runleash_core::traits::SafeFs;

/// Checks whether `dir` matches the strict `venv` signature via `SafeFs`.
pub fn check_venv<F: SafeFs>(_fs: &F, _dir: &F::Dir) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::signatures::venv not yet implemented",
    ))
}
