//! Cargo target directory signature verification (section 3.5.2; Milestone 9).

use std::io;

use runleash_core::traits::SafeFs;

/// Checks whether `dir` matches the strict `cargo-target` signature via `SafeFs`.
pub fn check_cargo_target<F: SafeFs>(_fs: &F, _dir: &F::Dir) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "prune::signatures::cargo_target not yet implemented",
    ))
}
