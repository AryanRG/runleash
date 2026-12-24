//! SafeFs and HandleProbe contract tests (expanded in Milestone 4).

use std::io;
use std::path::Path;

use runleash_core::traits::SafeFs;
use runleash_sys::unix::safe_fs::UnixSafeFs;

#[test]
fn unix_safe_fs_stub_returns_unsupported() {
    let fs = UnixSafeFs;
    let err = fs
        .open_root(Path::new("/tmp"))
        .expect_err("M0 stub should return Unsupported");
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
}
