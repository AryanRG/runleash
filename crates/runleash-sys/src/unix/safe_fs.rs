//! Descriptor-relative `SafeFs` implementation (section 4.7; implemented in Milestone 4).

use core::ops::ControlFlow;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::traits::{EntryStat, FileId, ReadError, ResolvedPath, SafeFs};

/// Open directory descriptor managed by `UnixSafeFs`.
#[derive(Debug)]
pub struct UnixDir {
    _private: (),
}

/// Unix implementation of `SafeFs` using `openat` and `O_NOFOLLOW`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnixSafeFs;

fn unsupported_io<T>() -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "UnixSafeFs not yet implemented",
    ))
}

impl SafeFs for UnixSafeFs {
    type Dir = UnixDir;

    fn open_root(&self, _path: &Path) -> io::Result<Self::Dir> {
        unsupported_io()
    }

    fn open_dir_beneath(&self, _root: &Self::Dir, _relative: &Path) -> io::Result<Self::Dir> {
        unsupported_io()
    }

    fn identity(&self, _dir: &Self::Dir) -> io::Result<FileId> {
        unsupported_io()
    }

    fn read_dir(
        &self,
        _dir: &Self::Dir,
        _visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
    ) -> io::Result<()> {
        unsupported_io()
    }

    fn lstat_at(&self, _dir: &Self::Dir, _name: &OsStr) -> io::Result<EntryStat> {
        unsupported_io()
    }

    fn read_link_at(&self, _dir: &Self::Dir, _name: &OsStr) -> io::Result<PathBuf> {
        unsupported_io()
    }

    fn read_regular_file_capped(
        &self,
        _dir: &Self::Dir,
        _name: &OsStr,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, ReadError> {
        Err(ReadError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "UnixSafeFs not yet implemented",
        )))
    }

    fn resolve(&self, _path: &Path) -> io::Result<ResolvedPath> {
        unsupported_io()
    }

    fn mounts_beneath(&self, _dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
        unsupported_io()
    }

    fn sync_dir(&self, _dir: &Self::Dir) -> io::Result<()> {
        unsupported_io()
    }

    fn rename_exclusive(&self, _parent: &Self::Dir, _from: &OsStr, _to: &OsStr) -> io::Result<()> {
        unsupported_io()
    }

    fn remove_tree(&self, _parent: &Self::Dir, _name: &OsStr, _expected: FileId) -> io::Result<()> {
        unsupported_io()
    }
}
