//! In-memory fakes for `SafeFs` and `Journal`.

use core::ops::ControlFlow;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use runleash_core::traits::{
    EntryStat, FileId, FileKind, Journal, JournalRecord, ReadError, ResolvedPath, SafeFs,
};

/// In-memory entry stored inside `FakeSafeFs`.
#[derive(Clone, Debug)]
pub enum FakeNode {
    Dir {
        stat: EntryStat,
        children: BTreeMap<OsString, PathBuf>,
    },
    Regular {
        stat: EntryStat,
        content: Vec<u8>,
    },
    Symlink {
        stat: EntryStat,
        target: PathBuf,
    },
    Other {
        stat: EntryStat,
    },
}

impl FakeNode {
    #[must_use]
    pub fn stat(&self) -> EntryStat {
        match self {
            Self::Dir { stat, .. }
            | Self::Regular { stat, .. }
            | Self::Symlink { stat, .. }
            | Self::Other { stat } => *stat,
        }
    }
}

/// Handle to an open directory in `FakeSafeFs`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FakeDir {
    pub path: PathBuf,
    pub id: FileId,
}

#[derive(Debug, Default)]
struct FakeFsState {
    nodes: HashMap<PathBuf, FakeNode>,
    mounts: HashMap<PathBuf, Vec<PathBuf>>,
    next_inode: u64,
}

/// In-memory fake `SafeFs` for unit tests in `runleash-prune` and `runleash-governor`.
#[derive(Debug, Default)]
pub struct FakeSafeFs {
    state: Mutex<FakeFsState>,
}

impl FakeSafeFs {
    #[must_use]
    pub fn new() -> Self {
        let fs = Self::default();
        let _ = fs.add_dir(Path::new("/"), 1, 1000, 0);
        fs
    }

    pub fn add_dir(&self, path: &Path, device: u64, uid: u32, mtime_ns: i128) -> FileId {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.next_inode += 1;
        let id = FileId {
            device,
            inode: state.next_inode,
        };
        let stat = EntryStat {
            id,
            kind: FileKind::Directory,
            mode: 0o755,
            uid,
            size: 0,
            allocated_bytes: 0,
            links: 2,
            mtime_ns,
        };
        state.nodes.insert(
            path.to_path_buf(),
            FakeNode::Dir {
                stat,
                children: BTreeMap::new(),
            },
        );
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Some(FakeNode::Dir { children, .. }) = state.nodes.get_mut(parent) {
                children.insert(name.to_os_string(), path.to_path_buf());
            }
        }
        id
    }

    pub fn add_file(
        &self,
        path: &Path,
        device: u64,
        uid: u32,
        mtime_ns: i128,
        content: Vec<u8>,
    ) -> FileId {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.next_inode += 1;
        let id = FileId {
            device,
            inode: state.next_inode,
        };
        let len = u64::try_from(content.len()).unwrap_or(u64::MAX);
        let stat = EntryStat {
            id,
            kind: FileKind::Regular,
            mode: 0o644,
            uid,
            size: len,
            allocated_bytes: len,
            links: 1,
            mtime_ns,
        };
        state
            .nodes
            .insert(path.to_path_buf(), FakeNode::Regular { stat, content });
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Some(FakeNode::Dir { children, .. }) = state.nodes.get_mut(parent) {
                children.insert(name.to_os_string(), path.to_path_buf());
            }
        }
        id
    }

    pub fn add_symlink(
        &self,
        path: &Path,
        device: u64,
        uid: u32,
        mtime_ns: i128,
        target: PathBuf,
    ) -> FileId {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.next_inode += 1;
        let id = FileId {
            device,
            inode: state.next_inode,
        };
        let stat = EntryStat {
            id,
            kind: FileKind::Symlink,
            mode: 0o777,
            uid,
            size: 0,
            allocated_bytes: 0,
            links: 1,
            mtime_ns,
        };
        state
            .nodes
            .insert(path.to_path_buf(), FakeNode::Symlink { stat, target });
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Some(FakeNode::Dir { children, .. }) = state.nodes.get_mut(parent) {
                children.insert(name.to_os_string(), path.to_path_buf());
            }
        }
        id
    }

    pub fn set_mounts_beneath(&self, dir: &Path, mounts: Vec<PathBuf>) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.mounts.insert(dir.to_path_buf(), mounts);
    }
}

impl SafeFs for FakeSafeFs {
    type Dir = FakeDir;

    fn open_root(&self, path: &Path) -> io::Result<Self::Dir> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.nodes.get(path) {
            Some(FakeNode::Dir { stat, .. }) => Ok(FakeDir {
                path: path.to_path_buf(),
                id: stat.id,
            }),
            Some(_) => Err(io::Error::new(io::ErrorKind::NotADirectory, "not a dir")),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "root not found")),
        }
    }

    fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir> {
        let mut current = root.path.clone();
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for comp in relative.components() {
            match comp {
                Component::Normal(part) => {
                    current.push(part);
                    match state.nodes.get(&current) {
                        Some(FakeNode::Dir { .. }) => {}
                        Some(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::NotADirectory,
                                "component is not a directory",
                            ));
                        }
                        None => {
                            return Err(io::Error::new(
                                io::ErrorKind::NotFound,
                                "component not found",
                            ));
                        }
                    }
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "only normal relative components allowed",
                    ));
                }
            }
        }
        match state.nodes.get(&current) {
            Some(FakeNode::Dir { stat, .. }) => Ok(FakeDir {
                path: current,
                id: stat.id,
            }),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "dir not found")),
        }
    }

    fn identity(&self, dir: &Self::Dir) -> io::Result<FileId> {
        Ok(dir.id)
    }

    fn read_dir(
        &self,
        dir: &Self::Dir,
        visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
    ) -> io::Result<()> {
        let names: Vec<OsString> = {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match state.nodes.get(&dir.path) {
                Some(FakeNode::Dir { children, .. }) => children.keys().cloned().collect(),
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::NotADirectory,
                        "not a directory",
                    ));
                }
                None => return Err(io::Error::new(io::ErrorKind::NotFound, "dir not found")),
            }
        };
        for name in names {
            if matches!(visit(name.as_os_str()), ControlFlow::Break(())) {
                break;
            }
        }
        Ok(())
    }

    fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat> {
        let child = dir.path.join(name);
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .nodes
            .get(&child)
            .map(FakeNode::stat)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "entry not found"))
    }

    fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf> {
        let child = dir.path.join(name);
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.nodes.get(&child) {
            Some(FakeNode::Symlink { target, .. }) => Ok(target.clone()),
            Some(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "not a symlink")),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "link not found")),
        }
    }

    fn read_regular_file_capped(
        &self,
        dir: &Self::Dir,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ReadError> {
        let child = dir.path.join(name);
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match state.nodes.get(&child) {
            Some(FakeNode::Regular { content, .. }) => {
                if content.len() > max_bytes {
                    Err(ReadError::TooLarge)
                } else {
                    Ok(content.clone())
                }
            }
            Some(_) => Err(ReadError::NotRegular),
            None => Err(ReadError::NotFound),
        }
    }

    fn resolve(&self, path: &Path) -> io::Result<ResolvedPath> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut ids = Vec::new();
        let mut cursor = Some(path);
        while let Some(p) = cursor {
            if let Some(node) = state.nodes.get(p) {
                ids.push(node.stat().id);
            }
            cursor = p.parent();
        }
        Ok(ResolvedPath {
            path: path.to_path_buf(),
            ids,
        })
    }

    fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Ok(state.mounts.get(&dir.path).cloned().unwrap_or_default())
    }

    fn sync_dir(&self, _dir: &Self::Dir) -> io::Result<()> {
        Ok(())
    }

    fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
        let src = parent.path.join(from);
        let dst = parent.path.join(to);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.nodes.contains_key(&dst) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "target already exists",
            ));
        }
        let Some(node) = state.nodes.remove(&src) else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "source not found"));
        };
        state.nodes.insert(dst.clone(), node);
        if let Some(FakeNode::Dir { children, .. }) = state.nodes.get_mut(&parent.path) {
            children.remove(from);
            children.insert(to.to_os_string(), dst);
        }
        Ok(())
    }

    fn remove_tree(&self, parent: &Self::Dir, name: &OsStr, expected: FileId) -> io::Result<()> {
        let target = parent.path.join(name);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(node) = state.nodes.get(&target) else {
            return Err(io::Error::new(io::ErrorKind::NotFound, "target not found"));
        };
        if node.stat().id != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "identity mismatch",
            ));
        }
        let to_remove: Vec<PathBuf> = state
            .nodes
            .keys()
            .filter(|k| k.starts_with(&target))
            .cloned()
            .collect();
        for path in to_remove {
            state.nodes.remove(&path);
        }
        if let Some(FakeNode::Dir { children, .. }) = state.nodes.get_mut(&parent.path) {
            children.remove(name);
        }
        Ok(())
    }
}

/// In-memory fake `Journal`.
#[derive(Clone, Debug, Default)]
pub struct FakeJournal {
    pub records: Vec<JournalRecord>,
}

impl Journal for FakeJournal {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()> {
        self.records.push(record.clone());
        Ok(())
    }

    fn unfinished(&self) -> io::Result<Vec<JournalRecord>> {
        let mut latest_by_item: BTreeMap<String, JournalRecord> = BTreeMap::new();
        for rec in &self.records {
            latest_by_item.insert(rec.item_id.clone(), rec.clone());
        }
        Ok(latest_by_item
            .into_values()
            .filter(|r| !r.kind.is_final())
            .collect())
    }
}
