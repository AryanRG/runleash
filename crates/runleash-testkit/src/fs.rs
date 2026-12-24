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
        const MAX_SYMLINKS: usize = 40;

        enum OwnedComp {
            RootDir,
            CurDir,
            ParentDir,
            Normal(OsString),
        }

        fn push_components_front(queue: &mut std::collections::VecDeque<OwnedComp>, p: &Path) {
            for comp in p.components().rev() {
                let owned = match comp {
                    Component::RootDir => OwnedComp::RootDir,
                    Component::CurDir => OwnedComp::CurDir,
                    Component::ParentDir => OwnedComp::ParentDir,
                    Component::Normal(part) => OwnedComp::Normal(part.to_os_string()),
                    Component::Prefix(_) => continue,
                };
                queue.push_front(owned);
            }
        }

        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let mut pending = std::collections::VecDeque::new();
        push_components_front(&mut pending, path);

        let mut current = PathBuf::new();
        let mut symlink_hops: usize = 0;

        while let Some(comp) = pending.pop_front() {
            match comp {
                OwnedComp::RootDir => {
                    current = PathBuf::from("/");
                }
                OwnedComp::CurDir => {}
                OwnedComp::ParentDir => {
                    current.pop();
                }
                OwnedComp::Normal(part) => {
                    let candidate = current.join(&part);
                    match state.nodes.get(&candidate) {
                        Some(FakeNode::Symlink { target, .. }) => {
                            symlink_hops += 1;
                            if symlink_hops > MAX_SYMLINKS {
                                return Err(io::Error::other("too many levels of symbolic links"));
                            }
                            if target.is_absolute() {
                                current = PathBuf::new();
                            }
                            push_components_front(&mut pending, target);
                        }
                        _ => {
                            current = candidate;
                        }
                    }
                }
            }
        }

        let mut ids = Vec::new();
        let mut cursor = Some(current.as_path());
        while let Some(p) = cursor {
            if let Some(node) = state.nodes.get(p) {
                ids.push(node.stat().id);
            }
            cursor = p.parent();
        }
        Ok(ResolvedPath { path: current, ids })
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
        fn rewrite_prefix(path: &Path, src: &Path, dst: &Path) -> PathBuf {
            match path.strip_prefix(src) {
                Ok(rel) if rel.as_os_str().is_empty() => dst.to_path_buf(),
                Ok(rel) => dst.join(rel),
                Err(_) => path.to_path_buf(),
            }
        }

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
        if !state.nodes.contains_key(&src) {
            return Err(io::Error::new(io::ErrorKind::NotFound, "source not found"));
        }

        let subtree_keys: Vec<PathBuf> = state
            .nodes
            .keys()
            .filter(|k| k.starts_with(&src))
            .cloned()
            .collect();

        let mut moved = Vec::with_capacity(subtree_keys.len());
        for old_path in subtree_keys {
            if let Some(mut node) = state.nodes.remove(&old_path) {
                if let FakeNode::Dir { children, .. } = &mut node {
                    for child_path in children.values_mut() {
                        *child_path = rewrite_prefix(child_path, &src, &dst);
                    }
                }
                let new_path = rewrite_prefix(&old_path, &src, &dst);
                moved.push((new_path, node));
            }
        }
        for (new_path, node) in moved {
            state.nodes.insert(new_path, node);
        }

        let updated_mounts: HashMap<PathBuf, Vec<PathBuf>> = state
            .mounts
            .drain()
            .map(|(dir_path, list)| {
                let new_dir = rewrite_prefix(&dir_path, &src, &dst);
                let new_list = list
                    .into_iter()
                    .map(|m| rewrite_prefix(&m, &src, &dst))
                    .collect();
                (new_dir, new_list)
            })
            .collect();
        state.mounts = updated_mounts;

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
        let mut latest_by_key: BTreeMap<(String, String), JournalRecord> = BTreeMap::new();
        for rec in &self.records {
            latest_by_key.insert((rec.apply_id.clone(), rec.item_id.clone()), rec.clone());
        }
        Ok(latest_by_key
            .into_values()
            .filter(|r| !r.kind.is_final())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::traits::{JournalDirEntry, JournalRecordKind};

    #[test]
    fn rename_exclusive_moves_entire_subtree_and_mounts() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/work"), 1, 1000, 0);
        let venv_id = fs.add_dir(Path::new("/work/.venv"), 1, 1000, 0);
        let bin_id = fs.add_dir(Path::new("/work/.venv/bin"), 1, 1000, 0);
        let py_id = fs.add_file(
            Path::new("/work/.venv/bin/python"),
            1,
            1000,
            0,
            b"elf".to_vec(),
        );
        fs.add_dir(Path::new("/work/.venv2"), 1, 1000, 0);
        fs.set_mounts_beneath(
            Path::new("/work/.venv"),
            vec![PathBuf::from("/work/.venv/bin")],
        );

        let parent = fs.open_root(Path::new("/work")).unwrap();
        fs.rename_exclusive(&parent, OsStr::new(".venv"), OsStr::new(".trash"))
            .unwrap();

        assert!(fs.lstat_at(&parent, OsStr::new(".venv")).is_err());
        assert_eq!(
            fs.lstat_at(&parent, OsStr::new(".trash")).unwrap().id,
            venv_id
        );
        // Sibling with matching string prefix must remain untouched.
        assert!(fs.lstat_at(&parent, OsStr::new(".venv2")).is_ok());

        let trash_dir = fs.open_dir_beneath(&parent, Path::new(".trash")).unwrap();
        assert_eq!(
            fs.mounts_beneath(&trash_dir).unwrap(),
            vec![PathBuf::from("/work/.trash/bin")]
        );
        let bin_dir = fs.open_dir_beneath(&trash_dir, Path::new("bin")).unwrap();
        assert_eq!(fs.identity(&bin_dir).unwrap(), bin_id);
        assert_eq!(
            fs.lstat_at(&bin_dir, OsStr::new("python")).unwrap().id,
            py_id
        );
        assert_eq!(
            fs.read_regular_file_capped(&bin_dir, OsStr::new("python"), 64)
                .unwrap(),
            b"elf"
        );
    }

    #[test]
    fn resolve_follows_absolute_relative_chained_and_dangling_symlinks() {
        let fs = FakeSafeFs::new();
        let a_id = fs.add_dir(Path::new("/a"), 1, 1000, 0);
        fs.add_dir(Path::new("/a/b"), 1, 1000, 0);
        let c_id = fs.add_dir(Path::new("/a/c"), 1, 1000, 0);
        let target_id = fs.add_dir(Path::new("/a/c/real"), 1, 1000, 0);
        let file_id = fs.add_file(Path::new("/a/c/real/f.txt"), 1, 1000, 0, b"hi".to_vec());

        fs.add_symlink(
            Path::new("/a/b/rel_link"),
            1,
            1000,
            0,
            PathBuf::from("../c/abs_link"),
        );
        fs.add_symlink(
            Path::new("/a/c/abs_link"),
            1,
            1000,
            0,
            PathBuf::from("/a/c/real"),
        );

        let resolved = fs.resolve(Path::new("/a/b/rel_link/f.txt")).unwrap();
        assert_eq!(resolved.path, PathBuf::from("/a/c/real/f.txt"));
        assert_eq!(resolved.ids[0], file_id);
        assert_eq!(resolved.ids[1], target_id);
        assert_eq!(resolved.ids[2], c_id);
        assert_eq!(resolved.ids[3], a_id);

        // Dangling symlink resolves ancestor and appends non-existent suffix.
        fs.add_symlink(
            Path::new("/a/dangling"),
            1,
            1000,
            0,
            PathBuf::from("/a/c/missing/child"),
        );
        let dangling = fs.resolve(Path::new("/a/dangling")).unwrap();
        assert_eq!(dangling.path, PathBuf::from("/a/c/missing/child"));
        assert_eq!(dangling.ids[0], c_id);

        // Symlink loop fails with an error.
        fs.add_symlink(Path::new("/a/loop1"), 1, 1000, 0, PathBuf::from("loop2"));
        fs.add_symlink(Path::new("/a/loop2"), 1, 1000, 0, PathBuf::from("loop1"));
        assert!(fs.resolve(Path::new("/a/loop1")).is_err());
    }

    #[test]
    fn fake_journal_keys_records_by_apply_id_and_item_id() {
        let mut journal = FakeJournal::default();
        let entry = JournalDirEntry {
            original_path: PathBuf::from("/work/.venv"),
            trash_path: Some(PathBuf::from("/work/.runleash-trash-1")),
            id: FileId {
                device: 1,
                inode: 42,
            },
        };

        journal
            .append(&JournalRecord {
                apply_id: "apply-1".to_owned(),
                item_id: "item-a".to_owned(),
                kind: JournalRecordKind::Renaming,
                timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                directories: vec![entry.clone()],
                worktree_branch: None,
                worktree_git_dir: None,
                message: None,
            })
            .unwrap();
        journal
            .append(&JournalRecord {
                apply_id: "apply-2".to_owned(),
                item_id: "item-a".to_owned(),
                kind: JournalRecordKind::Done,
                timestamp_utc: "2026-01-01T00:01:00Z".to_owned(),
                directories: vec![entry],
                worktree_branch: None,
                worktree_git_dir: None,
                message: None,
            })
            .unwrap();

        let unfinished = journal.unfinished().unwrap();
        assert_eq!(unfinished.len(), 1);
        assert_eq!(unfinished[0].apply_id, "apply-1");
        assert_eq!(unfinished[0].item_id, "item-a");
    }
}
