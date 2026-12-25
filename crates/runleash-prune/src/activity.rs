//! Per-file activity observed by the scan. Retain it in memory through confirmation:
//! the newest timestamp alone can hide a change to another member of a group.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::reason::{ArtifactKind, PruneReason};
use runleash_core::schema::prune::{PruneDirDoc, PruneItemDoc, PruneReasonEntry};
use runleash_core::traits::{FileId, SafeFs};

use crate::repo::stat_path_entry;
use crate::scan::push_reason;
use crate::{decode_path_doc, format_rfc3339_utc, read_dir_sorted};

const MANIFESTS: &[&str] = &[
    "pyproject.toml",
    "requirements.txt",
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "Cargo.toml",
    "Cargo.lock",
];

/// Exact file identities and timestamps for one invocation, including the artifacts
/// folded into selected worktrees. These are never accepted from a saved plan.
#[derive(Clone, Debug, Default)]
pub struct ScanActivity {
    pub(crate) items: HashMap<String, Activity>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Activity {
    directories: Vec<PruneDirDoc>,
    files: BTreeMap<PathBuf, Option<(FileId, i128)>>,
}

impl Activity {
    pub(crate) fn capture<'a, F: SafeFs>(
        fs: &F,
        kind: ArtifactKind,
        directories: &[PruneDirDoc],
        project: Option<&Path>,
        git_dirs: impl IntoIterator<Item = &'a Path>,
    ) -> io::Result<Self> {
        let mut paths = Vec::new();
        for git_dir in git_dirs {
            paths.extend(["HEAD", "index", "logs/HEAD"].map(|name| git_dir.join(name)));
        }
        if let Some(owner) = project {
            paths.extend(MANIFESTS.iter().map(|name| owner.join(name)));
        }
        for dir in directories {
            let path = decode_path_doc(&dir.path, dir.path_b64.as_deref())?;
            match kind {
                ArtifactKind::Venv => {
                    paths.push(path.join("pyvenv.cfg"));
                    paths.push(path.join("bin/python"));
                }
                ArtifactKind::NodeModules => {
                    if let Some(parent) = path.parent() {
                        if Some(parent) != project {
                            paths.extend(MANIFESTS.iter().map(|name| parent.join(name)));
                        }
                    }
                }
                ArtifactKind::CargoTarget => {
                    paths.push(path.join("CACHEDIR.TAG"));
                    paths.push(path.join(".rustc_info.json"));
                }
                ArtifactKind::Cache if path.file_name() == Some(OsStr::new("__pycache__")) => {
                    let handle = fs.open_root(&path)?;
                    for name in read_dir_sorted(fs, &handle)? {
                        paths.push(path.join(name));
                    }
                }
                ArtifactKind::Cache => {
                    paths.push(path.join("CACHEDIR.TAG"));
                    paths.push(path.join("README.md"));
                }
                ArtifactKind::Worktree => {}
            }
        }

        let mut files = BTreeMap::new();
        for path in paths {
            let signal = read_signal(fs, &path)?;
            files.insert(path, signal);
        }
        Ok(Self {
            directories: directories.to_vec(),
            files,
        })
    }

    pub(crate) fn newest(&self) -> Option<i128> {
        self.files
            .values()
            .flatten()
            .map(|(_, time)| *time)
            .chain(self.directories.iter().map(|dir| dir.mtime_ns))
            .max()
    }

    pub(crate) fn check_plan(
        &self,
        approved: Option<&ScanActivity>,
        item: &PruneItemDoc,
        reasons: &mut Vec<PruneReasonEntry>,
    ) {
        if approved.is_some_and(|scan| scan.items.get(&item.id) != Some(self))
            || self.newest().and_then(format_activity) != item.last_activity
        {
            push_reason(
                reasons,
                PruneReason::ChangedSincePlan,
                "activity changed since the scan".to_owned(),
            );
        }
    }

    /// Directory entries are checked separately via their pinned parent descriptors.
    /// No parent directory mtime is a signal, since our own renames change it.
    pub(crate) fn unchanged<F: SafeFs>(&self, fs: &F) -> io::Result<bool> {
        for (path, expected) in &self.files {
            if read_signal(fs, path)? != *expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn read_signal<F: SafeFs>(fs: &F, path: &Path) -> io::Result<Option<(FileId, i128)>> {
    match stat_path_entry(fs, path) {
        Ok(st) => Ok(Some((st.id, st.mtime_ns))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(io::Error::other(format!(
            "checking {}: {err}",
            path.display()
        ))),
    }
}

pub(crate) fn format_activity(time: i128) -> Option<String> {
    let stamp = format_rfc3339_utc(time)?;
    let nanos = time.rem_euclid(1_000_000_000);
    if nanos == 0 {
        return Some(stamp);
    }
    let prefix = stamp.strip_suffix('Z')?;
    Some(format!("{prefix}.{nanos:09}Z"))
}
