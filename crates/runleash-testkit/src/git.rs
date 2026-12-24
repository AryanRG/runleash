//! In-memory fake `GitInspector` for `runleash-prune` tests.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use runleash_core::traits::{
    GitError, GitInspector, ObjectId, RepoIdentity, StatusReport, WorktreeInfo,
};

/// In-memory fake `GitInspector`.
#[derive(Debug, Default)]
pub struct FakeGitInspector {
    pub identities: HashMap<PathBuf, RepoIdentity>,
    pub worktrees: HashMap<PathBuf, Vec<WorktreeInfo>>,
    pub statuses: HashMap<PathBuf, StatusReport>,
    pub tracked_dirs: HashMap<(PathBuf, PathBuf), bool>,
    pub pushed: HashMap<PathBuf, bool>,
    pub unprotected: HashMap<PathBuf, Vec<ObjectId>>,
    pub created_rescue_refs: Mutex<Vec<(PathBuf, String, ObjectId)>>,
    pub removed_worktrees: Mutex<Vec<PathBuf>>,
}

impl FakeGitInspector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl GitInspector for FakeGitInspector {
    fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError> {
        self.identities
            .get(worktree)
            .cloned()
            .ok_or_else(|| GitError::IdentityCheckFailed(format!("unknown repo: {worktree:?}")))
    }

    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError> {
        Ok(self.worktrees.get(repo).cloned().unwrap_or_default())
    }

    fn status(&self, worktree: &Path) -> Result<StatusReport, GitError> {
        self.statuses
            .get(worktree)
            .cloned()
            .ok_or_else(|| GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake status for {worktree:?}"),
            })
    }

    fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError> {
        Ok(self
            .tracked_dirs
            .get(&(worktree.to_path_buf(), dir.to_path_buf()))
            .copied()
            .unwrap_or(false))
    }

    fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError> {
        Ok(self.pushed.get(worktree).copied().unwrap_or(false))
    }

    fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError> {
        Ok(self.unprotected.get(worktree).cloned().unwrap_or_default())
    }

    fn create_rescue_ref(&self, repo: &Path, name: &str, tip: &ObjectId) -> Result<(), GitError> {
        let mut refs = self
            .created_rescue_refs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        refs.push((repo.to_path_buf(), name.to_owned(), tip.clone()));
        Ok(())
    }

    fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError> {
        let mut removed = self
            .removed_worktrees
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        removed.push(worktree.to_path_buf());
        Ok(())
    }
}
