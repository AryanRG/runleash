//! Safe hardened `git` CLI invocation implementing `GitInspector` (section 3.5.6; Milestone 9).

use std::path::Path;

use runleash_core::traits::{
    GitError, GitInspector, ObjectId, RepoIdentity, StatusReport, WorktreeInfo,
};

/// `GitInspector` implementation backed by hardened `git` subprocess calls.
#[derive(Clone, Copy, Debug, Default)]
pub struct CliGitInspector;

fn unsupported_git<T>() -> Result<T, GitError> {
    Err(GitError::CommandFailed {
        status: None,
        stderr: "CliGitInspector not yet implemented".to_owned(),
    })
}

impl GitInspector for CliGitInspector {
    fn verify_identity(&self, _worktree: &Path) -> Result<RepoIdentity, GitError> {
        unsupported_git()
    }

    fn worktrees(&self, _repo: &Path) -> Result<Vec<WorktreeInfo>, GitError> {
        unsupported_git()
    }

    fn status(&self, _worktree: &Path) -> Result<StatusReport, GitError> {
        unsupported_git()
    }

    fn tracks_files_in(&self, _worktree: &Path, _dir: &Path) -> Result<bool, GitError> {
        unsupported_git()
    }

    fn head_is_pushed(&self, _worktree: &Path) -> Result<bool, GitError> {
        unsupported_git()
    }

    fn unprotected_tips(&self, _worktree: &Path) -> Result<Vec<ObjectId>, GitError> {
        unsupported_git()
    }

    fn create_rescue_ref(
        &self,
        _repo: &Path,
        _name: &str,
        _tip: &ObjectId,
    ) -> Result<(), GitError> {
        unsupported_git()
    }

    fn remove_worktree(&self, _worktree: &Path) -> Result<(), GitError> {
        unsupported_git()
    }
}
