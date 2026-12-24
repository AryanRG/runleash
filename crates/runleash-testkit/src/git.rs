//! In-memory fake `GitInspector` for `runleash-prune` tests.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use runleash_core::traits::{
    GitError, GitInspector, ObjectId, RepoIdentity, StatusReport, WorktreeInfo,
};

/// Cloneable error specification for injecting `GitError` failures in `FakeGitInspector`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum FakeGitError {
    UnsupportedGitVersion {
        found: String,
        required: &'static str,
    },
    IdentityCheckFailed(String),
    UnsafeConfig(String),
    Timeout,
    CommandFailed {
        status: Option<i32>,
        stderr: String,
    },
    ParseError(String),
    Io {
        kind: io::ErrorKind,
        message: String,
    },
}

impl FakeGitError {
    #[must_use]
    pub fn to_git_error(&self) -> GitError {
        match self {
            Self::UnsupportedGitVersion { found, required } => GitError::UnsupportedGitVersion {
                found: found.clone(),
                required,
            },
            Self::IdentityCheckFailed(msg) => GitError::IdentityCheckFailed(msg.clone()),
            Self::UnsafeConfig(msg) => GitError::UnsafeConfig(msg.clone()),
            Self::Timeout => GitError::Timeout,
            Self::CommandFailed { status, stderr } => GitError::CommandFailed {
                status: *status,
                stderr: stderr.clone(),
            },
            Self::ParseError(msg) => GitError::ParseError(msg.clone()),
            Self::Io { kind, message } => GitError::Io(io::Error::new(*kind, message.clone())),
        }
    }
}

/// In-memory fake `GitInspector` that fails closed on unknown paths and supports
/// per-operation and global error injection for invariant P4 tests.
#[derive(Debug, Default)]
pub struct FakeGitInspector {
    /// If set, every `GitInspector` call immediately fails with this error.
    pub global_error: Option<FakeGitError>,
    pub identities: HashMap<PathBuf, Result<RepoIdentity, FakeGitError>>,
    pub worktrees: HashMap<PathBuf, Result<Vec<WorktreeInfo>, FakeGitError>>,
    pub statuses: HashMap<PathBuf, Result<StatusReport, FakeGitError>>,
    pub tracked_dirs: HashMap<(PathBuf, PathBuf), Result<bool, FakeGitError>>,
    pub pushed: HashMap<PathBuf, Result<bool, FakeGitError>>,
    pub unprotected: HashMap<PathBuf, Result<Vec<ObjectId>, FakeGitError>>,
    pub rescue_ref_errors: HashMap<PathBuf, FakeGitError>,
    pub remove_worktree_errors: HashMap<PathBuf, FakeGitError>,
    pub created_rescue_refs: Mutex<Vec<(PathBuf, String, ObjectId)>>,
    pub removed_worktrees: Mutex<Vec<PathBuf>>,
}

impl FakeGitInspector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn check_global_error(&self) -> Result<(), GitError> {
        if let Some(err) = &self.global_error {
            return Err(err.to_git_error());
        }
        Ok(())
    }
}

impl GitInspector for FakeGitInspector {
    fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError> {
        self.check_global_error()?;
        match self.identities.get(worktree) {
            Some(Ok(identity)) => Ok(identity.clone()),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::IdentityCheckFailed(format!(
                "unknown repo: {worktree:?}"
            ))),
        }
    }

    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError> {
        self.check_global_error()?;
        match self.worktrees.get(repo) {
            Some(Ok(list)) => Ok(list.clone()),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake worktrees for {repo:?}"),
            }),
        }
    }

    fn status(&self, worktree: &Path) -> Result<StatusReport, GitError> {
        self.check_global_error()?;
        match self.statuses.get(worktree) {
            Some(Ok(report)) => Ok(report.clone()),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake status for {worktree:?}"),
            }),
        }
    }

    fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError> {
        self.check_global_error()?;
        match self
            .tracked_dirs
            .get(&(worktree.to_path_buf(), dir.to_path_buf()))
        {
            Some(Ok(tracked)) => Ok(*tracked),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake tracked_dirs entry for ({worktree:?}, {dir:?})"),
            }),
        }
    }

    fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError> {
        self.check_global_error()?;
        match self.pushed.get(worktree) {
            Some(Ok(pushed)) => Ok(*pushed),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake pushed state for {worktree:?}"),
            }),
        }
    }

    fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError> {
        self.check_global_error()?;
        match self.unprotected.get(worktree) {
            Some(Ok(tips)) => Ok(tips.clone()),
            Some(Err(err)) => Err(err.to_git_error()),
            None => Err(GitError::CommandFailed {
                status: Some(1),
                stderr: format!("no fake unprotected tips for {worktree:?}"),
            }),
        }
    }

    fn create_rescue_ref(&self, repo: &Path, name: &str, tip: &ObjectId) -> Result<(), GitError> {
        self.check_global_error()?;
        if let Some(err) = self.rescue_ref_errors.get(repo) {
            return Err(err.to_git_error());
        }
        if !self.identities.contains_key(repo) && !self.worktrees.contains_key(repo) {
            return Err(GitError::IdentityCheckFailed(format!(
                "unknown repo: {repo:?}"
            )));
        }
        let mut refs = self
            .created_rescue_refs
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        refs.push((repo.to_path_buf(), name.to_owned(), tip.clone()));
        Ok(())
    }

    fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError> {
        self.check_global_error()?;
        if let Some(err) = self.remove_worktree_errors.get(worktree) {
            return Err(err.to_git_error());
        }
        if !self.identities.contains_key(worktree) {
            return Err(GitError::IdentityCheckFailed(format!(
                "unknown worktree: {worktree:?}"
            )));
        }
        let mut removed = self
            .removed_worktrees
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        removed.push(worktree.to_path_buf());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_paths_fail_closed_across_all_methods() {
        let git = FakeGitInspector::new();
        let unknown = Path::new("/unknown/repo");
        let tip = ObjectId("0123456789abcdef0123456789abcdef01234567".to_owned());

        assert!(git.verify_identity(unknown).is_err());
        assert!(git.worktrees(unknown).is_err());
        assert!(git.status(unknown).is_err());
        assert!(git.tracks_files_in(unknown, Path::new(".venv")).is_err());
        assert!(git.head_is_pushed(unknown).is_err());
        assert!(git.unprotected_tips(unknown).is_err());
        assert!(
            git.create_rescue_ref(unknown, "refs/runleash/rescue/1", &tip)
                .is_err()
        );
        assert!(git.remove_worktree(unknown).is_err());
    }

    #[test]
    fn injected_errors_are_returned() {
        let mut git = FakeGitInspector::new();
        let repo = PathBuf::from("/work/repo");
        git.statuses
            .insert(repo.clone(), Err(FakeGitError::Timeout));
        git.tracked_dirs.insert(
            (repo.clone(), PathBuf::from("node_modules")),
            Err(FakeGitError::UnsafeConfig("core.worktree set".to_owned())),
        );

        assert!(matches!(git.status(&repo), Err(GitError::Timeout)));
        assert!(matches!(
            git.tracks_files_in(&repo, Path::new("node_modules")),
            Err(GitError::UnsafeConfig(_))
        ));

        git.global_error = Some(FakeGitError::UnsupportedGitVersion {
            found: "2.30.0".to_owned(),
            required: "2.39.0",
        });
        assert!(matches!(
            git.verify_identity(&repo),
            Err(GitError::UnsupportedGitVersion { .. })
        ));
    }
}
