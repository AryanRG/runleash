//! Repository identity verification without trusting Git config (section 3.5.6; Milestone 9).

use std::path::Path;

use runleash_core::traits::{GitError, RepoIdentity, SafeFs};

/// Verifies bidirectional links between worktree, `.git`, and common dir via `SafeFs`.
pub fn verify_repo_identity<F: SafeFs>(
    _fs: &F,
    _worktree: &Path,
) -> Result<RepoIdentity, GitError> {
    Err(GitError::IdentityCheckFailed(
        "prune::repo not yet implemented".to_owned(),
    ))
}
