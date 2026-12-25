//! Repository identity verification without trusting Git config (section 3.5.6; Milestone 9).
//!
//! Establishes the bidirectional links between a worktree directory, its `.git` entry,
//! and its common Git directory strictly through `SafeFs` before Git is invoked.

use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use runleash_core::paths::{PathMatchOptions, components_inside};
use runleash_core::traits::{
    FileId, FileKind, GitError, ReadError, RepoIdentity, ResolvedPath, SafeFs,
};

use crate::MAX_READ_BYTES;

/// Result of verifying repository filesystem identity before running Git.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FsRepoIdentity {
    pub worktree_root: PathBuf,
    pub worktree_id: FileId,
    pub git_dir: PathBuf,
    pub git_dir_id: FileId,
    pub common_dir: PathBuf,
    pub common_dir_id: FileId,
    pub is_linked_worktree: bool,
}

impl FsRepoIdentity {
    /// Converts into the core `RepoIdentity` with the specified `is_partial_clone` flag.
    #[must_use]
    pub fn into_repo_identity(self, is_partial_clone: bool) -> RepoIdentity {
        RepoIdentity {
            worktree_root: self.worktree_root,
            worktree_id: self.worktree_id,
            git_dir: self.git_dir,
            git_dir_id: self.git_dir_id,
            common_dir: self.common_dir,
            common_dir_id: self.common_dir_id,
            is_linked_worktree: self.is_linked_worktree,
            is_partial_clone,
        }
    }
}

/// Verifies bidirectional links between `worktree`, `.git`, and common directory via `SafeFs`,
/// enforcing ownership by `expected_uid` (section 3.5.6 steps 1-3).
pub fn verify_repo_identity_for_uid<F: SafeFs>(
    fs: &F,
    worktree: &Path,
    expected_uid: u32,
) -> Result<RepoIdentity, GitError> {
    match find_and_verify_fs_identity(fs, worktree, expected_uid)? {
        Some(id) => Ok(id.into_repo_identity(false)),
        None => Err(GitError::IdentityCheckFailed(format!(
            "no .git entry found at or above `{}`",
            worktree.to_string_lossy()
        ))),
    }
}

/// Verifies bidirectional links using the worktree directory's own owner UID.
///
/// Production callers with an effective UID should prefer [`verify_repo_identity_for_uid`].
pub fn verify_repo_identity<F: SafeFs>(fs: &F, worktree: &Path) -> Result<RepoIdentity, GitError> {
    let resolved = fs.resolve(worktree).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve `{}`: {err}",
            worktree.to_string_lossy()
        ))
    })?;
    let expected_uid = stat_path_uid(fs, &resolved.path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to inspect owner of `{}`: {err}",
            resolved.path.to_string_lossy()
        ))
    })?;
    verify_repo_identity_for_uid(fs, &resolved.path, expected_uid)
}

/// Walks upward from `start_path` using `SafeFs` to locate the nearest `.git` entry
/// and verifies its bidirectional links and ownership by `expected_uid`.
///
/// Returns `Ok(None)` if `start_path` is not inside any Git repository.
/// Returns `Err(GitError::IdentityCheckFailed(_))` if a `.git` entry is found but fails
/// any identity, symlink, or ownership check (section 3.5.6).
pub fn find_and_verify_fs_identity<F: SafeFs>(
    fs: &F,
    start_path: &Path,
    expected_uid: u32,
) -> Result<Option<FsRepoIdentity>, GitError> {
    let resolved_start = fs.resolve(start_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve `{}`: {err}",
            start_path.to_string_lossy()
        ))
    })?;

    // Start from the directory itself (or its parent if `start_path` is not a directory).
    let mut cursor: Option<&Path> = Some(resolved_start.path.as_path());
    while let Some(dir_path) = cursor {
        let dir_handle = match fs.open_root(dir_path) {
            Ok(d) => d,
            Err(err) if err.kind() == io::ErrorKind::NotADirectory => {
                cursor = dir_path.parent();
                continue;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                cursor = dir_path.parent();
                continue;
            }
            Err(err) => {
                return Err(GitError::IdentityCheckFailed(format!(
                    "failed to open ancestor `{}` while locating .git: {err}",
                    dir_path.to_string_lossy()
                )));
            }
        };

        let git_stat = match fs.lstat_at(&dir_handle, OsStr::new(".git")) {
            Ok(st) => st,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                cursor = dir_path.parent();
                continue;
            }
            Err(err) => {
                return Err(GitError::IdentityCheckFailed(format!(
                    "failed to inspect `{}/.git`: {err}",
                    dir_path.to_string_lossy()
                )));
            }
        };

        let worktree_id = fs.identity(&dir_handle).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to get identity of `{}`: {err}",
                dir_path.to_string_lossy()
            ))
        })?;

        return verify_dot_git_entry(
            fs,
            dir_path,
            &dir_handle,
            worktree_id,
            git_stat,
            expected_uid,
        )
        .map(Some);
    }

    Ok(None)
}

/// A nested checkout does not hide files tracked by an outer index. Start at the
/// resolved candidate and keep walking above each checkout, even above the scan root.
pub(crate) fn enclosing_repositories<F: SafeFs>(
    fs: &F,
    path: &Path,
    uid: u32,
) -> Result<Vec<FsRepoIdentity>, GitError> {
    let mut repos = Vec::new();
    let mut cursor = Some(path.to_path_buf());
    while let Some(start) = cursor {
        let Some(repo) = find_and_verify_fs_identity(fs, &start, uid)? else {
            break;
        };
        if !start.starts_with(&repo.worktree_root) {
            return Err(GitError::IdentityCheckFailed(format!(
                "repository ancestry changed while checking `{}`",
                path.display()
            )));
        }
        cursor = repo.worktree_root.parent().map(Path::to_path_buf);
        repos.push(repo);
    }
    Ok(repos)
}

fn verify_dot_git_entry<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    worktree_dir: &F::Dir,
    worktree_id: FileId,
    git_stat: runleash_core::traits::EntryStat,
    expected_uid: u32,
) -> Result<FsRepoIdentity, GitError> {
    match git_stat.kind {
        FileKind::Symlink => Err(GitError::IdentityCheckFailed(format!(
            "`{}/.git` is a symlink (refused by repository identity check)",
            worktree_root.to_string_lossy()
        ))),
        FileKind::Directory => {
            if git_stat.uid != expected_uid {
                return Err(GitError::IdentityCheckFailed(format!(
                    "`{}/.git` is owned by uid {}, expected {expected_uid}",
                    worktree_root.to_string_lossy(),
                    git_stat.uid
                )));
            }
            let git_handle = fs
                .open_dir_beneath(worktree_dir, Path::new(".git"))
                .map_err(|err| {
                    GitError::IdentityCheckFailed(format!(
                        "failed to open `{}/.git`: {err}",
                        worktree_root.to_string_lossy()
                    ))
                })?;
            let git_dir_id = fs.identity(&git_handle).map_err(|err| {
                GitError::IdentityCheckFailed(format!(
                    "failed to get identity of `{}/.git`: {err}",
                    worktree_root.to_string_lossy()
                ))
            })?;
            if git_dir_id != git_stat.id {
                return Err(GitError::IdentityCheckFailed(format!(
                    "`{}/.git` changed identity during verification",
                    worktree_root.to_string_lossy()
                )));
            }
            let git_dir = worktree_root.join(".git");
            Ok(FsRepoIdentity {
                worktree_root: worktree_root.to_path_buf(),
                worktree_id,
                git_dir: git_dir.clone(),
                git_dir_id,
                common_dir: git_dir,
                common_dir_id: git_dir_id,
                is_linked_worktree: false,
            })
        }
        FileKind::Regular => verify_linked_worktree_dot_git(
            fs,
            worktree_root,
            worktree_dir,
            worktree_id,
            git_stat,
            expected_uid,
        ),
        FileKind::Other => Err(GitError::IdentityCheckFailed(format!(
            "`{}/.git` is neither a directory nor a regular file",
            worktree_root.to_string_lossy()
        ))),
    }
}

fn verify_linked_worktree_dot_git<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    worktree_dir: &F::Dir,
    worktree_id: FileId,
    git_file_stat: runleash_core::traits::EntryStat,
    expected_uid: u32,
) -> Result<FsRepoIdentity, GitError> {
    let dot_git_bytes = read_small_text_file(
        fs,
        worktree_dir,
        OsStr::new(".git"),
        &worktree_root.join(".git"),
    )?;
    let raw_gitdir = parse_gitdir_pointer(&dot_git_bytes).ok_or_else(|| {
        GitError::IdentityCheckFailed(format!(
            "`{}/.git` does not contain a valid `gitdir:` pointer",
            worktree_root.to_string_lossy()
        ))
    })?;

    let candidate_gitdir = resolve_relative_raw(worktree_root, Path::new(raw_gitdir));
    let resolved_gitdir = fs.resolve(&candidate_gitdir).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve gitdir `{}`: {err}",
            candidate_gitdir.to_string_lossy()
        ))
    })?;

    // Must have the form `<common>/worktrees/<name>`.
    let Some(wt_name) = resolved_gitdir.path.file_name() else {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` has no worktree name",
            resolved_gitdir.path.to_string_lossy()
        )));
    };
    let Some(worktrees_dir_path) = resolved_gitdir.path.parent() else {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` is not inside a `worktrees` directory",
            resolved_gitdir.path.to_string_lossy()
        )));
    };
    if worktrees_dir_path.file_name() != Some(OsStr::new("worktrees")) {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` does not match `<common>/worktrees/<name>` (submodules and separate-git-dir are refused)",
            resolved_gitdir.path.to_string_lossy()
        )));
    }
    let Some(common_path) = worktrees_dir_path.parent() else {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` has no common git directory",
            resolved_gitdir.path.to_string_lossy()
        )));
    };

    // Check that the raw pointer itself has no symlink component below `<common>`.
    verify_no_symlink_below_common(fs, &candidate_gitdir, common_path, wt_name)?;

    // Check `<common>` is a real directory owned by `expected_uid`.
    let common_stat = stat_path_entry(fs, common_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to inspect common git dir `{}`: {err}",
            common_path.to_string_lossy()
        ))
    })?;
    if common_stat.kind != FileKind::Directory {
        return Err(GitError::IdentityCheckFailed(format!(
            "common git dir `{}` is not a directory",
            common_path.to_string_lossy()
        )));
    }
    if common_stat.uid != expected_uid {
        return Err(GitError::IdentityCheckFailed(format!(
            "common git dir `{}` is owned by uid {}, expected {expected_uid}",
            common_path.to_string_lossy(),
            common_stat.uid
        )));
    }

    let common_handle = fs.open_root(common_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to open common git dir `{}`: {err}",
            common_path.to_string_lossy()
        ))
    })?;
    let common_dir_id = fs.identity(&common_handle).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to get identity of common git dir `{}`: {err}",
            common_path.to_string_lossy()
        ))
    })?;

    // Open `worktrees` and `<name>` strictly without following symlinks.
    let worktrees_handle = fs
        .open_dir_beneath(&common_handle, Path::new("worktrees"))
        .map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to open `{}/worktrees` without following symlinks: {err}",
                common_path.to_string_lossy()
            ))
        })?;
    let wt_admin_stat = fs.lstat_at(&worktrees_handle, wt_name).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to inspect worktree admin dir `{}`: {err}",
            resolved_gitdir.path.to_string_lossy()
        ))
    })?;
    if wt_admin_stat.kind != FileKind::Directory {
        return Err(GitError::IdentityCheckFailed(format!(
            "worktree admin entry `{}` is not a directory",
            resolved_gitdir.path.to_string_lossy()
        )));
    }
    if wt_admin_stat.uid != expected_uid {
        return Err(GitError::IdentityCheckFailed(format!(
            "worktree admin dir `{}` is owned by uid {}, expected {expected_uid}",
            resolved_gitdir.path.to_string_lossy(),
            wt_admin_stat.uid
        )));
    }

    let wt_admin_handle = fs
        .open_dir_beneath(&worktrees_handle, Path::new(wt_name))
        .map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to open worktree admin dir `{}` without following symlinks: {err}",
                resolved_gitdir.path.to_string_lossy()
            ))
        })?;
    let git_dir_id = fs.identity(&wt_admin_handle).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to get identity of `{}`: {err}",
            resolved_gitdir.path.to_string_lossy()
        ))
    })?;
    if resolved_gitdir.ids.first() != Some(&git_dir_id) {
        return Err(GitError::IdentityCheckFailed(format!(
            "worktree admin dir `{}` identity mismatch",
            resolved_gitdir.path.to_string_lossy()
        )));
    }

    // Bidirectional check 1: `<common>/worktrees/<name>/gitdir` must resolve back to `W/.git`.
    let back_gitdir_text = read_small_text_file(
        fs,
        &wt_admin_handle,
        OsStr::new("gitdir"),
        &resolved_gitdir.path.join("gitdir"),
    )?;
    let back_gitdir_raw = back_gitdir_text.trim_end_matches(['\r', '\n']);
    if back_gitdir_raw.is_empty() {
        return Err(GitError::IdentityCheckFailed(format!(
            "`{}/gitdir` is empty",
            resolved_gitdir.path.to_string_lossy()
        )));
    }
    let back_gitdir_path = resolve_relative_raw(&resolved_gitdir.path, Path::new(back_gitdir_raw));
    let resolved_back = fs.resolve(&back_gitdir_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve back-pointer `{}`: {err}",
            back_gitdir_path.to_string_lossy()
        ))
    })?;
    let expected_dot_git = fs.resolve(&worktree_root.join(".git")).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve `{}/.git`: {err}",
            worktree_root.to_string_lossy()
        ))
    })?;
    if !resolved_paths_equal(&resolved_back, &expected_dot_git, git_file_stat.id) {
        return Err(GitError::IdentityCheckFailed(format!(
            "forged or mismatched `.git`: `{}/gitdir` points to `{}`, not `{}/.git`",
            resolved_gitdir.path.to_string_lossy(),
            resolved_back.path.to_string_lossy(),
            worktree_root.to_string_lossy()
        )));
    }

    // Bidirectional check 2: `<common>/worktrees/<name>/commondir` must resolve to `<common>`.
    let commondir_text = read_small_text_file(
        fs,
        &wt_admin_handle,
        OsStr::new("commondir"),
        &resolved_gitdir.path.join("commondir"),
    )?;
    let commondir_raw = commondir_text.trim_end_matches(['\r', '\n']);
    if commondir_raw.is_empty() {
        return Err(GitError::IdentityCheckFailed(format!(
            "`{}/commondir` is empty",
            resolved_gitdir.path.to_string_lossy()
        )));
    }
    let commondir_path = resolve_relative_raw(&resolved_gitdir.path, Path::new(commondir_raw));
    let resolved_common_back = fs.resolve(&commondir_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve commondir `{}`: {err}",
            commondir_path.to_string_lossy()
        ))
    })?;
    let resolved_common_expected = fs.resolve(common_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve common dir `{}`: {err}",
            common_path.to_string_lossy()
        ))
    })?;
    if !resolved_paths_equal(
        &resolved_common_back,
        &resolved_common_expected,
        common_dir_id,
    ) {
        return Err(GitError::IdentityCheckFailed(format!(
            "`{}/commondir` resolves to `{}`, expected `{}`",
            resolved_gitdir.path.to_string_lossy(),
            resolved_common_back.path.to_string_lossy(),
            resolved_common_expected.path.to_string_lossy()
        )));
    }

    Ok(FsRepoIdentity {
        worktree_root: worktree_root.to_path_buf(),
        worktree_id,
        git_dir: resolved_gitdir.path,
        git_dir_id,
        common_dir: resolved_common_expected.path,
        common_dir_id,
        is_linked_worktree: true,
    })
}

/// Ensures the raw `gitdir:` target contains no symlink components below `<common>`.
fn verify_no_symlink_below_common<F: SafeFs>(
    fs: &F,
    candidate_gitdir: &Path,
    common_path: &Path,
    expected_wt_name: &OsStr,
) -> Result<(), GitError> {
    let lex = lexical_normalize(candidate_gitdir);
    let Some(raw_name) = lex.file_name() else {
        return Err(GitError::IdentityCheckFailed(
            "gitdir path has no final component".to_owned(),
        ));
    };
    let Some(raw_worktrees) = lex.parent() else {
        return Err(GitError::IdentityCheckFailed(
            "gitdir path has no parent directory".to_owned(),
        ));
    };
    let Some(raw_common) = raw_worktrees.parent() else {
        return Err(GitError::IdentityCheckFailed(
            "gitdir path has no common directory".to_owned(),
        ));
    };
    if raw_worktrees.file_name() != Some(OsStr::new("worktrees")) || raw_name != expected_wt_name {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` passes through a symlink below `{}`",
            candidate_gitdir.to_string_lossy(),
            common_path.to_string_lossy()
        )));
    }
    let raw_common_resolved = fs.resolve(raw_common).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve raw common dir `{}`: {err}",
            raw_common.to_string_lossy()
        ))
    })?;
    let expected_common_resolved = fs.resolve(common_path).map_err(|err| {
        GitError::IdentityCheckFailed(format!(
            "failed to resolve common dir `{}`: {err}",
            common_path.to_string_lossy()
        ))
    })?;
    let opts = PathMatchOptions::platform_default();
    if !components_inside(&raw_common_resolved, &expected_common_resolved, opts)
        || !components_inside(&expected_common_resolved, &raw_common_resolved, opts)
    {
        return Err(GitError::IdentityCheckFailed(format!(
            "gitdir `{}` uses a symlinked path below common directory `{}`",
            candidate_gitdir.to_string_lossy(),
            common_path.to_string_lossy()
        )));
    }
    Ok(())
}

/// Checks that two resolved paths refer to the exact same path AND the exact same `FileId`.
#[must_use]
pub(crate) fn resolved_paths_equal(
    a: &ResolvedPath,
    b: &ResolvedPath,
    expected_id: FileId,
) -> bool {
    let opts = PathMatchOptions::platform_default();
    components_inside(a, b, opts)
        && components_inside(b, a, opts)
        && a.ids.first() == Some(&expected_id)
        && b.ids.first() == Some(&expected_id)
}

fn read_small_text_file<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    name: &OsStr,
    display_path: &Path,
) -> Result<String, GitError> {
    let bytes = fs
        .read_regular_file_capped(dir, name, MAX_READ_BYTES)
        .map_err(|err| match err {
            ReadError::NotFound => GitError::IdentityCheckFailed(format!(
                "missing `{}`",
                display_path.to_string_lossy()
            )),
            ReadError::NotRegular => GitError::IdentityCheckFailed(format!(
                "`{}` is not a regular file",
                display_path.to_string_lossy()
            )),
            ReadError::TooLarge => GitError::IdentityCheckFailed(format!(
                "`{}` exceeds 1 MiB cap",
                display_path.to_string_lossy()
            )),
            ReadError::Other(io_err) => GitError::IdentityCheckFailed(format!(
                "failed to read `{}`: {io_err}",
                display_path.to_string_lossy()
            )),
        })?;
    String::from_utf8(bytes).map_err(|_| {
        GitError::IdentityCheckFailed(format!(
            "`{}` is not valid UTF-8",
            display_path.to_string_lossy()
        ))
    })
}

/// Parses a `.git` file's `gitdir: <path>` line.
#[must_use]
pub(crate) fn parse_gitdir_pointer(text: &str) -> Option<&str> {
    let first_line = text.lines().next()?;
    let rest = first_line.strip_prefix("gitdir:")?;
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn resolve_relative_raw(base_dir: &Path, target: &Path) -> PathBuf {
    if target.is_absolute() {
        target.to_path_buf()
    } else {
        base_dir.join(target)
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    out
}

pub(crate) fn stat_path_entry<F: SafeFs>(
    fs: &F,
    path: &Path,
) -> io::Result<runleash_core::traits::EntryStat> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot stat filesystem root via parent",
        ));
    };
    let Some(name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path has no file name",
        ));
    };
    let parent_dir = fs.open_root(parent)?;
    fs.lstat_at(&parent_dir, name)
}

fn stat_path_uid<F: SafeFs>(fs: &F, path: &Path) -> io::Result<u32> {
    Ok(stat_path_entry(fs, path)?.uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;

    #[test]
    fn verifies_main_repo_and_linked_worktree_and_rejects_forged_or_symlinked_git() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let main_id = fs.add_dir(Path::new("/code/main"), 1, 1000, 100);
        let common_id = fs.add_dir(Path::new("/code/main/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/main/.git/worktrees"), 1, 1000, 100);
        let admin_id = fs.add_dir(Path::new("/code/main/.git/worktrees/wt1"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/main/.git/worktrees/wt1/gitdir"),
            1,
            1000,
            100,
            b"/code/wt1/.git\n".to_vec(),
        );
        fs.add_file(
            Path::new("/code/main/.git/worktrees/wt1/commondir"),
            1,
            1000,
            100,
            b"../..\n".to_vec(),
        );

        let wt1_id = fs.add_dir(Path::new("/code/wt1"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/wt1/.git"),
            1,
            1000,
            100,
            b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
        );

        // Main repo succeeds
        let main_repo = verify_repo_identity_for_uid(&fs, Path::new("/code/main"), 1000).unwrap();
        assert_eq!(main_repo.worktree_id, main_id);
        assert_eq!(main_repo.git_dir_id, common_id);
        assert!(!main_repo.is_linked_worktree);

        // Linked worktree succeeds
        let wt_repo = verify_repo_identity_for_uid(&fs, Path::new("/code/wt1"), 1000).unwrap();
        assert_eq!(wt_repo.worktree_id, wt1_id);
        assert_eq!(wt_repo.git_dir_id, admin_id);
        assert_eq!(wt_repo.common_dir_id, common_id);
        assert!(wt_repo.is_linked_worktree);

        // Forged .git pointing to wt1's admin dir from another directory -> refused!
        fs.add_dir(Path::new("/code/forged"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/forged/.git"),
            1,
            1000,
            100,
            b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
        );
        assert!(matches!(
            verify_repo_identity_for_uid(&fs, Path::new("/code/forged"), 1000),
            Err(GitError::IdentityCheckFailed(msg)) if msg.contains("forged")
        ));

        // Symlink .git -> refused!
        fs.add_dir(Path::new("/code/symrepo"), 1, 1000, 100);
        fs.add_symlink(
            Path::new("/code/symrepo/.git"),
            1,
            1000,
            100,
            PathBuf::from("/code/main/.git"),
        );
        assert!(matches!(
            verify_repo_identity_for_uid(&fs, Path::new("/code/symrepo"), 1000),
            Err(GitError::IdentityCheckFailed(msg)) if msg.contains("symlink")
        ));

        // Submodule .git pointing to modules/sub -> refused!
        fs.add_dir(Path::new("/code/main/.git/modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/main/.git/modules/sub"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/main/sub"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/main/sub/.git"),
            1,
            1000,
            100,
            b"gitdir: ../.git/modules/sub\n".to_vec(),
        );
        assert!(matches!(
            verify_repo_identity_for_uid(&fs, Path::new("/code/main/sub"), 1000),
            Err(GitError::IdentityCheckFailed(msg)) if msg.contains("worktrees")
        ));

        // Wrong owner -> refused!
        assert!(matches!(
            verify_repo_identity_for_uid(&fs, Path::new("/code/main"), 2000),
            Err(GitError::IdentityCheckFailed(msg)) if msg.contains("uid")
        ));
    }
}
