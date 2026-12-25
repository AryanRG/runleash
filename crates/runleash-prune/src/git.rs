//! Safe hardened `git` CLI invocation implementing `GitInspector` (section 3.5.6; Milestone 9).
//!
//! Enforces:
//! - Git >= 2.36 globally, and Git >= 2.45 for partial clones.
//! - Bidirectional `SafeFs` repository identity verification before trusting Git.
//! - Hardened `git` flags and sanitized `GIT_*` environment variables.
//! - Pre-status checks for `core.worktree`, untrusted `filter.*.clean` / `filter.*.process`,
//!   and initialized submodules (`git ls-files -s -z`, mode `160000`).
//! - 30-second timeout for all read-only Git commands (`GitError::Timeout`).

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use runleash_core::paths::{PathMatchOptions, relative_components};
use runleash_core::traits::{
    FileId, FileKind, GitError, GitInspector, ObjectId, RepoIdentity, SafeFs, StatusReport,
    WorktreeInfo,
};

use crate::read_dir_sorted;
use crate::repo::{find_and_verify_fs_identity, resolved_paths_equal, stat_path_entry};

/// Minimum Git version required for `git worktree list --porcelain -z` (section 3.5.6).
pub const MIN_GIT_VERSION: (u32, u32) = (2, 36);

/// Minimum Git version required for partial clones so `GIT_NO_LAZY_FETCH=1` is honored.
pub const MIN_PARTIAL_CLONE_GIT_VERSION: (u32, u32) = (2, 45);

/// Default timeout for read-only Git commands (section 3.5.6).
pub const DEFAULT_GIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed `(major, minor, patch)` Git version.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct GitVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl GitVersion {
    #[must_use]
    pub const fn meets(self, req: (u32, u32)) -> bool {
        self.major > req.0 || (self.major == req.0 && self.minor >= req.1)
    }
}

impl std::fmt::Display for GitVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Reflog tips and per-worktree refs returned by `CliGitInspector::read_worktree_tips`.
type WorktreeTips = (Vec<ObjectId>, Vec<(String, ObjectId)>);

/// Cached verified metadata for one worktree root.
#[derive(Clone, Debug)]
struct VerifiedRepo {
    identity: RepoIdentity,
    sparse_checkout_enabled: bool,
}

/// `GitInspector` implementation backed by hardened `git` subprocess calls and `SafeFs`.
#[derive(Debug)]
pub struct CliGitInspector<F: SafeFs> {
    fs: F,
    expected_uid: u32,
    git_bin: PathBuf,
    timeout: Duration,
    verified: Mutex<HashMap<PathBuf, VerifiedRepo>>,
    cached_version: Mutex<Option<GitVersion>>,
}

impl<F: SafeFs> CliGitInspector<F> {
    /// Creates a hardened `CliGitInspector` verifying ownership against `expected_uid`.
    #[must_use]
    pub fn new(fs: F, expected_uid: u32) -> Self {
        Self {
            fs,
            expected_uid,
            git_bin: PathBuf::from("git"),
            timeout: DEFAULT_GIT_TIMEOUT,
            verified: Mutex::new(HashMap::new()),
            cached_version: Mutex::new(None),
        }
    }

    /// Overrides the `git` executable path (useful in tests).
    #[must_use]
    pub fn with_git_bin(mut self, git_bin: PathBuf) -> Self {
        self.git_bin = git_bin;
        self
    }

    /// Overrides the timeout for read-only Git commands (useful in tests).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Queries and caches `git --version`, enforcing Git >= 2.36 (section 3.5.6).
    fn git_version(&self) -> Result<GitVersion, GitError> {
        {
            let guard = self
                .cached_version
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(v) = *guard {
                return Ok(v);
            }
        }

        let output = self.run_git_raw(&[OsStr::new("--version")], None, Some(self.timeout))?;
        let text = String::from_utf8_lossy(&output);
        let parsed = parse_git_version(&text).ok_or_else(|| {
            GitError::ParseError(format!("cannot parse git version from `{}`", text.trim()))
        })?;
        if !parsed.meets(MIN_GIT_VERSION) {
            return Err(GitError::UnsupportedGitVersion {
                found: parsed.to_string(),
                required: "2.36",
            });
        }

        let mut guard = self
            .cached_version
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = Some(parsed);
        Ok(parsed)
    }

    /// Looks up a previously verified repository or verifies it fresh.
    fn verified_repo(&self, path: &Path) -> Result<VerifiedRepo, GitError> {
        let resolved = self.fs.resolve(path).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to resolve `{}`: {err}",
                path.to_string_lossy()
            ))
        })?;
        {
            let guard = self
                .verified
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = guard.get(&resolved.path) {
                return Ok(entry.clone());
            }
        }
        let id = self.verify_identity(&resolved.path)?;
        let guard = self
            .verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(&id.worktree_root).cloned().ok_or_else(|| {
            GitError::IdentityCheckFailed(format!(
                "repository `{}` was not verified",
                resolved.path.to_string_lossy()
            ))
        })
    }

    /// Runs a hardened `git` command with `-c protocol.allow=never -c core.fsmonitor=false
    /// -c core.hooksPath=/dev/null -c status.showUntrackedFiles=all`.
    fn run_git_hardened(
        &self,
        cwd: &Path,
        extra_args: &[&OsStr],
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, GitError> {
        let mut args: Vec<&OsStr> = Vec::with_capacity(11 + extra_args.len());
        args.push(OsStr::new("--no-pager"));
        args.push(OsStr::new("-c"));
        args.push(OsStr::new("protocol.allow=never"));
        args.push(OsStr::new("-c"));
        args.push(OsStr::new("core.fsmonitor=false"));
        args.push(OsStr::new("-c"));
        args.push(OsStr::new("core.hooksPath=/dev/null"));
        args.push(OsStr::new("-c"));
        args.push(OsStr::new("status.showUntrackedFiles=all"));
        args.push(OsStr::new("-C"));
        args.push(cwd.as_os_str());
        args.extend_from_slice(extra_args);
        self.run_git_raw(&args, None, timeout)
    }

    /// Spawns `git` directly (never through a shell), sanitizing all `GIT_*` env vars,
    /// enforcing the hardened environment variables, and applying an optional timeout.
    fn run_git_raw(
        &self,
        args: &[&OsStr],
        cwd: Option<&Path>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, GitError> {
        let mut cmd = Command::new(&self.git_bin);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }

        // Clear every inherited GIT_* variable before setting the hardened ones (section 3.5.6).
        for (key, _) in std::env::vars_os() {
            if key.as_bytes().starts_with(b"GIT_") {
                cmd.env_remove(&key);
            }
        }
        cmd.env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C");

        let mut child = cmd.spawn().map_err(GitError::Io)?;
        let mut stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| GitError::Io(io::Error::other("missing stdout pipe on git child")))?;
        let mut stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| GitError::Io(io::Error::other("missing stderr pipe on git child")))?;

        let stdout_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let res = stdout_pipe.read_to_end(&mut buf);
            (buf, res)
        });
        let stderr_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let res = stderr_pipe.read_to_end(&mut buf);
            (buf, res)
        });

        let status = match timeout {
            None => child.wait().map_err(GitError::Io)?,
            Some(limit) => {
                let deadline = Instant::now() + limit;
                loop {
                    match child.try_wait().map_err(GitError::Io)? {
                        Some(st) => break st,
                        None => {
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                // Do not block joining reader threads in case a grandchild still
                                // holds stdout/stderr open after the leader was killed.
                                return Err(GitError::Timeout);
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            }
        };

        let (stdout, stdout_res) = stdout_thread
            .join()
            .map_err(|_| GitError::Io(io::Error::other("git stdout reader thread panicked")))?;
        let (stderr, stderr_res) = stderr_thread
            .join()
            .map_err(|_| GitError::Io(io::Error::other("git stderr reader thread panicked")))?;
        stdout_res.map_err(GitError::Io)?;
        stderr_res.map_err(GitError::Io)?;

        if !status.success() {
            return Err(GitError::CommandFailed {
                status: status.code(),
                stderr: String::from_utf8_lossy(&stderr).trim().to_owned(),
            });
        }
        Ok(stdout)
    }

    /// Inspects repository and worktree configuration (including includes) via
    /// `git config --list --includes --show-scope -z` before any status or rev-parse call.
    fn inspect_repo_config(
        &self,
        worktree_root: &Path,
        version: GitVersion,
    ) -> Result<RepoConfigSummary, GitError> {
        let out = self.run_git_hardened(
            worktree_root,
            &[
                OsStr::new("config"),
                OsStr::new("--list"),
                OsStr::new("--includes"),
                OsStr::new("--show-scope"),
                OsStr::new("-z"),
            ],
            Some(self.timeout),
        )?;
        let entries = parse_scoped_config_z(&out)?;
        validate_repo_config(&entries, version)
    }

    /// Lists gitlink submodule paths (`mode 160000`) via `git ls-files -s -z` and
    /// determines which ones are initialized on disk using `SafeFs` (never entering them with Git).
    fn find_initialized_submodules(&self, worktree_root: &Path) -> Result<Vec<PathBuf>, GitError> {
        let out = self.run_git_hardened(
            worktree_root,
            &[OsStr::new("ls-files"), OsStr::new("-s"), OsStr::new("-z")],
            Some(self.timeout),
        )?;
        let gitlinks = parse_ls_files_submodules_z(&out);
        if gitlinks.is_empty() {
            return Ok(Vec::new());
        }

        let root_dir = self.fs.open_root(worktree_root).map_err(GitError::Io)?;
        let mut initialized = Vec::new();
        for sub_rel in gitlinks {
            if is_submodule_initialized(&self.fs, &root_dir, &sub_rel)? {
                initialized.push(sub_rel);
            }
        }
        Ok(initialized)
    }

    /// Checks `assume-unchanged` and `skip-worktree` flags via `git ls-files -v -z`.
    fn inspect_hidden_index_flags(
        &self,
        worktree_root: &Path,
        sparse_checkout_enabled: bool,
    ) -> Result<(Vec<PathBuf>, Vec<PathBuf>), GitError> {
        let out = self.run_git_hardened(
            worktree_root,
            &[OsStr::new("ls-files"), OsStr::new("-v"), OsStr::new("-z")],
            Some(self.timeout),
        )?;
        let parsed = parse_ls_files_v_z(&out);
        let mut assume_unchanged = Vec::new();
        let mut skip_worktree_present = Vec::new();
        let root_dir = self.fs.open_root(worktree_root).map_err(GitError::Io)?;

        for (tag, rel_path) in parsed {
            if tag.is_ascii_lowercase() {
                assume_unchanged.push(rel_path.clone());
            }
            if (tag == b'S' || tag == b's')
                && (!sparse_checkout_enabled
                    || entry_exists_beneath(&self.fs, &root_dir, &rel_path)?)
            {
                skip_worktree_present.push(rel_path);
            }
        }
        Ok((assume_unchanged, skip_worktree_present))
    }

    /// Reads worktree `HEAD` reflog tips and per-worktree refs (for rescue-ref accounting).
    fn read_worktree_tips(&self, worktree_root: &Path) -> Result<WorktreeTips, GitError> {
        let mut reflog_tips = Vec::new();
        let mut seen = HashSet::new();
        match self.run_git_hardened(
            worktree_root,
            &[
                OsStr::new("reflog"),
                OsStr::new("show"),
                OsStr::new("--format=%H"),
                OsStr::new("HEAD"),
            ],
            Some(self.timeout),
        ) {
            Ok(out) => {
                for line in String::from_utf8_lossy(&out).lines() {
                    let oid = line.trim();
                    if is_hex_oid(oid) && seen.insert(oid.to_owned()) {
                        reflog_tips.push(ObjectId(oid.to_owned()));
                    }
                }
            }
            Err(GitError::CommandFailed { ref stderr, .. })
                if is_missing_or_unborn_head_reflog(stderr) => {}
            Err(err) => return Err(err),
        }

        let mut worktree_refs = Vec::new();
        let out = self.run_git_hardened(
            worktree_root,
            &[
                OsStr::new("for-each-ref"),
                OsStr::new("--format=%(refname)%00%(objectname)"),
                OsStr::new("refs/worktree"),
                OsStr::new("refs/bisect"),
                OsStr::new("refs/rewritten"),
            ],
            Some(self.timeout),
        )?;
        for line in out.split(|&b| b == b'\n') {
            if line.is_empty() {
                continue;
            }
            if let Some(nul) = line.iter().position(|&b| b == 0) {
                let name = String::from_utf8_lossy(&line[..nul]).into_owned();
                let oid = String::from_utf8_lossy(&line[nul + 1..]).trim().to_owned();
                if !name.is_empty() && is_hex_oid(&oid) {
                    worktree_refs.push((name, ObjectId(oid)));
                }
            }
        }

        Ok((reflog_tips, worktree_refs))
    }

    /// Git's icase uses byte comparisons. For non-ASCII components let the
    /// filesystem decide whether an index prefix denotes the same directory.
    fn index_has_directory_alias(
        &self,
        root: &Path,
        relative: &Path,
        index: &[u8],
    ) -> Result<bool, GitError> {
        let target_path = root.join(relative);
        let target = self.fs.open_root(&target_path).map_err(GitError::Io)?;
        let id = self.fs.identity(&target).map_err(GitError::Io)?;
        let depth = relative.components().count();
        let mut seen = HashSet::new();
        for entry in index.split(|&b| b == 0).filter(|e| !e.is_empty()) {
            let path = Path::new(OsStr::from_bytes(entry));
            let prefix: PathBuf = path.components().take(depth).collect();
            if prefix.components().count() < depth || !seen.insert(prefix.clone()) {
                continue;
            }
            let resolved = self.fs.resolve(&root.join(prefix)).map_err(GitError::Io)?;
            if resolved.ids.first() == Some(&id) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Counts commits in `HEAD` not reachable from any local remote-tracking ref.
    pub fn unpushed_commit_count(&self, worktree: &Path) -> Result<usize, GitError> {
        let verified = self.verified_repo(worktree)?;
        let out = self.run_git_hardened(
            &verified.identity.worktree_root,
            &[
                OsStr::new("rev-list"),
                OsStr::new("--count"),
                OsStr::new("HEAD"),
                OsStr::new("--not"),
                OsStr::new("--remotes"),
            ],
            Some(self.timeout),
        )?;
        let text = String::from_utf8_lossy(&out);
        text.trim()
            .parse::<usize>()
            .map_err(|_| GitError::ParseError(format!("invalid rev-list count `{}`", text.trim())))
    }
}

impl<F: SafeFs> GitInspector for CliGitInspector<F> {
    fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError> {
        // Evict any previously cached verification for this path before re-verifying fresh.
        if let Ok(resolved) = self.fs.resolve(worktree) {
            let mut guard = self
                .verified
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.remove(&resolved.path);
        }

        // Step 0: Require Git >= 2.36.
        let version = self.git_version()?;

        // Steps 1-3: Establish filesystem identity via SafeFs without relying on Git.
        let fs_id = find_and_verify_fs_identity(&self.fs, worktree, self.expected_uid)?
            .ok_or_else(|| {
                GitError::IdentityCheckFailed(format!(
                    "no .git entry found at or above `{}`",
                    worktree.to_string_lossy()
                ))
            })?;

        // Step 4: Inspect repository + worktree config (with includes) BEFORE rev-parse/status.
        let cfg = self.inspect_repo_config(&fs_id.worktree_root, version)?;

        // Step 5: Cross-check `rev-parse --show-toplevel` and `--absolute-git-dir` by
        // BOTH resolved path and `FileId`.
        let toplevel_out = self.run_git_hardened(
            &fs_id.worktree_root,
            &[OsStr::new("rev-parse"), OsStr::new("--show-toplevel")],
            Some(self.timeout),
        )?;
        let git_dir_out = self.run_git_hardened(
            &fs_id.worktree_root,
            &[OsStr::new("rev-parse"), OsStr::new("--absolute-git-dir")],
            Some(self.timeout),
        )?;

        let rev_toplevel_path = trim_trailing_newline_path(&toplevel_out);
        let rev_git_dir_path = trim_trailing_newline_path(&git_dir_out);

        let rev_toplevel = self.fs.resolve(&rev_toplevel_path).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to resolve rev-parse toplevel `{}`: {err}",
                rev_toplevel_path.to_string_lossy()
            ))
        })?;
        let expected_toplevel = self.fs.resolve(&fs_id.worktree_root).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to resolve worktree root `{}`: {err}",
                fs_id.worktree_root.to_string_lossy()
            ))
        })?;
        if !resolved_paths_equal(&rev_toplevel, &expected_toplevel, fs_id.worktree_id) {
            return Err(GitError::IdentityCheckFailed(format!(
                "rev-parse --show-toplevel `{}` does not match `{}`",
                rev_toplevel.path.to_string_lossy(),
                expected_toplevel.path.to_string_lossy()
            )));
        }

        let rev_git_dir = self.fs.resolve(&rev_git_dir_path).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to resolve rev-parse git-dir `{}`: {err}",
                rev_git_dir_path.to_string_lossy()
            ))
        })?;
        let expected_git_dir = self.fs.resolve(&fs_id.git_dir).map_err(|err| {
            GitError::IdentityCheckFailed(format!(
                "failed to resolve expected git-dir `{}`: {err}",
                fs_id.git_dir.to_string_lossy()
            ))
        })?;
        if !resolved_paths_equal(&rev_git_dir, &expected_git_dir, fs_id.git_dir_id) {
            return Err(GitError::IdentityCheckFailed(format!(
                "rev-parse --absolute-git-dir `{}` does not match `{}`",
                rev_git_dir.path.to_string_lossy(),
                expected_git_dir.path.to_string_lossy()
            )));
        }

        let identity = fs_id.into_repo_identity(cfg.is_partial_clone);
        let mut guard = self
            .verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.insert(
            identity.worktree_root.clone(),
            VerifiedRepo {
                identity: identity.clone(),
                sparse_checkout_enabled: cfg.sparse_checkout_enabled,
            },
        );
        Ok(identity)
    }

    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError> {
        let verified = self.verified_repo(repo)?;
        let out = self.run_git_hardened(
            &verified.identity.worktree_root,
            &[
                OsStr::new("worktree"),
                OsStr::new("list"),
                OsStr::new("--porcelain"),
                OsStr::new("-z"),
            ],
            Some(self.timeout),
        )?;
        parse_worktree_list_porcelain_z(&out)
    }

    fn status(&self, worktree: &Path) -> Result<StatusReport, GitError> {
        let verified = self.verified_repo(worktree)?;
        let wt_root = &verified.identity.worktree_root;

        // 1. Pre-status submodule check (section 3.5.6).
        let initialized_submodules = self.find_initialized_submodules(wt_root)?;

        // 2. Operation-in-progress check via SafeFs on `git_dir`.
        let operation_in_progress =
            detect_operation_in_progress(&self.fs, &verified.identity.git_dir);

        // 3. Hidden index flags (`assume-unchanged` and `skip-worktree`).
        let (assume_unchanged_paths, skip_worktree_present_paths) =
            self.inspect_hidden_index_flags(wt_root, verified.sparse_checkout_enabled)?;

        // 4. Hardened `git status`. If initialized submodules are present, use
        // `--ignore-submodules=all` so Git never starts a subprocess inside any submodule;
        // otherwise use `--ignore-submodules=dirty` per section 3.5.6.
        let sub_flag = if initialized_submodules.is_empty() {
            OsStr::new("--ignore-submodules=dirty")
        } else {
            OsStr::new("--ignore-submodules=all")
        };
        let status_out = self.run_git_hardened(
            wt_root,
            &[
                OsStr::new("status"),
                OsStr::new("--porcelain=v2"),
                OsStr::new("--branch"),
                OsStr::new("-z"),
                OsStr::new("--untracked-files=all"),
                OsStr::new("--ignored=matching"),
                sub_flag,
            ],
            Some(self.timeout),
        )?;

        let mut report = parse_status_porcelain_v2_z(&status_out)?;
        report.sparse_checkout_enabled = verified.sparse_checkout_enabled;
        report.assume_unchanged_paths = assume_unchanged_paths;
        report.skip_worktree_present_paths = skip_worktree_present_paths;
        report.initialized_submodules = initialized_submodules;
        report.operation_in_progress = operation_in_progress;

        let (reflog_tips, worktree_refs) = self.read_worktree_tips(wt_root)?;
        report.reflog_tips = reflog_tips;
        report.worktree_refs = worktree_refs;

        Ok(report)
    }

    fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError> {
        let verified = self.verified_repo(worktree)?;
        let wt_root = &verified.identity.worktree_root;

        let rel_dir = if dir.is_relative() {
            dir.to_path_buf()
        } else {
            let resolved_wt = self.fs.resolve(wt_root).map_err(GitError::Io)?;
            let resolved_dir = self.fs.resolve(dir).map_err(GitError::Io)?;
            relative_components(
                &resolved_dir.path,
                &resolved_wt.path,
                PathMatchOptions::platform_default(),
            )
            .ok_or_else(|| {
                GitError::IdentityCheckFailed(format!(
                    "`{}` is not inside worktree `{}`",
                    dir.to_string_lossy(),
                    wt_root.to_string_lossy()
                ))
            })?
        };

        // Git's global literal and icase switches conflict. Per-path magic keeps
        // the entire repository-relative name literal, including its first byte.
        if !PathMatchOptions::platform_default().case_insensitive {
            let mut pathspec = OsString::from(":(literal)");
            pathspec.push(rel_dir.as_os_str());
            let args = [
                OsStr::new("ls-files"),
                OsStr::new("-z"),
                OsStr::new("--"),
                pathspec.as_os_str(),
            ];
            let out = self.run_git_hardened(wt_root, &args, Some(self.timeout))?;
            return Ok(!out.is_empty());
        }

        // On case-insensitive filesystems (macOS APFS/HFS+), Unicode folding and
        // normalization mean an ASCII directory can alias a non-ASCII index path.
        // Fast-path a positive ASCII icase match, then verify negative results
        // against the unfiltered index by FileId.
        if rel_dir.as_os_str().as_bytes().is_ascii() {
            let mut pathspec = OsString::from(":(literal,icase)");
            pathspec.push(rel_dir.as_os_str());
            let args = [
                OsStr::new("ls-files"),
                OsStr::new("-z"),
                OsStr::new("--"),
                pathspec.as_os_str(),
            ];
            let out = self.run_git_hardened(wt_root, &args, Some(self.timeout))?;
            if !out.is_empty() {
                return Ok(true);
            }
        }
        let out = self.run_git_hardened(
            wt_root,
            &[OsStr::new("ls-files"), OsStr::new("-z")],
            Some(self.timeout),
        )?;
        self.index_has_directory_alias(wt_root, &rel_dir, &out)
    }

    fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError> {
        let verified = self.verified_repo(worktree)?;
        let wt_root = &verified.identity.worktree_root;

        // Ensure HEAD resolves first.
        let head_out = self.run_git_hardened(
            wt_root,
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("HEAD"),
            ],
            Some(self.timeout),
        )?;
        let head = String::from_utf8_lossy(&head_out).trim().to_owned();
        if !is_hex_oid(&head) {
            return Err(GitError::ParseError(format!("invalid HEAD oid `{head}`")));
        }

        // Local-only check: is HEAD reachable from at least one remote-tracking ref?
        let contains_arg = format!("--contains={head}");
        let out = self.run_git_hardened(
            wt_root,
            &[
                OsStr::new("for-each-ref"),
                OsStr::new(&contains_arg),
                OsStr::new("--count=1"),
                OsStr::new("--format=%(refname)"),
                OsStr::new("refs/remotes"),
            ],
            Some(self.timeout),
        )?;
        Ok(!out.iter().all(u8::is_ascii_whitespace))
    }

    fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError> {
        let verified = self.verified_repo(worktree)?;
        let wt_root = &verified.identity.worktree_root;
        let (reflog_tips, worktree_refs) = self.read_worktree_tips(wt_root)?;

        let mut candidates = Vec::new();
        let mut seen = HashSet::new();
        for tip in reflog_tips
            .into_iter()
            .chain(worktree_refs.into_iter().map(|(_, oid)| oid))
        {
            if seen.insert(tip.clone()) {
                candidates.push(tip);
            }
        }

        let mut unprotected = Vec::new();
        for tip in candidates {
            let contains_arg = format!("--contains={}", tip.as_str());
            let out = self.run_git_hardened(
                wt_root,
                &[
                    OsStr::new("for-each-ref"),
                    OsStr::new(&contains_arg),
                    OsStr::new("--count=1"),
                    OsStr::new("--format=%(refname)"),
                    OsStr::new("refs/heads"),
                    OsStr::new("refs/tags"),
                    OsStr::new("refs/remotes"),
                ],
                Some(self.timeout),
            )?;
            if out.iter().all(u8::is_ascii_whitespace) {
                unprotected.push(tip);
            }
        }
        Ok(unprotected)
    }

    fn create_rescue_ref(&self, repo: &Path, name: &str, tip: &ObjectId) -> Result<(), GitError> {
        let verified = self.verified_repo(repo)?;
        let _ = self.run_git_hardened(
            &verified.identity.worktree_root,
            &[
                OsStr::new("update-ref"),
                OsStr::new(name),
                OsStr::new(tip.as_str()),
            ],
            Some(self.timeout),
        )?;
        Ok(())
    }

    fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError> {
        // Never follow a symlink at `worktree` or switch repositories (invariant P2 / section 3.5.8).
        let (Some(parent), Some(name)) = (worktree.parent(), worktree.file_name()) else {
            return Err(GitError::IdentityCheckFailed(format!(
                "worktree path `{}` has no parent or file name",
                worktree.to_string_lossy()
            )));
        };

        // Snapshot any previously cached verification BEFORE re-verifying so real-directory
        // swaps or repository switches at the same path string cannot bypass identity pinning.
        let previous_verified = {
            let resolved_key = self.fs.resolve(worktree).ok().map(|r| r.path);
            let guard = self
                .verified
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard
                .get(worktree)
                .or_else(|| resolved_key.as_ref().and_then(|k| guard.get(k)))
                .cloned()
        };

        let parent_dir = self.fs.open_root(parent).map_err(GitError::Io)?;
        let before_stat = self.fs.lstat_at(&parent_dir, name).map_err(GitError::Io)?;
        if before_stat.kind != FileKind::Directory {
            return Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove non-directory or symlink worktree `{}`",
                worktree.to_string_lossy()
            )));
        }
        if let Some(ref prev) = previous_verified {
            if before_stat.id != prev.identity.worktree_id {
                let mut guard = self
                    .verified
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&prev.identity.worktree_root);
                guard.remove(worktree);
                return Err(GitError::IdentityCheckFailed(format!(
                    "refusing to remove worktree `{}`: directory identity changed since previous verification",
                    worktree.to_string_lossy()
                )));
            }
        }

        // Re-verify fresh before worktree removal, refuse main worktrees, and ensure
        // no symlink redirection or repository switch changed the path or identity.
        let identity = self.verify_identity(worktree)?;
        if let Some(prev) = previous_verified {
            if identity.worktree_id != prev.identity.worktree_id
                || identity.git_dir_id != prev.identity.git_dir_id
                || identity.common_dir_id != prev.identity.common_dir_id
            {
                let mut guard = self
                    .verified
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.remove(&identity.worktree_root);
                guard.remove(&prev.identity.worktree_root);
                guard.remove(worktree);
                return Err(GitError::IdentityCheckFailed(format!(
                    "refusing to remove worktree `{}`: repository identity changed since previous verification",
                    worktree.to_string_lossy()
                )));
            }
        }
        if !identity.is_linked_worktree {
            return Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove main worktree `{}`",
                identity.worktree_root.to_string_lossy()
            )));
        }
        if identity.worktree_root != worktree {
            return Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove worktree `{}`: resolved root `{}` differs (possible symlink redirection)",
                worktree.to_string_lossy(),
                identity.worktree_root.to_string_lossy()
            )));
        }
        if identity.worktree_id != before_stat.id {
            return Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove worktree `{}`: directory identity changed during verification",
                worktree.to_string_lossy()
            )));
        }

        // Re-check via parent descriptor immediately before invoking `git worktree remove`
        // without `--force` and without timeout (section 3.5.8).
        let recheck_stat = self.fs.lstat_at(&parent_dir, name).map_err(GitError::Io)?;
        if recheck_stat.kind != FileKind::Directory || recheck_stat.id != identity.worktree_id {
            return Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove worktree `{}`: entry changed before git worktree remove",
                worktree.to_string_lossy()
            )));
        }

        let res = self.run_git_hardened(
            &identity.common_dir,
            &[
                OsStr::new("worktree"),
                OsStr::new("remove"),
                worktree.as_os_str(),
            ],
            None,
        );
        let mut guard = self
            .verified
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&identity.worktree_root);
        let _ = res?;
        Ok(())
    }
}

/// The worktree may already be gone. Query the common repository directly,
/// including when its refs are stored in reftable.
pub trait BranchInspector {
    fn branch_exists(
        &self,
        common: &Path,
        expected_id: Option<FileId>,
        branch: &str,
    ) -> Result<bool, GitError>;
}

impl<F: SafeFs> BranchInspector for CliGitInspector<F> {
    fn branch_exists(
        &self,
        common: &Path,
        expected_id: Option<FileId>,
        branch: &str,
    ) -> Result<bool, GitError> {
        let st = stat_path_entry(&self.fs, common).map_err(GitError::Io)?;
        let resolved = self.fs.resolve(common).map_err(GitError::Io)?;
        if st.kind != FileKind::Directory
            || st.uid != self.expected_uid
            || expected_id.is_some_and(|id| id != st.id)
            || resolved.path != common
        {
            return Err(GitError::IdentityCheckFailed(
                "cannot verify common Git directory".to_owned(),
            ));
        }
        let version = self.git_version()?;
        self.inspect_repo_config(common, version)?;
        let git_dir = self.run_git_hardened(
            common,
            &[OsStr::new("rev-parse"), OsStr::new("--absolute-git-dir")],
            Some(self.timeout),
        )?;
        let actual = self
            .fs
            .resolve(&trim_trailing_newline_path(&git_dir))
            .map_err(GitError::Io)?;
        if !resolved_paths_equal(&resolved, &actual, st.id) {
            return Err(GitError::IdentityCheckFailed(
                "Git did not open the expected common directory".to_owned(),
            ));
        }

        // Both porcelain commands supply short branch names. The exact, quiet
        // lookup works on Git 2.39 and newer ref backends. Only status 1 means
        // missing. Fatal errors (including 128) must reach the receipt.
        let full_ref = format!("refs/heads/{branch}");
        match self.run_git_hardened(
            common,
            &[
                OsStr::new("show-ref"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(&full_ref),
            ],
            Some(self.timeout),
        ) {
            Ok(_) => Ok(true),
            Err(GitError::CommandFailed {
                status: Some(1), ..
            }) => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Summary of safety-relevant Git configuration settings for one repository.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RepoConfigSummary {
    pub is_partial_clone: bool,
    pub sparse_checkout_enabled: bool,
}

/// One parsed entry from `git config --list --includes --show-scope -z`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScopedConfigEntry {
    pub scope: String,
    pub key: String,
    pub value: Option<String>,
}

/// Parses `git --version` output into a [`GitVersion`].
#[must_use]
pub fn parse_git_version(text: &str) -> Option<GitVersion> {
    let token = text
        .split_whitespace()
        .find(|w| w.bytes().next().is_some_and(|b| b.is_ascii_digit()))?;
    let mut parts = token.split('.');
    let major = parse_leading_u32(parts.next()?)?;
    let minor = parse_leading_u32(parts.next()?)?;
    let patch = parts.next().and_then(parse_leading_u32).unwrap_or(0);
    Some(GitVersion {
        major,
        minor,
        patch,
    })
}

fn parse_leading_u32(s: &str) -> Option<u32> {
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    s[..end].parse().ok()
}

/// Parses `git config --list --includes --show-scope -z` byte output.
pub fn parse_scoped_config_z(bytes: &[u8]) -> Result<Vec<ScopedConfigEntry>, GitError> {
    let mut parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.last().is_some_and(|s| s.is_empty()) {
        parts.pop();
    }
    if parts.len() % 2 != 0 {
        return Err(GitError::ParseError(
            "odd number of NUL-delimited fields in git config --show-scope -z".to_owned(),
        ));
    }

    let mut entries = Vec::with_capacity(parts.len() / 2);
    for pair in parts.chunks_exact(2) {
        let scope = String::from_utf8_lossy(pair[0]).into_owned();
        let kv = pair[1];
        let (key, value) = match kv.iter().position(|&b| b == b'\n') {
            Some(nl) => (
                String::from_utf8_lossy(&kv[..nl]).into_owned(),
                Some(String::from_utf8_lossy(&kv[nl + 1..]).into_owned()),
            ),
            None => (String::from_utf8_lossy(kv).into_owned(), None),
        };
        entries.push(ScopedConfigEntry { scope, key, value });
    }
    Ok(entries)
}

/// Enforces section 3.5.6 config rules (`core.worktree`, untrusted repo filters,
/// partial clone >= 2.45 requirement, and sparse checkout detection).
pub fn validate_repo_config(
    entries: &[ScopedConfigEntry],
    git_version: GitVersion,
) -> Result<RepoConfigSummary, GitError> {
    if !git_version.meets(MIN_GIT_VERSION) {
        return Err(GitError::UnsupportedGitVersion {
            found: git_version.to_string(),
            required: "2.36",
        });
    }

    let mut global_filters: HashMap<String, Option<String>> = HashMap::new();
    let mut local_filters: Vec<(String, Option<String>)> = Vec::new();
    let mut is_partial_clone = false;
    let mut sparse_checkout_enabled = false;

    for entry in entries {
        let key_lower = entry.key.to_ascii_lowercase();

        // Refuse `core.worktree` at any level (section 3.5.6 step 4).
        if key_lower == "core.worktree" {
            return Err(GitError::UnsafeConfig(
                "repository or user config sets `core.worktree`".to_owned(),
            ));
        }

        // Track partial clone markers (`extensions.partialclone` or `remote.*.promisor`).
        if key_lower == "extensions.partialclone" {
            if entry.value.as_deref().is_some_and(|v| !v.trim().is_empty()) {
                is_partial_clone = true;
            }
        } else if is_remote_promisor_key(&key_lower) {
            let truthy = match entry.value.as_deref() {
                None => true,
                Some(v) => parse_git_bool(v).unwrap_or(!v.trim().is_empty()),
            };
            if truthy {
                is_partial_clone = true;
            }
        }

        // Track `core.sparsecheckout`.
        if key_lower == "core.sparsecheckout" {
            sparse_checkout_enabled = match entry.value.as_deref() {
                None => true,
                Some(v) => parse_git_bool(v).unwrap_or(false),
            };
        }

        // Track `filter.*.clean` and `filter.*.process` by scope.
        if is_filter_command_key(&entry.key) {
            if entry.scope == "global" {
                global_filters.insert(entry.key.clone(), entry.value.clone());
            } else if entry.scope == "local" || entry.scope == "worktree" {
                local_filters.push((entry.key.clone(), entry.value.clone()));
            }
        }
    }

    // Refuse any repo/worktree filter not identically defined in user's global config.
    for (key, value) in local_filters {
        match global_filters.get(&key) {
            Some(global_val) if global_val == &value => {}
            _ => {
                return Err(GitError::UnsafeConfig(format!(
                    "repository defines untrusted filter `{key}` not identically defined in global config"
                )));
            }
        }
    }

    // Partial clones require Git >= 2.45 (section 3.5.6).
    if is_partial_clone && !git_version.meets(MIN_PARTIAL_CLONE_GIT_VERSION) {
        return Err(GitError::UnsupportedGitVersion {
            found: git_version.to_string(),
            required: "2.45",
        });
    }

    Ok(RepoConfigSummary {
        is_partial_clone,
        sparse_checkout_enabled,
    })
}

fn is_filter_command_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let has_prefix = bytes
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"filter."));
    if !has_prefix {
        return false;
    }
    let has_clean = bytes.len() > 7 + 6 && bytes[bytes.len() - 6..].eq_ignore_ascii_case(b".clean");
    let has_process =
        bytes.len() > 7 + 8 && bytes[bytes.len() - 8..].eq_ignore_ascii_case(b".process");
    has_clean || has_process
}

fn is_remote_promisor_key(key_lower: &str) -> bool {
    key_lower.starts_with("remote.")
        && key_lower.ends_with(".promisor")
        && key_lower.len() > "remote.".len() + ".promisor".len()
}

fn parse_git_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" | "" => Some(false),
        _ => None,
    }
}

/// Parses `git ls-files -s -z` and returns every gitlink (mode `160000`) relative path.
#[must_use]
pub fn parse_ls_files_submodules_z(bytes: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = &entry[..tab];
        if meta.starts_with(b"160000 ") {
            let path_bytes = &entry[tab + 1..];
            if !path_bytes.is_empty() {
                out.push(PathBuf::from(OsString::from_vec(path_bytes.to_vec())));
            }
        }
    }
    out
}

/// Parses `git ls-files -v -z` entries into `(tag_byte, relative_path)`.
#[must_use]
pub fn parse_ls_files_v_z(bytes: &[u8]) -> Vec<(u8, PathBuf)> {
    let mut out = Vec::new();
    for entry in bytes.split(|&b| b == 0) {
        if entry.len() < 3 || entry[1] != b' ' {
            continue;
        }
        let tag = entry[0];
        let path = PathBuf::from(OsString::from_vec(entry[2..].to_vec()));
        out.push((tag, path));
    }
    out
}

/// Parses `git worktree list --porcelain -z` output.
pub fn parse_worktree_list_porcelain_z(bytes: &[u8]) -> Result<Vec<WorktreeInfo>, GitError> {
    let mut result = Vec::new();
    let mut current: Option<WorktreeInfo> = None;

    for token in bytes.split(|&b| b == 0) {
        if token.is_empty() {
            if let Some(info) = current.take() {
                result.push(info);
            }
            continue;
        }
        if let Some(rest) = token.strip_prefix(b"worktree ") {
            if let Some(info) = current.take() {
                result.push(info);
            }
            let is_main = result.is_empty();
            current = Some(WorktreeInfo {
                path: PathBuf::from(OsString::from_vec(rest.to_vec())),
                git_dir: None,
                head: None,
                branch: None,
                is_main,
                is_bare: false,
                is_detached: false,
                is_locked: false,
                lock_reason: None,
                is_prunable: false,
            });
            continue;
        }
        let Some(info) = current.as_mut() else {
            return Err(GitError::ParseError(format!(
                "unexpected porcelain token before `worktree`: `{}`",
                String::from_utf8_lossy(token)
            )));
        };
        if let Some(rest) = token.strip_prefix(b"HEAD ") {
            let oid = String::from_utf8_lossy(rest).trim().to_owned();
            if !oid.is_empty() && !oid.bytes().all(|b| b == b'0') {
                info.head = Some(ObjectId(oid));
            }
        } else if let Some(rest) = token.strip_prefix(b"branch ") {
            let raw = String::from_utf8_lossy(rest).trim().to_owned();
            let short = raw.strip_prefix("refs/heads/").unwrap_or(&raw).to_owned();
            info.branch = Some(short);
        } else if token == b"bare" {
            info.is_bare = true;
        } else if token == b"detached" {
            info.is_detached = true;
        } else if token == b"locked" {
            info.is_locked = true;
        } else if let Some(rest) = token.strip_prefix(b"locked ") {
            info.is_locked = true;
            let reason = String::from_utf8_lossy(rest).trim().to_owned();
            if !reason.is_empty() {
                info.lock_reason = Some(reason);
            }
        } else if token == b"prunable" || token.starts_with(b"prunable ") {
            info.is_prunable = true;
        }
    }

    if let Some(info) = current {
        result.push(info);
    }
    Ok(result)
}

/// Parses `git status --porcelain=v2 --branch -z --untracked-files=all --ignored=matching`.
pub fn parse_status_porcelain_v2_z(bytes: &[u8]) -> Result<StatusReport, GitError> {
    let mut report = StatusReport::default();
    let tokens: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    let mut idx = 0usize;

    while idx < tokens.len() {
        let token = tokens[idx];
        idx += 1;
        if token.is_empty() {
            continue;
        }

        if let Some(rest) = token.strip_prefix(b"# ") {
            if let Some(oid_bytes) = rest.strip_prefix(b"branch.oid ") {
                let oid = String::from_utf8_lossy(oid_bytes).trim().to_owned();
                if oid == "(initial)" {
                    report.is_unborn = true;
                    report.head = None;
                } else if is_hex_oid(&oid) {
                    report.head = Some(ObjectId(oid));
                }
            } else if let Some(head_bytes) = rest.strip_prefix(b"branch.head ") {
                let head_name = String::from_utf8_lossy(head_bytes).trim().to_owned();
                if head_name != "(detached)" && !head_name.is_empty() {
                    report.branch = Some(head_name);
                }
            }
            continue;
        }

        match token[0] {
            b'1' => {
                // `1 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <path>`
                let (x, y) = parse_xy(token)?;
                if x != b'.' {
                    report.staged_count += 1;
                }
                if y != b'.' {
                    report.modified_count += 1;
                }
            }
            b'2' => {
                // `2 <XY> <sub> <mH> <mI> <mW> <hH> <hI> <X><score> <path>\0<origPath>\0`
                let (x, y) = parse_xy(token)?;
                if x != b'.' {
                    report.staged_count += 1;
                }
                if y != b'.' {
                    report.modified_count += 1;
                }
                // Consume the `<origPath>` token that follows in `-z` mode.
                if idx < tokens.len() {
                    idx += 1;
                }
            }
            b'u' => {
                report.conflicted_count += 1;
            }
            b'?' => {
                if token.get(1) != Some(&b' ') {
                    return Err(GitError::ParseError(format!(
                        "malformed untracked status line: `{}`",
                        String::from_utf8_lossy(token)
                    )));
                }
                report.untracked_count += 1;
            }
            b'!' => {
                if token.get(1) != Some(&b' ') {
                    return Err(GitError::ParseError(format!(
                        "malformed ignored status line: `{}`",
                        String::from_utf8_lossy(token)
                    )));
                }
                let path = PathBuf::from(OsString::from_vec(token[2..].to_vec()));
                report.ignored_paths.push(path);
            }
            _ => {
                return Err(GitError::ParseError(format!(
                    "unrecognized porcelain v2 record: `{}`",
                    String::from_utf8_lossy(token)
                )));
            }
        }
    }

    Ok(report)
}

fn parse_xy(token: &[u8]) -> Result<(u8, u8), GitError> {
    if token.len() < 4 || token[1] != b' ' {
        return Err(GitError::ParseError(format!(
            "malformed status XY entry: `{}`",
            String::from_utf8_lossy(token)
        )));
    }
    Ok((token[2], token[3]))
}

fn detect_operation_in_progress<F: SafeFs>(fs: &F, git_dir: &Path) -> Option<String> {
    let dir = fs.open_root(git_dir).ok()?;
    let markers: &[(&str, &str)] = &[
        ("rebase-merge", "rebase"),
        ("rebase-apply", "rebase"),
        ("MERGE_HEAD", "merge"),
        ("CHERRY_PICK_HEAD", "cherry-pick"),
        ("REVERT_HEAD", "revert"),
        ("BISECT_LOG", "bisect"),
    ];
    for &(file, label) in markers {
        if fs.lstat_at(&dir, OsStr::new(file)).is_ok() {
            return Some(label.to_owned());
        }
    }
    None
}

fn is_missing_or_unborn_head_reflog(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("unknown revision or path not in the working tree")
        || lower.contains("does not have any commits yet")
        || lower.contains("bad revision 'head'")
        || lower.contains("not a valid ref")
        || lower.contains("does not have a reflog")
}

fn is_submodule_initialized<F: SafeFs>(
    fs: &F,
    root_dir: &F::Dir,
    sub_rel: &Path,
) -> Result<bool, GitError> {
    let sub_dir = match fs.open_dir_beneath(root_dir, sub_rel) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(GitError::Io(err)),
    };
    match fs.lstat_at(&sub_dir, OsStr::new(".git")) {
        Ok(_) => return Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(GitError::Io(err)),
    }
    let entries = read_dir_sorted(fs, &sub_dir).map_err(GitError::Io)?;
    Ok(!entries.is_empty())
}

fn entry_exists_beneath<F: SafeFs>(
    fs: &F,
    root_dir: &F::Dir,
    rel_path: &Path,
) -> Result<bool, GitError> {
    let mut comps: Vec<&OsStr> = Vec::new();
    for c in rel_path.components() {
        match c {
            Component::Normal(s) => comps.push(s),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GitError::ParseError(format!(
                    "unexpected non-relative path from git ls-files: `{}`",
                    rel_path.to_string_lossy()
                )));
            }
        }
    }
    let Some((last, parents)) = comps.split_last() else {
        return Ok(false);
    };
    if parents.is_empty() {
        return match fs.lstat_at(root_dir, last) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(GitError::Io(err)),
        };
    }
    let mut parent_rel = PathBuf::new();
    for p in parents {
        parent_rel.push(p);
    }
    let parent_dir = match fs.open_dir_beneath(root_dir, &parent_rel) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(GitError::Io(err)),
    };
    match fs.lstat_at(&parent_dir, last) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(GitError::Io(err)),
    }
}

fn trim_trailing_newline_path(bytes: &[u8]) -> PathBuf {
    let trimmed = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes);
    PathBuf::from(OsString::from_vec(trimmed.to_vec()))
}

fn is_hex_oid(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_git_versions_and_enforces_2_36_and_2_45_partial_clone() {
        assert_eq!(
            parse_git_version("git version 2.39.5\n"),
            Some(GitVersion {
                major: 2,
                minor: 39,
                patch: 5
            })
        );
        assert_eq!(
            parse_git_version("git version 2.45.0 (Apple Git-146)\n"),
            Some(GitVersion {
                major: 2,
                minor: 45,
                patch: 0
            })
        );

        let v235 = GitVersion {
            major: 2,
            minor: 35,
            patch: 1,
        };
        let v239 = GitVersion {
            major: 2,
            minor: 39,
            patch: 0,
        };
        let v245 = GitVersion {
            major: 2,
            minor: 45,
            patch: 0,
        };

        // Git < 2.36 always fails
        assert!(matches!(
            validate_repo_config(&[], v235),
            Err(GitError::UnsupportedGitVersion {
                required: "2.36",
                ..
            })
        ));

        // Git 2.39 accepts normal repos
        assert_eq!(
            validate_repo_config(&[], v239).unwrap(),
            RepoConfigSummary {
                is_partial_clone: false,
                sparse_checkout_enabled: false,
            }
        );

        // Git 2.39 refuses partial clone, Git 2.45 accepts it
        let partial = vec![ScopedConfigEntry {
            scope: "local".to_owned(),
            key: "remote.origin.promisor".to_owned(),
            value: Some("true".to_owned()),
        }];
        assert!(matches!(
            validate_repo_config(&partial, v239),
            Err(GitError::UnsupportedGitVersion {
                required: "2.45",
                ..
            })
        ));
        assert!(
            validate_repo_config(&partial, v245)
                .unwrap()
                .is_partial_clone
        );
    }

    #[test]
    fn config_validation_refuses_core_worktree_and_untrusted_filters() {
        let v245 = GitVersion {
            major: 2,
            minor: 45,
            patch: 0,
        };

        // core.worktree at any scope -> UnsafeConfig
        let wt = vec![ScopedConfigEntry {
            scope: "local".to_owned(),
            key: "core.worktree".to_owned(),
            value: Some("/tmp/outside".to_owned()),
        }];
        assert!(matches!(
            validate_repo_config(&wt, v245),
            Err(GitError::UnsafeConfig(msg)) if msg.contains("core.worktree")
        ));

        // Repo-only filter -> UnsafeConfig
        let repo_filter = vec![ScopedConfigEntry {
            scope: "local".to_owned(),
            key: "filter.evil.clean".to_owned(),
            value: Some("touch /tmp/pwned".to_owned()),
        }];
        assert!(matches!(
            validate_repo_config(&repo_filter, v245),
            Err(GitError::UnsafeConfig(msg)) if msg.contains("filter.evil.clean")
        ));

        // Repo filter identically defined in global config -> allowed
        let identical = vec![
            ScopedConfigEntry {
                scope: "global".to_owned(),
                key: "filter.lfs.clean".to_owned(),
                value: Some("git-lfs clean -- %f".to_owned()),
            },
            ScopedConfigEntry {
                scope: "local".to_owned(),
                key: "filter.lfs.clean".to_owned(),
                value: Some("git-lfs clean -- %f".to_owned()),
            },
        ];
        assert!(validate_repo_config(&identical, v245).is_ok());

        // Repo filter with DIFFERENT value than global -> refused
        let mismatched = vec![
            ScopedConfigEntry {
                scope: "global".to_owned(),
                key: "filter.lfs.clean".to_owned(),
                value: Some("git-lfs clean -- %f".to_owned()),
            },
            ScopedConfigEntry {
                scope: "worktree".to_owned(),
                key: "filter.lfs.clean".to_owned(),
                value: Some("evil-lfs".to_owned()),
            },
        ];
        assert!(matches!(
            validate_repo_config(&mismatched, v245),
            Err(GitError::UnsafeConfig(_))
        ));
    }

    #[test]
    fn parses_scoped_config_worktree_list_and_porcelain_v2() {
        let cfg_raw = b"global\0user.name\nDev\0local\0remote.origin.promisor\0";
        let cfg = parse_scoped_config_z(cfg_raw).unwrap();
        assert_eq!(cfg.len(), 2);
        assert_eq!(cfg[0].scope, "global");
        assert_eq!(cfg[0].key, "user.name");
        assert_eq!(cfg[0].value.as_deref(), Some("Dev"));
        assert_eq!(cfg[1].scope, "local");
        assert_eq!(cfg[1].key, "remote.origin.promisor");
        assert_eq!(cfg[1].value, None);

        let wt_raw = b"worktree /code/main\0HEAD 0123456789abcdef0123456789abcdef01234567\0branch refs/heads/main\0\0worktree /code/wt1\0HEAD 0123456789abcdef0123456789abcdef01234567\0detached\0locked busy\0\0";
        let wts = parse_worktree_list_porcelain_z(wt_raw).unwrap();
        assert_eq!(wts.len(), 2);
        assert!(wts[0].is_main);
        assert_eq!(wts[0].branch.as_deref(), Some("main"));
        assert!(!wts[1].is_main);
        assert!(wts[1].is_detached);
        assert!(wts[1].is_locked);
        assert_eq!(wts[1].lock_reason.as_deref(), Some("busy"));

        let st_raw = b"# branch.oid 0123456789abcdef0123456789abcdef01234567\x00# branch.head feat\x001 M. N... 100644 100644 100644 a b staged.rs\x002 R. N... 100644 100644 100644 a b R100 new.rs\x00old.rs\x001 .M N... 100644 100644 100644 a b dirty.rs\x00? untracked.txt\x00! .env\x00! target/\x00";
        let st = parse_status_porcelain_v2_z(st_raw).unwrap();
        assert_eq!(st.branch.as_deref(), Some("feat"));
        assert!(!st.is_unborn);
        assert_eq!(st.staged_count, 2);
        assert_eq!(st.modified_count, 1);
        assert_eq!(st.untracked_count, 1);
        assert_eq!(
            st.ignored_paths,
            vec![PathBuf::from(".env"), PathBuf::from("target/")]
        );
    }

    #[test]
    fn submodule_and_skip_worktree_helpers_fail_closed_on_non_notfound_errors() {
        use runleash_testkit::fs::FakeSafeFs;

        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/repo"), 1, 1000, 100);
        fs.add_dir(Path::new("/repo/empty-sub"), 1, 1000, 100);
        fs.add_dir(Path::new("/repo/init-sub"), 1, 1000, 100);
        fs.add_file(
            Path::new("/repo/init-sub/.git"),
            1,
            1000,
            100,
            b"gitdir: ../.git/modules/init-sub\n".to_vec(),
        );
        fs.add_symlink(
            Path::new("/repo/symlink-sub"),
            1,
            1000,
            100,
            PathBuf::from("/repo/empty-sub"),
        );
        fs.add_file(Path::new("/repo/present.txt"), 1, 1000, 100, b"hi".to_vec());
        fs.add_symlink(
            Path::new("/repo/symlink-dir"),
            1,
            1000,
            100,
            PathBuf::from("/repo/empty-sub"),
        );

        let root_dir = fs.open_root(Path::new("/repo")).unwrap();

        // Uninitialized / missing submodule -> Ok(false)
        assert!(!is_submodule_initialized(&fs, &root_dir, Path::new("missing-sub")).unwrap());
        assert!(!is_submodule_initialized(&fs, &root_dir, Path::new("empty-sub")).unwrap());
        // Initialized submodule -> Ok(true)
        assert!(is_submodule_initialized(&fs, &root_dir, Path::new("init-sub")).unwrap());
        // Symlink where submodule directory should be -> Err (fail closed, not Ok(false))
        assert!(is_submodule_initialized(&fs, &root_dir, Path::new("symlink-sub")).is_err());

        // Present file -> Ok(true); missing file or missing parent -> Ok(false)
        assert!(entry_exists_beneath(&fs, &root_dir, Path::new("present.txt")).unwrap());
        assert!(!entry_exists_beneath(&fs, &root_dir, Path::new("absent.txt")).unwrap());
        assert!(!entry_exists_beneath(&fs, &root_dir, Path::new("no-such-dir/file.txt")).unwrap());
        // Symlink parent directory -> Err (fail closed)
        assert!(entry_exists_beneath(&fs, &root_dir, Path::new("symlink-dir/file.txt")).is_err());
        // Parent traversal path -> Err (fail closed)
        assert!(entry_exists_beneath(&fs, &root_dir, Path::new("../outside")).is_err());
    }

    #[test]
    fn reflog_error_classifier_tolerates_only_missing_or_unborn_head() {
        assert!(is_missing_or_unborn_head_reflog(
            "fatal: ambiguous argument 'HEAD': unknown revision or path not in the working tree."
        ));
        assert!(is_missing_or_unborn_head_reflog(
            "fatal: your current branch 'main' does not have any commits yet"
        ));
        assert!(!is_missing_or_unborn_head_reflog(
            "fatal: not a git repository (or any of the parent directories): .git"
        ));
        assert!(!is_missing_or_unborn_head_reflog(
            "fatal: unable to read tree: permission denied"
        ));
    }
}
