//! Journaled artifact and worktree deletion and crash recovery (sections 3.5.7, 3.5.8; M10).
//!
//! Every filesystem operation inside scanned trees goes exclusively through `SafeFs` with
//! open directory descriptors and `O_NOFOLLOW`. The sole exception is the final
//! `git worktree remove` without `--force` after all section 3.5.8 checks succeed.

use std::collections::{BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::paths::{
    PathMatchOptions, components_inside, is_inside_for_deletion, is_inside_for_protection,
};
use runleash_core::reason::{ArtifactKind, PruneApplyResult, PruneDecision, PruneReason};
use runleash_core::schema::PRUNE_SCHEMA_V1;
use runleash_core::schema::prune::{PruneItemDoc, PruneModeDoc, PruneReasonEntry, PruneReport};
use runleash_core::traits::{
    FileId, FileKind, GitError, GitInspector, HandleProbe, Journal, JournalDirEntry, JournalRecord,
    JournalRecordKind, LiveRuns, RepoIdentity, ResolvedPath, SafeFs, StatusReport,
};

use crate::activity::Activity;
use crate::git::BranchInspector;
use crate::graph::WorktreeConsumers;
use crate::journal::most_severe_recovery_kind;
use crate::plan::compute_totals;
use crate::scan::{
    DirRef, RootMatch, ScanOptions, check_activity, check_handles_and_live_runs_fresh,
    check_keep_protection, check_outer_worktree_indexes, check_tracked_files, checked_repositories,
    discover_worktree_inner_artifacts, find_non_empty_ignored_paths, find_root_for_deletion,
    open_parent_without_symlinks_from_root, open_without_symlinks_from_root, push_reason,
    recheck_artifact_signature, validate_scan_root, walk_subtree_metrics,
};
use crate::{decode_path_doc, now_rfc3339_utc};

/// Prefix for atomic trash sibling directories created during step 4 of section 3.5.7.
pub const TRASH_DIR_PREFIX: &str = ".runleash-trash-";

/// Options controlling one `prune --apply` execution.
#[derive(Clone, Debug)]
pub struct ApplyOptions {
    /// Unique identifier for this apply invocation (used for journal records, trash names,
    /// and rescue refs under `refs/runleash/rescue/<apply_id>/`).
    pub apply_id: String,
    /// Validated scan roots passed to this `prune --apply` invocation.
    pub roots: Vec<PathBuf>,
    /// Scanner options (keep paths, consumer roots, uid, caller ancestors, etc.).
    pub scan_options: ScanOptions,
}

/// Fatal error that immediately stops `prune --apply`.
#[derive(Debug)]
pub enum ApplyFatalError {
    /// Writing a journal record (especially a final closing record) failed.
    /// Per section 3.5.7, apply must stop at once with exit code 1.
    JournalWriteFailed(io::Error),
    /// Invalid root configuration.
    InvalidRoot(String),
    /// Unrecoverable I/O error.
    Io(io::Error),
    /// Injected crash from a test fault hook (simulates abrupt process termination).
    #[cfg(any(test, feature = "test-hooks"))]
    InjectedCrash,
}

impl fmt::Display for ApplyFatalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JournalWriteFailed(err) => {
                write!(f, "failed to write durable prune journal record: {err}")
            }
            Self::InvalidRoot(msg) => f.write_str(msg),
            Self::Io(err) => write!(f, "prune apply failed: {err}"),
            #[cfg(any(test, feature = "test-hooks"))]
            Self::InjectedCrash => f.write_str("injected crash during prune apply"),
        }
    }
}

impl std::error::Error for ApplyFatalError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::JournalWriteFailed(err) | Self::Io(err) => Some(err),
            Self::InvalidRoot(_) => None,
            #[cfg(any(test, feature = "test-hooks"))]
            Self::InjectedCrash => None,
        }
    }
}

/// Outcome of recovering one interrupted item from an earlier apply.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecoveryItemOutcome {
    pub apply_id: String,
    pub item_id: String,
    pub final_kind: JournalRecordKind,
    pub message: String,
}

/// Aggregate result of running crash recovery before scanning (section 3.5.7).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RecoveryReport {
    pub recovered: Vec<RecoveryItemOutcome>,
    pub untouched_outside_roots: Vec<JournalRecord>,
    /// Paths that this invocation must leave alone, including valid replacements.
    pub protected_paths: Vec<PathBuf>,
    pub warnings: Vec<String>,
    pub any_failed: bool,
}

impl RecoveryReport {
    fn protect(&mut self, rec: &JournalRecord) {
        for entry in &rec.directories {
            self.protected_paths.push(entry.original_path.clone());
            self.protected_paths
                .extend(entry.trash_path.iter().cloned());
        }
    }
}

/// Result of executing `prune --apply` over a verified plan.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ApplyOutcome {
    pub report: PruneReport,
    /// True if at least one selected item changed, was refused, restored, or failed.
    pub any_issue: bool,
}

/// Fault-injection hook points for deterministic crash, race, and bind-mount tests
/// (section 7.2). Compiled only in tests or with `--features test-hooks`.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Debug)]
pub enum ApplyFaultPoint<'a> {
    /// Right after syncing `RENAMING` to the journal, before `rename_exclusive`.
    AfterRenamingRecord {
        item_id: &'a str,
        dir_index: usize,
        original_path: &'a Path,
        trash_path: &'a Path,
    },
    /// Right after `rename_exclusive` moved the directory to trash, before steps 5 and 6.
    AfterRenameToTrash {
        item_id: &'a str,
        dir_index: usize,
        original_path: &'a Path,
        trash_path: &'a Path,
    },
    /// Right after syncing `DELETING` to the journal, before `remove_tree` starts.
    AfterDeletingRecord {
        item_id: &'a str,
        trash_paths: &'a [PathBuf],
    },
    /// Immediately before calling `remove_tree` on `dir_index` of an item.
    BeforeRemoveDir {
        item_id: &'a str,
        dir_index: usize,
        trash_path: &'a Path,
    },
    /// Right after step 3 removes inner artifacts of a worktree, before step 4 status check.
    AfterWorktreeArtifactsRemoved {
        item_id: &'a str,
        worktree_root: &'a Path,
    },
    /// Right after syncing `WORKTREE` to the journal, before `git worktree remove`.
    AfterWorktreeRecord {
        item_id: &'a str,
        worktree_root: &'a Path,
    },
    /// Right after `git worktree remove` returns, before writing final `DONE`/`FAILED`.
    AfterWorktreeRemove {
        item_id: &'a str,
        worktree_root: &'a Path,
    },
}

/// Action returned by a test fault-injection callback.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FaultAction {
    Continue,
    Crash,
}

/// Executes a verified prune plan with default options derived from `plan.roots`.
pub fn apply_plan<F, H, G, L, J>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    plan: &PruneReport,
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector + BranchInspector,
    L: LiveRuns,
    J: Journal,
{
    let options = ApplyOptions {
        apply_id: "apply-default".to_owned(),
        roots: plan.roots.iter().map(PathBuf::from).collect(),
        scan_options: ScanOptions::default(),
    };
    let outcome = apply_plan_with_options(fs, handles, git, live_runs, journal, plan, &options)
        .map_err(|err| io::Error::other(err.to_string()))?;
    Ok(outcome.report)
}

/// Performs crash recovery for all interrupted items in `journal` whose directories
/// ALL lie under `roots` (sections 3.5.7 and 3.5.8).
///
/// Must run ONLY during `prune --apply`, BEFORE scanning, while `prune.lock` is held.
pub fn recover_unfinished<F, J>(
    fs: &F,
    git: &impl BranchInspector,
    journal: &mut J,
    roots: &[PathBuf],
    home_dir: Option<&Path>,
    current_uid: u32,
) -> Result<RecoveryReport, ApplyFatalError>
where
    F: SafeFs,
    J: Journal,
{
    let opts = PathMatchOptions::platform_default();
    let open_roots = resolve_validated_roots(fs, roots, home_dir)?;
    let unfinished = journal.unfinished().map_err(ApplyFatalError::Io)?;

    let mut report = RecoveryReport::default();

    for rec in unfinished {
        if rec.kind.is_final() {
            continue;
        }

        if rec.directories.is_empty() {
            let msg = "interrupted journal record has no directories; marked FAILED".to_owned();
            let final_rec = JournalRecord {
                apply_id: rec.apply_id.clone(),
                item_id: rec.item_id.clone(),
                kind: JournalRecordKind::Failed,
                timestamp_utc: now_rfc3339_utc(),
                directories: Vec::new(),
                worktree_branch: rec.worktree_branch.clone(),
                worktree_git_dir: rec.worktree_git_dir.clone(),
                message: Some(msg.clone()),
            };
            journal
                .append(&final_rec)
                .map_err(ApplyFatalError::JournalWriteFailed)?;
            report.any_failed = true;
            report.warnings.push(format!(
                "recovery of apply `{}` item `{}` failed: {msg}",
                rec.apply_id, rec.item_id
            ));
            report.recovered.push(RecoveryItemOutcome {
                apply_id: rec.apply_id,
                item_id: rec.item_id,
                final_kind: JournalRecordKind::Failed,
                message: msg,
            });
            continue;
        }

        // Recovery handles an item ONLY if ALL of its directories lie under the current
        // call's roots (section 3.5.7). Otherwise leave the whole item untouched and print
        // a command with all required roots.
        let mut matched_roots: Vec<usize> = Vec::with_capacity(rec.directories.len());
        let mut all_under_roots = true;
        for entry in &rec.directories {
            let orig_root_idx =
                find_root_index_for_path(fs, &entry.original_path, &open_roots, opts);
            let trash_ok = match &entry.trash_path {
                Some(tp) => find_root_index_for_path(fs, tp, &open_roots, opts).is_some(),
                None => true,
            };
            if let (Some(idx), true) = (orig_root_idx, trash_ok) {
                matched_roots.push(idx);
            } else {
                all_under_roots = false;
                break;
            }
        }

        if !all_under_roots {
            let cmd = format_recovery_command(&open_roots, &rec.directories, opts);
            report.warnings.push(format!(
                "interrupted apply `{}` item `{}` has directories outside the current roots and was left untouched; recover with: {cmd}",
                rec.apply_id, rec.item_id
            ));
            report.protect(&rec);
            report.untouched_outside_roots.push(rec);
            continue;
        }

        match rec.kind {
            JournalRecordKind::Renaming => {
                recover_renaming_item(
                    fs,
                    journal,
                    &open_roots,
                    &matched_roots,
                    &rec,
                    opts,
                    &mut report,
                )?;
            }
            JournalRecordKind::Deleting => {
                recover_deleting_item(
                    fs,
                    journal,
                    &open_roots,
                    &matched_roots,
                    &rec,
                    current_uid,
                    opts,
                    &mut report,
                )?;
            }
            JournalRecordKind::Worktree => {
                recover_worktree_item(
                    fs,
                    git,
                    journal,
                    &open_roots,
                    &matched_roots,
                    &rec,
                    opts,
                    &mut report,
                )?;
            }
            _ => {}
        }
    }

    Ok(report)
}

fn recover_renaming_item<F: SafeFs, J: Journal>(
    fs: &F,
    journal: &mut J,
    open_roots: &[(ResolvedPath, F::Dir)],
    matched_roots: &[usize],
    rec: &JournalRecord,
    opts: PathMatchOptions,
    report: &mut RecoveryReport,
) -> Result<(), ApplyFatalError> {
    let mut dir_outcomes: Vec<JournalRecordKind> = Vec::with_capacity(rec.directories.len());
    let mut remaining_dirs: Vec<JournalDirEntry> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // Perform all possible restores first, then apply the section 3.5.7 severity precedence:
    // FAILED > RESTORE_BLOCKED > RESTORED > ABORTED.
    for (entry, &root_idx) in rec.directories.iter().zip(matched_roots.iter()) {
        let (root, root_dir) = &open_roots[root_idx];
        let Some(trash_path) = entry.trash_path.as_ref() else {
            dir_outcomes.push(JournalRecordKind::Failed);
            remaining_dirs.push(entry.clone());
            notes.push(format!(
                "`{}` missing trash_path in RENAMING record",
                entry.original_path.to_string_lossy()
            ));
            continue;
        };
        let Some(trash_name) = validate_trash_sibling(&entry.original_path, trash_path) else {
            dir_outcomes.push(JournalRecordKind::Failed);
            remaining_dirs.push(entry.clone());
            notes.push(format!(
                "invalid trash sibling `{}` for `{}`",
                trash_path.to_string_lossy(),
                entry.original_path.to_string_lossy()
            ));
            continue;
        };

        let (parent_dir, orig_name) = match open_parent_without_symlinks_from_root(
            fs,
            root,
            root_dir,
            &entry.original_path,
            opts,
        ) {
            Ok(v) => v,
            Err(err) => {
                dir_outcomes.push(JournalRecordKind::Failed);
                remaining_dirs.push(entry.clone());
                notes.push(format!(
                    "cannot safely open parent of `{}`: {err}",
                    entry.original_path.to_string_lossy()
                ));
                continue;
            }
        };

        let orig_stat = fs.lstat_at(&parent_dir, &orig_name);
        let trash_stat = fs.lstat_at(&parent_dir, &trash_name);

        match (trash_stat, orig_stat) {
            // Trash exists and original path is free -> check identity and restore with rename_exclusive.
            (Ok(ts), Err(orig_err)) if orig_err.kind() == io::ErrorKind::NotFound => {
                if ts.kind != FileKind::Directory || ts.id != entry.id {
                    dir_outcomes.push(JournalRecordKind::Failed);
                    remaining_dirs.push(entry.clone());
                    notes.push(format!(
                        "trash `{}` identity mismatch (expected {:?}, found {:?}); touched nothing",
                        trash_path.to_string_lossy(),
                        entry.id,
                        ts.id
                    ));
                } else {
                    match fs.rename_exclusive(&parent_dir, &trash_name, &orig_name) {
                        Ok(()) => {
                            let _ = fs.sync_dir(&parent_dir);
                            dir_outcomes.push(JournalRecordKind::Restored);
                            notes.push(format!(
                                "restored `{}` from `{}`",
                                entry.original_path.to_string_lossy(),
                                trash_path.to_string_lossy()
                            ));
                        }
                        Err(err) => {
                            dir_outcomes.push(JournalRecordKind::RestoreBlocked);
                            remaining_dirs.push(entry.clone());
                            notes.push(format!(
                                "restore blocked for `{}` (trash `{}` kept; original not overwritten): {err}",
                                entry.original_path.to_string_lossy(),
                                trash_path.to_string_lossy()
                            ));
                        }
                    }
                }
            }
            // Trash exists AND original path exists again -> keep BOTH, never overwrite either.
            (Ok(ts), Ok(_os)) => {
                if ts.kind != FileKind::Directory || ts.id != entry.id {
                    dir_outcomes.push(JournalRecordKind::Failed);
                    remaining_dirs.push(entry.clone());
                    notes.push(format!(
                        "trash `{}` identity mismatch while original `{}` also exists; touched nothing",
                        trash_path.to_string_lossy(),
                        entry.original_path.to_string_lossy()
                    ));
                } else {
                    dir_outcomes.push(JournalRecordKind::RestoreBlocked);
                    remaining_dirs.push(entry.clone());
                    notes.push(format!(
                        "original path `{}` exists again; kept both original and trash `{}`",
                        entry.original_path.to_string_lossy(),
                        trash_path.to_string_lossy()
                    ));
                }
            }
            // Trash missing, original still in place -> verify identity; if unchanged, ABORTED.
            (Err(t_err), Ok(os)) if t_err.kind() == io::ErrorKind::NotFound => {
                if os.kind == FileKind::Directory && os.id == entry.id {
                    dir_outcomes.push(JournalRecordKind::Aborted);
                } else {
                    dir_outcomes.push(JournalRecordKind::Failed);
                    remaining_dirs.push(entry.clone());
                    notes.push(format!(
                        "original `{}` identity mismatch (expected {:?}, found {:?}); touched nothing",
                        entry.original_path.to_string_lossy(),
                        entry.id,
                        os.id
                    ));
                }
            }
            // Missing under both names -> touch nothing and report FAILED.
            (Err(t_err), Err(o_err))
                if t_err.kind() == io::ErrorKind::NotFound
                    && o_err.kind() == io::ErrorKind::NotFound =>
            {
                dir_outcomes.push(JournalRecordKind::Failed);
                remaining_dirs.push(entry.clone());
                notes.push(format!(
                    "`{}` missing under both original and trash `{}`; touched nothing",
                    entry.original_path.to_string_lossy(),
                    trash_path.to_string_lossy()
                ));
            }
            // Any other stat error -> touch nothing and report FAILED.
            (t_res, o_res) => {
                dir_outcomes.push(JournalRecordKind::Failed);
                remaining_dirs.push(entry.clone());
                notes.push(format!(
                    "failed to stat `{}` / `{}` during recovery: trash={:?}, orig={:?}",
                    entry.original_path.to_string_lossy(),
                    trash_path.to_string_lossy(),
                    t_res.err().map(|e| e.to_string()),
                    o_res.err().map(|e| e.to_string())
                ));
            }
        }
    }

    let final_kind = most_severe_recovery_kind(&dir_outcomes);
    let msg = if notes.is_empty() {
        format!("recovered interrupted RENAMING item as {final_kind:?}")
    } else {
        notes.join("; ")
    };

    let recorded_dirs = match final_kind {
        JournalRecordKind::RestoreBlocked | JournalRecordKind::Failed => remaining_dirs,
        _ => rec.directories.clone(),
    };

    let final_rec = JournalRecord {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        kind: final_kind,
        timestamp_utc: now_rfc3339_utc(),
        directories: recorded_dirs,
        worktree_branch: rec.worktree_branch.clone(),
        worktree_git_dir: rec.worktree_git_dir.clone(),
        message: Some(msg.clone()),
    };
    journal
        .append(&final_rec)
        .map_err(ApplyFatalError::JournalWriteFailed)?;

    if matches!(
        final_kind,
        JournalRecordKind::Failed | JournalRecordKind::RestoreBlocked
    ) {
        report.any_failed = true;
        report.protect(rec);
        report.warnings.push(format!(
            "recovery of apply `{}` item `{}` ended with {:?}: {msg}",
            rec.apply_id, rec.item_id, final_kind
        ));
    }

    report.recovered.push(RecoveryItemOutcome {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        final_kind,
        message: msg,
    });
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn recover_deleting_item<F: SafeFs, J: Journal>(
    fs: &F,
    journal: &mut J,
    open_roots: &[(ResolvedPath, F::Dir)],
    matched_roots: &[usize],
    rec: &JournalRecord,
    current_uid: u32,
    opts: PathMatchOptions,
    report: &mut RecoveryReport,
) -> Result<(), ApplyFatalError> {
    let mut had_error = false;
    let mut remaining_dirs: Vec<JournalDirEntry> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    for (entry, &root_idx) in rec.directories.iter().zip(matched_roots.iter()) {
        let (root, root_dir) = &open_roots[root_idx];
        let Some(trash_path) = entry.trash_path.as_ref() else {
            had_error = true;
            remaining_dirs.push(entry.clone());
            notes.push(format!(
                "`{}` missing trash_path in DELETING record",
                entry.original_path.to_string_lossy()
            ));
            continue;
        };
        let Some(trash_name) = validate_trash_sibling(&entry.original_path, trash_path) else {
            had_error = true;
            remaining_dirs.push(entry.clone());
            notes.push(format!(
                "invalid trash sibling `{}` for `{}`",
                trash_path.to_string_lossy(),
                entry.original_path.to_string_lossy()
            ));
            continue;
        };

        let (parent_dir, _orig_name) = match open_parent_without_symlinks_from_root(
            fs,
            root,
            root_dir,
            &entry.original_path,
            opts,
        ) {
            Ok(v) => v,
            Err(err) => {
                had_error = true;
                remaining_dirs.push(entry.clone());
                notes.push(format!(
                    "cannot safely open parent of `{}`: {err}",
                    trash_path.to_string_lossy()
                ));
                continue;
            }
        };

        match fs.lstat_at(&parent_dir, &trash_name) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Missing trash under DELETING means it was already deleted (section 3.5.7).
            }
            Err(err) => {
                had_error = true;
                remaining_dirs.push(entry.clone());
                notes.push(format!(
                    "failed to stat trash `{}`: {err}",
                    trash_path.to_string_lossy()
                ));
            }
            Ok(ts) => {
                if ts.kind != FileKind::Directory || ts.id != entry.id || ts.uid != current_uid {
                    had_error = true;
                    remaining_dirs.push(entry.clone());
                    if ts.uid != current_uid {
                        notes.push(format!(
                            "trash `{}` is owned by uid {}, expected {} during DELETING recovery; touched nothing",
                            trash_path.to_string_lossy(),
                            ts.uid,
                            current_uid
                        ));
                    } else {
                        notes.push(format!(
                            "trash `{}` identity mismatch during DELETING recovery (expected {:?}, found {:?}); touched nothing",
                            trash_path.to_string_lossy(),
                            entry.id,
                            ts.id
                        ));
                    }
                    continue;
                }
                match fs.open_dir_beneath(&parent_dir, Path::new(&trash_name)) {
                    Ok(trash_dir) => match fs.mounts_beneath(&trash_dir) {
                        Ok(mounts) if !mounts.is_empty() => {
                            had_error = true;
                            remaining_dirs.push(entry.clone());
                            notes.push(format!(
                                "mount point `{}` inside trash `{}` during recovery; touched nothing",
                                mounts[0].to_string_lossy(),
                                trash_path.to_string_lossy()
                            ));
                            continue;
                        }
                        Ok(_) => {}
                        Err(err) => {
                            had_error = true;
                            remaining_dirs.push(entry.clone());
                            notes.push(format!(
                                "failed to check mounts beneath trash `{}`: {err}",
                                trash_path.to_string_lossy()
                            ));
                            continue;
                        }
                    },
                    Err(err) => {
                        had_error = true;
                        remaining_dirs.push(entry.clone());
                        notes.push(format!(
                            "failed to open trash `{}` without symlinks: {err}",
                            trash_path.to_string_lossy()
                        ));
                        continue;
                    }
                }

                match remove_tree_with_single_retry(fs, &parent_dir, &trash_name, entry.id) {
                    Ok(()) => {
                        let _ = fs.sync_dir(&parent_dir);
                    }
                    Err(err) => {
                        had_error = true;
                        remaining_dirs.push(entry.clone());
                        notes.push(format!(
                            "failed to finish deleting trash `{}`: {err}",
                            trash_path.to_string_lossy()
                        ));
                    }
                }
            }
        }
    }

    let final_kind = if had_error {
        JournalRecordKind::Failed
    } else {
        JournalRecordKind::Done
    };
    let msg = if notes.is_empty() {
        "finished interrupted DELETING item".to_owned()
    } else {
        notes.join("; ")
    };

    let recorded_dirs = if had_error {
        remaining_dirs
    } else {
        rec.directories.clone()
    };

    let final_rec = JournalRecord {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        kind: final_kind,
        timestamp_utc: now_rfc3339_utc(),
        directories: recorded_dirs,
        worktree_branch: rec.worktree_branch.clone(),
        worktree_git_dir: rec.worktree_git_dir.clone(),
        message: Some(msg.clone()),
    };
    journal
        .append(&final_rec)
        .map_err(ApplyFatalError::JournalWriteFailed)?;

    if had_error {
        report.any_failed = true;
        report.protect(rec);
        report.warnings.push(format!(
            "recovery of interrupted DELETING apply `{}` item `{}` failed: {msg}",
            rec.apply_id, rec.item_id
        ));
    }

    report.recovered.push(RecoveryItemOutcome {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        final_kind,
        message: msg,
    });
    Ok(())
}

/// Detached worktrees have no branch to check. Preserve Git failures separately
/// from an exact lookup that successfully established a branch is absent.
fn branch_problem(
    git: &impl BranchInspector,
    common: Option<&Path>,
    expected_id: Option<FileId>,
    branch: Option<&str>,
) -> Option<String> {
    let branch = branch?;
    let Some(common) = common else {
        return Some("missing common Git directory for branch check".to_owned());
    };
    match git.branch_exists(common, expected_id, branch) {
        Ok(true) => None,
        Ok(false) => Some(format!("branch refs/heads/{branch} is missing")),
        Err(err) => Some(format!("failed to check refs/heads/{branch}: {err}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn recover_worktree_item<F: SafeFs, J: Journal>(
    fs: &F,
    git: &impl BranchInspector,
    journal: &mut J,
    open_roots: &[(ResolvedPath, F::Dir)],
    matched_roots: &[usize],
    rec: &JournalRecord,
    opts: PathMatchOptions,
    report: &mut RecoveryReport,
) -> Result<(), ApplyFatalError> {
    // Section 3.5.8: Recovery NEVER retries `git worktree remove` and NEVER uses `--force`.
    // Confirm directory and administrative entry are gone and branch still exists -> DONE;
    // otherwise FAILED with manual inspection commands.
    let entry = &rec.directories[0];
    let (root, root_dir) = &open_roots[matched_roots[0]];

    let dir_gone = match open_parent_without_symlinks_from_root(
        fs,
        root,
        root_dir,
        &entry.original_path,
        opts,
    ) {
        Ok((parent_dir, name)) => matches!(
            fs.lstat_at(&parent_dir, &name),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    };

    let (admin_gone, common_dir_opt) = match rec.worktree_git_dir.as_deref() {
        Some(git_dir) => {
            let gone = is_path_gone_safefs(fs, git_dir);
            let common = git_dir
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf);
            (gone, common)
        }
        None => (false, None),
    };

    let branch_issue = branch_problem(
        git,
        common_dir_opt.as_deref(),
        None,
        rec.worktree_branch.as_deref(),
    );

    let (final_kind, msg) = if dir_gone && admin_gone && branch_issue.is_none() {
        (
            JournalRecordKind::Done,
            format!(
                "confirmed interrupted worktree `{}` removal completed",
                entry.original_path.to_string_lossy()
            ),
        )
    } else {
        let mut problems = Vec::new();
        if !dir_gone {
            problems.push("worktree directory still exists");
        }
        if !admin_gone {
            problems.push("worktree administrative entry still exists");
        }
        if let Some(problem) = &branch_issue {
            problems.push(problem.as_str());
        }
        let repo_hint = common_dir_opt
            .as_deref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<repo>".to_owned());
        (
            JournalRecordKind::Failed,
            format!(
                "interrupted worktree removal for `{}` incomplete ({}); inspect with `git -C {repo_hint} worktree list` and finish manually with `git -C {repo_hint} worktree remove {}` (never retried automatically)",
                entry.original_path.to_string_lossy(),
                problems.join(", "),
                entry.original_path.to_string_lossy()
            ),
        )
    };

    let final_rec = JournalRecord {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        kind: final_kind,
        timestamp_utc: now_rfc3339_utc(),
        directories: rec.directories.clone(),
        worktree_branch: rec.worktree_branch.clone(),
        worktree_git_dir: rec.worktree_git_dir.clone(),
        message: Some(msg.clone()),
    };
    journal
        .append(&final_rec)
        .map_err(ApplyFatalError::JournalWriteFailed)?;

    if final_kind == JournalRecordKind::Failed {
        report.any_failed = true;
        report.protect(rec);
        report.warnings.push(msg.clone());
    }

    report.recovered.push(RecoveryItemOutcome {
        apply_id: rec.apply_id.clone(),
        item_id: rec.item_id.clone(),
        final_kind,
        message: msg,
    });
    Ok(())
}

/// Executes a verified prune plan (artifacts and worktrees) with full rechecks,
/// rename-recheck-delete, journal durability, and rescue refs (sections 3.5.7 and 3.5.8).
pub fn apply_plan_with_options<F, H, G, L, J>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    plan: &PruneReport,
    options: &ApplyOptions,
) -> Result<ApplyOutcome, ApplyFatalError>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector + BranchInspector,
    L: LiveRuns,
    J: Journal,
{
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let mut noop = |_pt: ApplyFaultPoint<'_>| FaultAction::Continue;
        apply_plan_inner(
            fs, handles, git, live_runs, journal, plan, options, &mut noop,
        )
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        apply_plan_inner(fs, handles, git, live_runs, journal, plan, options)
    }
}

/// Executes `prune --apply` with a fault-injection callback for deterministic crash,
/// race, and mount-boundary tests (section 7.2).
#[cfg(any(test, feature = "test-hooks"))]
#[allow(clippy::too_many_arguments)]
pub fn apply_plan_with_hooks<F, H, G, L, J, Hook>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    plan: &PruneReport,
    options: &ApplyOptions,
    hook: &mut Hook,
) -> Result<ApplyOutcome, ApplyFatalError>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector + BranchInspector,
    L: LiveRuns,
    J: Journal,
    Hook: FnMut(ApplyFaultPoint<'_>) -> FaultAction,
{
    apply_plan_inner(fs, handles, git, live_runs, journal, plan, options, hook)
}

#[cfg(any(test, feature = "test-hooks"))]
type FaultHook<'a> = &'a mut dyn FnMut(ApplyFaultPoint<'_>) -> FaultAction;

#[allow(clippy::too_many_arguments)]
fn apply_plan_inner<F, H, G, L, J>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    plan: &PruneReport,
    options: &ApplyOptions,
    #[cfg(any(test, feature = "test-hooks"))] hook: FaultHook<'_>,
) -> Result<ApplyOutcome, ApplyFatalError>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector + BranchInspector,
    L: LiveRuns,
    J: Journal,
{
    let opts = PathMatchOptions::platform_default();
    let open_roots =
        resolve_validated_roots(fs, &options.roots, options.scan_options.home_dir.as_deref())?;

    let mut keep_resolved = resolve_keep_paths(fs, &options.scan_options.keep)?;
    for path in &options.scan_options.recovery_keep {
        // Unlike a user-supplied keep path, a failed restore may have a missing name.
        keep_resolved.push(fs.resolve(path).map_err(ApplyFatalError::Io)?);
    }
    let mut halted_repos: HashSet<PathBuf> = HashSet::new();
    let mut warnings = plan.warnings.clone();
    let mut any_issue = false;
    let mut result_items = Vec::with_capacity(plan.items.len());

    let mut ctx = ApplyContext {
        open_roots: &open_roots,
        keep_resolved: &keep_resolved,
        options,
        opts,
        halted_repos: &mut halted_repos,
        warnings: &mut warnings,
    };

    for item in &plan.items {
        let mut out_item = item.clone();
        if out_item.decision != PruneDecision::Remove {
            // Root equality is now rejected during discovery. Preserve the explicit
            // refusal and partial exit status of an apply targeting the root itself.
            if out_item
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
                && out_item.directories.iter().any(|d| {
                    let id = FileId {
                        device: d.device,
                        inode: d.inode,
                    };
                    open_roots
                        .iter()
                        .any(|(root, _)| root.ids.first() == Some(&id))
                })
            {
                out_item.result = Some(PruneApplyResult::Refused);
            }
            // Preserve `result: Some(Refused)` set by `--plan` narrowing for changed/refused items.
            if matches!(
                out_item.result,
                Some(
                    PruneApplyResult::Refused
                        | PruneApplyResult::Restored
                        | PruneApplyResult::Failed
                )
            ) {
                any_issue = true;
            }
            result_items.push(out_item);
            continue;
        }

        if out_item.kind == ArtifactKind::Worktree {
            apply_worktree_item(
                fs,
                handles,
                git,
                live_runs,
                journal,
                &mut out_item,
                &mut ctx,
                #[cfg(any(test, feature = "test-hooks"))]
                hook,
            )?;
        } else {
            apply_artifact_item(
                fs,
                handles,
                git,
                live_runs,
                journal,
                &mut out_item,
                &mut ctx,
                #[cfg(any(test, feature = "test-hooks"))]
                hook,
            )?;
        }

        if out_item.result != Some(PruneApplyResult::Removed) {
            any_issue = true;
        }
        result_items.push(out_item);
    }

    let totals = compute_totals(&result_items, plan.totals.measured_freed_bytes);
    warnings.sort();
    warnings.dedup();

    let report = PruneReport {
        schema: PRUNE_SCHEMA_V1.to_owned(),
        mode: PruneModeDoc::Apply,
        roots: open_roots
            .iter()
            .map(|(r, _)| r.path.to_string_lossy().into_owned())
            .collect(),
        items: result_items,
        totals,
        limitations: plan.limitations.clone(),
        warnings,
    };

    Ok(ApplyOutcome { report, any_issue })
}

struct ApplyContext<'a, D> {
    open_roots: &'a [(ResolvedPath, D)],
    keep_resolved: &'a [ResolvedPath],
    options: &'a ApplyOptions,
    opts: PathMatchOptions,
    halted_repos: &'a mut HashSet<PathBuf>,
    warnings: &'a mut Vec<String>,
}

struct MovedDir<'a, D> {
    parent_dir: DirRef<'a, D>,
    orig_name: OsString,
    trash_name: OsString,
    original_path: PathBuf,
    trash_path: PathBuf,
    id: FileId,
}

impl<D> MovedDir<'_, D> {
    fn to_journal_entry(&self) -> JournalDirEntry {
        JournalDirEntry {
            original_path: self.original_path.clone(),
            trash_path: Some(self.trash_path.clone()),
            id: self.id,
        }
    }
}

/// Applies one non-worktree artifact item following all 10 steps of section 3.5.7.
#[allow(clippy::too_many_arguments)]
fn apply_artifact_item<'a, F, H, G, L, J>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    item: &mut PruneItemDoc,
    ctx: &mut ApplyContext<'a, F::Dir>,
    #[cfg(any(test, feature = "test-hooks"))] hook: FaultHook<'_>,
) -> Result<(), ApplyFatalError>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
    J: Journal,
{
    // If this item's enclosing repo was halted by an earlier missing tracked file, refuse at once.
    if let Some(repo) = &item.repository {
        if let Ok(repo_root) = decode_path_doc(&repo.root, repo.root_b64.as_deref()) {
            if ctx.halted_repos.contains(&repo_root) {
                item.decision = PruneDecision::Keep;
                push_reason(
                    &mut item.reasons,
                    PruneReason::CheckFailed,
                    "deletions in this repository were halted after a tracked file went missing"
                        .to_owned(),
                );
                item.result = Some(PruneApplyResult::Refused);
                return Ok(());
            }
        }
    }

    // Step 1: Repeat every rule (section 3.5.7; age uses value from the scan per section 3.5.3).
    let ArtifactRecheckResult {
        reasons: recheck_reasons,
        targets: dir_targets,
        owning_project,
        baseline_repos,
        activity,
    } = recheck_artifact_step1(fs, handles, git, live_runs, item, ctx);

    for (id, _) in &baseline_repos {
        if ctx.halted_repos.contains(&id.worktree_root) || ctx.halted_repos.contains(&id.common_dir)
        {
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                "deletions in this repository were halted after a tracked file went missing"
                    .to_owned(),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
    }

    if !recheck_reasons.is_empty() || dir_targets.is_empty() {
        item.decision = PruneDecision::Keep;
        for r in recheck_reasons {
            push_reason(&mut item.reasons, r.code, r.message);
        }
        if item.reasons.is_empty() {
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                "artifact has no verified directories".to_owned(),
            );
        }
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }

    // Steps 2-5 for ALL directories in the item BEFORE step 7 (section 3.5.7).
    let open_roots = ctx.open_roots;
    let mut moved: Vec<MovedDir<'a, F::Dir>> = Vec::with_capacity(dir_targets.len());

    for (dir_idx, target) in dir_targets.iter().enumerate() {
        let (root, root_dir) = &open_roots[target.root_idx];
        // Step 2: Open parent walking down from pinned root descriptor without following symlinks.
        let (parent_dir, orig_name) = match open_parent_without_symlinks_from_root(
            fs,
            root,
            root_dir,
            &target.path,
            ctx.opts,
        ) {
            Ok(v) => v,
            Err(err) => {
                return abort_or_restore_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::UnsafePath,
                    format!(
                        "cannot open parent of `{}` without symlinks: {err}",
                        target.path.to_string_lossy()
                    ),
                );
            }
        };

        // Verify original entry is still the exact expected directory before journaling RENAMING.
        match fs.lstat_at(&parent_dir, &orig_name) {
            Ok(st)
                if st.kind == FileKind::Directory
                    && st.id == target.expected_id
                    && st.mtime_ns == target.expected_mtime_ns => {}
            Ok(_) => {
                return abort_or_restore_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::ChangedSincePlan,
                    format!(
                        "`{}` changed identity or mtime before rename",
                        target.path.to_string_lossy()
                    ),
                );
            }
            Err(err) => {
                return abort_or_restore_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::ChangedSincePlan,
                    format!(
                        "failed to stat `{}` before rename: {err}",
                        target.path.to_string_lossy()
                    ),
                );
            }
        }

        let trash_name_str = format!(
            "{TRASH_DIR_PREFIX}{}-{}-{dir_idx}",
            ctx.options.apply_id, item.id
        );
        let trash_name = OsString::from(&trash_name_str);
        let Some(parent_path) = target.path.parent() else {
            return abort_or_restore_artifact(
                fs,
                journal,
                item,
                ctx,
                moved,
                PruneReason::UnsafePath,
                format!(
                    "`{}` has no parent directory",
                    target.path.to_string_lossy()
                ),
            );
        };
        let trash_path = parent_path.join(&trash_name);

        // Step 3: Append cumulative RENAMING record and sync.
        let mut cumulative_entries: Vec<JournalDirEntry> =
            moved.iter().map(MovedDir::to_journal_entry).collect();
        cumulative_entries.push(JournalDirEntry {
            original_path: target.path.clone(),
            trash_path: Some(trash_path.clone()),
            id: target.expected_id,
        });
        let renaming_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Renaming,
            timestamp_utc: now_rfc3339_utc(),
            directories: cumulative_entries,
            worktree_branch: None,
            worktree_git_dir: None,
            message: None,
        };
        if let Err(err) = journal.append(&renaming_rec) {
            if !moved.is_empty() {
                let _ = restore_moved_dirs(fs, &moved);
            }
            return Err(ApplyFatalError::JournalWriteFailed(err));
        }

        #[cfg(any(test, feature = "test-hooks"))]
        if matches!(
            hook(ApplyFaultPoint::AfterRenamingRecord {
                item_id: &item.id,
                dir_index: dir_idx,
                original_path: &target.path,
                trash_path: &trash_path,
            }),
            FaultAction::Crash
        ) {
            return Err(ApplyFatalError::InjectedCrash);
        }

        // Journal sync can block. Recheck again here, including activity outside
        // this directory that a concurrent installer can change independently.
        let unchanged = activity.unchanged(fs).and_then(|signals_ok| {
            let st = fs.lstat_at(&parent_dir, &orig_name)?;
            Ok(signals_ok
                && st.kind == FileKind::Directory
                && st.id == target.expected_id
                && st.mtime_ns == target.expected_mtime_ns)
        });
        let refusal = match unchanged {
            Ok(true) => None,
            Ok(false) => Some((
                PruneReason::ChangedSincePlan,
                format!(
                    "{} or its activity changed before rename",
                    target.path.display()
                ),
            )),
            Err(err) => Some((
                PruneReason::CheckFailed,
                format!("failed to recheck activity before rename: {err}"),
            )),
        };
        if let Some((code, message)) = refusal {
            return abort_or_restore_after_journal_started(
                fs, journal, item, ctx, moved, code, message,
            );
        }

        // Step 4: Atomically rename to `.runleash-trash-<id>` in the same parent using rename_exclusive.
        if let Err(err) = fs.rename_exclusive(&parent_dir, &orig_name, &trash_name) {
            let reason_msg = format!(
                "failed to rename `{}` to `{}`: {err}",
                target.path.to_string_lossy(),
                trash_path.to_string_lossy()
            );
            return abort_or_restore_after_journal_started(
                fs,
                journal,
                item,
                ctx,
                moved,
                PruneReason::CheckFailed,
                reason_msg,
            );
        }

        moved.push(MovedDir {
            parent_dir,
            orig_name,
            trash_name: trash_name.clone(),
            original_path: target.path.clone(),
            trash_path: trash_path.clone(),
            id: target.expected_id,
        });

        #[cfg(any(test, feature = "test-hooks"))]
        if matches!(
            hook(ApplyFaultPoint::AfterRenameToTrash {
                item_id: &item.id,
                dir_index: dir_idx,
                original_path: &target.path,
                trash_path: &trash_path,
            }),
            FaultAction::Crash
        ) {
            return Err(ApplyFatalError::InjectedCrash);
        }

        // Step 5: Open renamed trash directory with O_NOFOLLOW, verify (dev, ino),
        // and re-check `/proc/self/mountinfo` via `mounts_beneath`.
        let last = &moved[moved.len() - 1];
        let last_trash_display = last.trash_path.to_string_lossy().into_owned();
        let last_id = last.id;
        let opened_trash = match fs.open_dir_beneath(&last.parent_dir, Path::new(&last.trash_name))
        {
            Ok(d) => d,
            Err(err) => {
                let msg = format!(
                    "failed to reopen renamed directory `{last_trash_display}` without symlinks: {err}"
                );
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::UnsafePath,
                    msg,
                    true,
                );
            }
        };

        let actual_id = match fs.identity(&opened_trash) {
            Ok(id) => id,
            Err(err) => {
                let msg = format!("failed to verify identity of `{last_trash_display}`: {err}");
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::CheckFailed,
                    msg,
                    false,
                );
            }
        };

        if actual_id != last_id {
            // Identity differs after rename: never touch the mismatched dir, restore only
            // any previously verified siblings, and record FAILED.
            let mismatched_entry = last.to_journal_entry();
            let mismatched_path = last.trash_path.clone();
            let prev_moved = moved.drain(..moved.len() - 1).collect::<Vec<_>>();
            let (mut still_remaining, mut notes) = restore_moved_dirs(fs, &prev_moved);
            still_remaining.push(mismatched_entry);
            notes.push(format!(
                "renamed directory `{}` identity mismatch (expected {:?}, found {:?})",
                mismatched_path.to_string_lossy(),
                target.expected_id,
                actual_id
            ));
            let msg = notes.join("; ");
            let final_rec = JournalRecord {
                apply_id: ctx.options.apply_id.clone(),
                item_id: item.id.clone(),
                kind: JournalRecordKind::Failed,
                timestamp_utc: now_rfc3339_utc(),
                directories: still_remaining,
                worktree_branch: None,
                worktree_git_dir: None,
                message: Some(msg.clone()),
            };
            journal
                .append(&final_rec)
                .map_err(ApplyFatalError::JournalWriteFailed)?;
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::ChangedSincePlan,
                msg.clone(),
            );
            item.result = Some(PruneApplyResult::Failed);
            ctx.warnings.push(msg);
            return Ok(());
        }

        match fs.mounts_beneath(&opened_trash) {
            Ok(mounts) if !mounts.is_empty() => {
                let mount_msg = format!(
                    "mount point `{}` detected inside `{}` after rename",
                    mounts[0].to_string_lossy(),
                    last.trash_path.to_string_lossy()
                );
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::MountBoundary,
                    mount_msg,
                    false,
                );
            }
            Ok(_) => {}
            Err(err) => {
                let msg = format!(
                    "failed to recheck mount table for `{}`: {err}",
                    last.trash_path.to_string_lossy()
                );
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::CheckFailed,
                    msg,
                    false,
                );
            }
        }
    }

    // Step 6: Scan open handles again across all moved trash directories (and owning project).
    let mut handle_targets: Vec<ResolvedPath> = Vec::with_capacity(moved.len() * 2);
    for m in &moved {
        let resolved_trash = match fs.resolve(&m.trash_path) {
            Ok(r) if r.ids.first().copied() == Some(m.id) => r,
            Ok(_) => {
                let msg = format!(
                    "renamed trash directory `{}` changed path or identity before handle recheck",
                    m.trash_path.to_string_lossy()
                );
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::CheckFailed,
                    msg,
                    false,
                );
            }
            Err(err) => {
                let msg = format!(
                    "failed to resolve renamed trash directory `{}` before handle recheck: {err}",
                    m.trash_path.to_string_lossy()
                );
                return restore_and_close_artifact(
                    fs,
                    journal,
                    item,
                    ctx,
                    moved,
                    PruneReason::CheckFailed,
                    msg,
                    false,
                );
            }
        };
        handle_targets.push(resolved_trash);
        handle_targets.push(ResolvedPath {
            path: m.original_path.clone(),
            ids: vec![m.id],
        });
    }
    let mut step6_reasons: Vec<PruneReasonEntry> = Vec::new();
    check_handles_and_live_runs_fresh(
        fs,
        handles,
        live_runs,
        &handle_targets,
        owning_project.as_ref(),
        false,
        &ctx.options.scan_options,
        ctx.opts,
        &mut step6_reasons,
    );

    if !step6_reasons.is_empty() {
        let primary_code = step6_reasons[0].code;
        let combined_msg = step6_reasons
            .iter()
            .map(|r| format!("{}: {}", r.code, r.message))
            .collect::<Vec<_>>()
            .join("; ");
        return restore_and_close_artifact(
            fs,
            journal,
            item,
            ctx,
            moved,
            primary_code,
            combined_msg,
            false,
        );
    }

    // Step 7: Sync all parent directories, then append ONE `DELETING` record for the whole item.
    for m in &moved {
        if let Err(err) = fs.sync_dir(&m.parent_dir) {
            let msg = format!(
                "failed to sync parent directory of `{}`: {err}",
                m.trash_path.to_string_lossy()
            );
            return restore_and_close_artifact(
                fs,
                journal,
                item,
                ctx,
                moved,
                PruneReason::CheckFailed,
                msg,
                false,
            );
        }
    }

    let deleting_entries: Vec<JournalDirEntry> =
        moved.iter().map(MovedDir::to_journal_entry).collect();
    let deleting_rec = JournalRecord {
        apply_id: ctx.options.apply_id.clone(),
        item_id: item.id.clone(),
        kind: JournalRecordKind::Deleting,
        timestamp_utc: now_rfc3339_utc(),
        directories: deleting_entries.clone(),
        worktree_branch: None,
        worktree_git_dir: None,
        message: None,
    };
    if let Err(err) = journal.append(&deleting_rec) {
        // Nothing has been deleted yet. Attempt to restore before failing fatally.
        let (remaining, _) = restore_moved_dirs(fs, &moved);
        let fallback_kind = if remaining.is_empty() {
            JournalRecordKind::Restored
        } else {
            JournalRecordKind::RestoreBlocked
        };
        let _ = journal.append(&JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: fallback_kind,
            timestamp_utc: now_rfc3339_utc(),
            directories: if remaining.is_empty() {
                deleting_entries
            } else {
                remaining
            },
            worktree_branch: None,
            worktree_git_dir: None,
            message: Some(format!("failed to write DELETING record: {err}")),
        });
        return Err(ApplyFatalError::JournalWriteFailed(err));
    }

    #[cfg(any(test, feature = "test-hooks"))]
    {
        let trash_paths: Vec<PathBuf> = moved.iter().map(|m| m.trash_path.clone()).collect();
        if matches!(
            hook(ApplyFaultPoint::AfterDeletingRecord {
                item_id: &item.id,
                trash_paths: &trash_paths,
            }),
            FaultAction::Crash
        ) {
            return Err(ApplyFatalError::InjectedCrash);
        }
    }

    // Step 8: Delete each trash tree through descriptors (section 4.7).
    let mut delete_errors: Vec<String> = Vec::new();
    let mut remaining_after_delete: Vec<JournalDirEntry> = Vec::new();

    for (dir_idx, m) in moved.iter().enumerate() {
        #[cfg(any(test, feature = "test-hooks"))]
        if matches!(
            hook(ApplyFaultPoint::BeforeRemoveDir {
                item_id: &item.id,
                dir_index: dir_idx,
                trash_path: &m.trash_path,
            }),
            FaultAction::Crash
        ) {
            return Err(ApplyFatalError::InjectedCrash);
        }

        match remove_tree_with_single_retry(fs, &m.parent_dir, &m.trash_name, m.id) {
            Ok(()) => {
                let _ = fs.sync_dir(&m.parent_dir);
            }
            Err(err) => {
                delete_errors.push(format!(
                    "failed to delete `{}` (original `{}`): {err}",
                    m.trash_path.to_string_lossy(),
                    m.original_path.to_string_lossy()
                ));
                remaining_after_delete.push(m.to_journal_entry());
            }
        }
        let _ = dir_idx;
    }

    // Step 9: Compare `git status` of every enclosing worktree with the baseline from step 1.
    // A tracked file that is now missing stops all further deletion in that repository.
    for (repo_id, baseline_status) in baseline_repos {
        match git.status(&repo_id.worktree_root) {
            Ok(after_status) => {
                if after_status.modified_count > baseline_status.modified_count
                    || after_status.staged_count > baseline_status.staged_count
                    || after_status.conflicted_count > baseline_status.conflicted_count
                {
                    ctx.halted_repos.insert(repo_id.worktree_root.clone());
                    ctx.halted_repos.insert(repo_id.common_dir.clone());
                    let msg = format!(
                        "tracked file went missing or changed in `{}` after deleting `{}`; halting further deletions in this repository",
                        repo_id.worktree_root.to_string_lossy(),
                        item.path
                    );
                    delete_errors.push(msg.clone());
                    ctx.warnings.push(msg);
                }
            }
            Err(err) => {
                ctx.halted_repos.insert(repo_id.worktree_root.clone());
                ctx.halted_repos.insert(repo_id.common_dir.clone());
                let msg = format!(
                    "post-delete git status check failed in `{}`: {err}; halting further deletions in this repository",
                    repo_id.worktree_root.to_string_lossy()
                );
                delete_errors.push(msg.clone());
                ctx.warnings.push(msg);
            }
        }
    }

    // Step 10: Append final record (`DONE` or `FAILED`) and set receipt result.
    if delete_errors.is_empty() {
        let done_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Done,
            timestamp_utc: now_rfc3339_utc(),
            directories: deleting_entries,
            worktree_branch: None,
            worktree_git_dir: None,
            message: None,
        };
        journal
            .append(&done_rec)
            .map_err(ApplyFatalError::JournalWriteFailed)?;
        item.result = Some(PruneApplyResult::Removed);
    } else {
        let msg = delete_errors.join("; ");
        let failed_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Failed,
            timestamp_utc: now_rfc3339_utc(),
            directories: if remaining_after_delete.is_empty() {
                deleting_entries
            } else {
                remaining_after_delete
            },
            worktree_branch: None,
            worktree_git_dir: None,
            message: Some(msg.clone()),
        };
        journal
            .append(&failed_rec)
            .map_err(ApplyFatalError::JournalWriteFailed)?;
        push_reason(&mut item.reasons, PruneReason::CheckFailed, msg.clone());
        ctx.warnings.push(msg);
        item.result = Some(PruneApplyResult::Failed);
    }

    Ok(())
}

/// Applies one linked Git worktree item following all 8 steps of section 3.5.8.
#[allow(clippy::too_many_arguments)]
fn apply_worktree_item<F, H, G, L, J>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    journal: &mut J,
    item: &mut PruneItemDoc,
    ctx: &mut ApplyContext<'_, F::Dir>,
    #[cfg(any(test, feature = "test-hooks"))] hook: FaultHook<'_>,
) -> Result<(), ApplyFatalError>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector + BranchInspector,
    L: LiveRuns,
    J: Journal,
{
    let Some(dir_doc) = item.directories.first() else {
        item.decision = PruneDecision::Keep;
        push_reason(
            &mut item.reasons,
            PruneReason::CheckFailed,
            "worktree item has no directory metadata".to_owned(),
        );
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    };
    let expected_wt_id = FileId {
        device: dir_doc.device,
        inode: dir_doc.inode,
    };
    let wt_path = match decode_path_doc(&dir_doc.path, dir_doc.path_b64.as_deref()) {
        Ok(p) => p,
        Err(err) => {
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                format!("failed to decode worktree path: {err}"),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
    };

    // Step 1: Repeat every worktree rule, including full handle and working directory checks
    // (NO caller-ancestor exemption for worktrees, section 3.5.3).
    let mut reasons: Vec<PruneReasonEntry> = Vec::new();
    let wt_resolved = match fs.resolve(&wt_path) {
        Ok(r) => r,
        Err(err) => {
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                format!(
                    "failed to resolve worktree `{}`: {err}",
                    wt_path.to_string_lossy()
                ),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
    };

    let open_roots = ctx.open_roots;
    let root_idx = match find_root_for_deletion(&wt_resolved, open_roots, ctx.opts) {
        RootMatch::Strict(idx) => idx,
        RootMatch::EqualsRoot(_) => {
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::UnsafePath,
                format!(
                    "refusing to remove worktree `{}` because it is itself a requested scan root; pass its parent directory instead",
                    wt_resolved.path.to_string_lossy()
                ),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
        RootMatch::Outside => {
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::UnsafePath,
                "worktree lies outside the requested scan roots".to_owned(),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
    };
    let (matching_root, matching_root_dir) = &open_roots[root_idx];
    check_outer_worktree_indexes(
        fs,
        git,
        &wt_resolved.path,
        ctx.options.scan_options.current_uid,
        &mut reasons,
    );

    // Verify worktree can be opened from pinned root descriptor without symlinks and matches expected FileId.
    match open_parent_without_symlinks_from_root(
        fs,
        matching_root,
        matching_root_dir,
        &wt_resolved.path,
        ctx.opts,
    ) {
        Ok((parent_dir, wt_name)) => {
            let parent_dev = fs.identity(&parent_dir).ok().map(|id| id.device);
            match fs.lstat_at(&parent_dir, &wt_name) {
                Ok(st) => {
                    if st.kind != FileKind::Directory {
                        push_reason(
                            &mut reasons,
                            PruneReason::UnsafePath,
                            "worktree path is not a directory".to_owned(),
                        );
                    }
                    if st.id != expected_wt_id || st.mtime_ns != dir_doc.mtime_ns {
                        push_reason(
                            &mut reasons,
                            PruneReason::ChangedSincePlan,
                            "worktree directory identity or mtime changed since scan".to_owned(),
                        );
                    }
                    if let Some(pdev) = parent_dev {
                        if st.id.device != pdev {
                            push_reason(
                                &mut reasons,
                                PruneReason::MountBoundary,
                                "worktree is on a different filesystem from its parent".to_owned(),
                            );
                        }
                    }
                    if st.uid != ctx.options.scan_options.current_uid {
                        push_reason(
                            &mut reasons,
                            PruneReason::NotOwner,
                            format!(
                                "worktree is owned by uid {}, expected {}",
                                st.uid, ctx.options.scan_options.current_uid
                            ),
                        );
                    }
                }
                Err(err) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to stat worktree: {err}"),
                    );
                }
            }
        }
        Err(err) => {
            push_reason(
                &mut reasons,
                PruneReason::UnsafePath,
                format!("worktree cannot be reached without symlinks: {err}"),
            );
        }
    }

    match open_without_symlinks_from_root(
        fs,
        matching_root,
        matching_root_dir,
        &wt_resolved.path,
        ctx.opts,
    ) {
        Ok(wt_dir) => {
            match fs.mounts_beneath(&wt_dir) {
                Ok(mounts) if !mounts.is_empty() => {
                    push_reason(
                        &mut reasons,
                        PruneReason::MountBoundary,
                        format!(
                            "mount point `{}` inside worktree",
                            mounts[0].to_string_lossy()
                        ),
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to check mounts beneath worktree: {err}"),
                    );
                }
            }
            let mut seen = HashSet::new();
            let walk = walk_subtree_metrics(
                fs,
                &wt_dir,
                expected_wt_id.device,
                ctx.options.scan_options.current_uid,
                false,
                &mut seen,
            );
            if let Some(m) = walk.mount_boundary {
                push_reason(&mut reasons, PruneReason::MountBoundary, m);
            }
            if let Some(o) = walk.not_owner {
                push_reason(&mut reasons, PruneReason::NotOwner, o);
            }
            if let Some(g) = walk.nested_repo {
                push_reason(&mut reasons, PruneReason::NestedRepo, g);
            }
            if let Some(e) = walk.check_error {
                push_reason(&mut reasons, PruneReason::CheckFailed, e);
            }
        }
        Err(err) => {
            push_reason(
                &mut reasons,
                PruneReason::UnsafePath,
                format!("cannot open worktree without symlinks: {err}"),
            );
        }
    }

    // Keep protection.
    let wt_slice = std::slice::from_ref(&wt_resolved);
    check_keep_protection(wt_slice, ctx.keep_resolved, ctx.opts, &mut reasons);

    // Fresh Git identity check (section 3.5.6).
    let identity = match git.verify_identity(&wt_resolved.path) {
        Ok(id) => {
            if ctx.halted_repos.contains(&id.worktree_root)
                || ctx.halted_repos.contains(&id.common_dir)
            {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    "deletions in this repository were halted after a tracked file went missing"
                        .to_owned(),
                );
            }
            if !id.is_linked_worktree {
                push_reason(
                    &mut reasons,
                    PruneReason::MainWorktree,
                    "main worktree is never eligible for removal".to_owned(),
                );
            }
            if id.worktree_id != expected_wt_id {
                push_reason(
                    &mut reasons,
                    PruneReason::ChangedSincePlan,
                    "verified worktree identity does not match plan".to_owned(),
                );
            }
            Some(id)
        }
        Err(err) => {
            push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!("repository identity check failed: {err}"),
            );
            None
        }
    };

    // Check worktree list (not main, not bare, not locked) and collect registered worktrees for graph.
    let mut consumers = WorktreeConsumers::default();
    let mut wt_branch: Option<String> = None;
    if let Some(ref id) = identity {
        match git.worktrees(&id.worktree_root) {
            Ok(wts) => {
                consumers.include(id, &wts);
                let matched = wts.iter().find(|info| {
                    fs.resolve(&info.path).is_ok_and(|r| {
                        components_inside(&r, &wt_resolved, ctx.opts)
                            && components_inside(&wt_resolved, &r, ctx.opts)
                    })
                });
                match matched {
                    Some(info) => {
                        wt_branch = info.branch.clone();
                        if info.is_main || info.is_bare {
                            push_reason(
                                &mut reasons,
                                PruneReason::MainWorktree,
                                "main or bare worktree is never eligible for removal".to_owned(),
                            );
                        }
                        if info.is_locked {
                            push_reason(
                                &mut reasons,
                                PruneReason::WorktreeLocked,
                                "worktree is locked with `git worktree lock`".to_owned(),
                            );
                        }
                    }
                    None => {
                        push_reason(
                            &mut reasons,
                            PruneReason::CheckFailed,
                            "worktree is not listed by `git worktree list`".to_owned(),
                        );
                    }
                }
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!("failed to list worktrees: {err}"),
                );
            }
        }
    }

    // Fresh Git status, pushed check, and inner artifacts discovery.
    let mut step1_status: Option<StatusReport> = None;
    let mut inner_artifacts: Vec<PruneItemDoc> = Vec::new();

    if let Some(ref id) = identity {
        match git.status(&id.worktree_root) {
            Ok(st) => {
                if wt_branch.is_none() {
                    wt_branch = st.branch.clone();
                }
                check_worktree_status_clean(&st, &mut reasons);
                if st.is_unborn || st.head.is_none() {
                    push_reason(
                        &mut reasons,
                        PruneReason::UnbornHead,
                        "worktree has an unborn HEAD".to_owned(),
                    );
                } else {
                    match git.head_is_pushed(&id.worktree_root) {
                        Ok(true) => {}
                        Ok(false) => {
                            push_reason(
                                &mut reasons,
                                PruneReason::UnpushedCommits,
                                "HEAD is not reachable from any local remote-tracking ref"
                                    .to_owned(),
                            );
                        }
                        Err(err) => {
                            push_reason(
                                &mut reasons,
                                PruneReason::CheckFailed,
                                format!("failed to verify whether HEAD is pushed: {err}"),
                            );
                        }
                    }
                }

                // Discover all eligible artifacts inside this worktree (regardless of --kind/--min-size).
                match discover_worktree_inner_artifacts(
                    fs,
                    handles,
                    git,
                    live_runs,
                    &id.worktree_root,
                    &ctx.options.roots,
                    &st.ignored_paths,
                    &ctx.options.scan_options,
                ) {
                    Ok((eligible, uncovered)) => {
                        if !uncovered.is_empty() {
                            let shown: Vec<String> = uncovered
                                .iter()
                                .take(10)
                                .map(|p| p.to_string_lossy().into_owned())
                                .collect();
                            push_reason(
                                &mut reasons,
                                PruneReason::IgnoredFiles,
                                format!(
                                    "ignored files outside eligible artifacts: {}",
                                    shown.join(", ")
                                ),
                            );
                        }
                        inner_artifacts = eligible;
                    }
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            PruneReason::CheckFailed,
                            format!("failed to scan artifacts inside worktree: {err}"),
                        );
                    }
                }

                step1_status = Some(st);
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!("failed to inspect worktree status: {err}"),
                );
            }
        }
    }

    // Full handle & LiveRuns check (NO caller-ancestor exemption for worktrees!).
    check_handles_and_live_runs_fresh(
        fs,
        handles,
        live_runs,
        wt_slice,
        Some(&wt_resolved),
        true,
        &ctx.options.scan_options,
        ctx.opts,
        &mut reasons,
    );

    // Fresh external dependency check.
    check_external_dependencies_fresh(
        fs,
        git,
        ArtifactKind::Worktree,
        wt_slice,
        None,
        consumers,
        ctx,
        &mut reasons,
    );

    let readings = Activity::capture(
        fs,
        item.kind,
        &item.directories,
        Some(&wt_resolved.path),
        identity.iter().map(|id| id.git_dir.as_path()),
    );
    let activity = check_activity(readings, &mut reasons);
    activity.check_plan(
        ctx.options.scan_options.approved_activity.as_deref(),
        item,
        &mut reasons,
    );

    if !reasons.is_empty() {
        item.decision = PruneDecision::Keep;
        for r in reasons {
            push_reason(&mut item.reasons, r.code, r.message);
        }
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }

    let (Some(snap_identity), Some(snap_status)) = (identity, step1_status) else {
        item.decision = PruneDecision::Keep;
        push_reason(
            &mut item.reasons,
            PruneReason::CheckFailed,
            "missing verified worktree state".to_owned(),
        );
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    };

    // Step 2: Record HEAD, reflog tips, and per-worktree refs.
    let snap_head = snap_status.head.clone();
    let snap_reflog_tips: BTreeSet<String> = snap_status
        .reflog_tips
        .iter()
        .map(|oid| oid.0.clone())
        .collect();
    let snap_worktree_refs: BTreeSet<(String, String)> = snap_status
        .worktree_refs
        .iter()
        .map(|(k, v)| (k.clone(), v.0.clone()))
        .collect();

    // Step 3: Remove artifacts inside the worktree with section 3.5.7 (each with its own
    // journal entry and final record).
    let mut removed_inner_artifacts: Vec<String> = Vec::new();
    for mut inner in inner_artifacts {
        apply_artifact_item(
            fs,
            handles,
            git,
            live_runs,
            journal,
            &mut inner,
            ctx,
            #[cfg(any(test, feature = "test-hooks"))]
            hook,
        )?;
        match inner.result {
            Some(PruneApplyResult::Removed) => {
                removed_inner_artifacts.push(inner.path.clone());
            }
            other => {
                item.decision = PruneDecision::Keep;
                let note = format_removed_artifacts_suffix(&removed_inner_artifacts);
                push_reason(
                    &mut item.reasons,
                    PruneReason::CheckFailed,
                    format!(
                        "failed to remove inner artifact `{}` (result {:?}){note}",
                        inner.path, other
                    ),
                );
                item.result = Some(PruneApplyResult::Refused);
                return Ok(());
            }
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    if matches!(
        hook(ApplyFaultPoint::AfterWorktreeArtifactsRemoved {
            item_id: &item.id,
            worktree_root: &snap_identity.worktree_root,
        }),
        FaultAction::Crash
    ) {
        return Err(ApplyFatalError::InjectedCrash);
    }

    // Step 4: Run status and ignored-file checks again. Only tracked, unmodified files
    // and empty directories may remain.
    let mut step4_reasons: Vec<PruneReasonEntry> = Vec::new();
    match git.status(&snap_identity.worktree_root) {
        Ok(st) => {
            check_worktree_status_clean(&st, &mut step4_reasons);
            let remaining_ignored =
                find_non_empty_ignored_paths(fs, &snap_identity.worktree_root, &st.ignored_paths);
            if !remaining_ignored.is_empty() {
                let shown: Vec<String> = remaining_ignored
                    .iter()
                    .take(10)
                    .map(|p| p.to_string_lossy().into_owned())
                    .collect();
                push_reason(
                    &mut step4_reasons,
                    PruneReason::IgnoredFiles,
                    format!(
                        "ignored files remain after artifact removal: {}",
                        shown.join(", ")
                    ),
                );
            }
        }
        Err(err) => {
            push_reason(
                &mut step4_reasons,
                PruneReason::CheckFailed,
                format!("failed to recheck worktree status after artifact removal: {err}"),
            );
        }
    }

    if !step4_reasons.is_empty() {
        let note = format_removed_artifacts_suffix(&removed_inner_artifacts);
        item.decision = PruneDecision::Keep;
        for r in step4_reasons {
            push_reason(&mut item.reasons, r.code, format!("{}{note}", r.message));
        }
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }

    // Step 5a: Create rescue refs under `refs/runleash/rescue/<apply_id>/` from a fresh reading.
    let unprotected = match git.unprotected_tips(&snap_identity.worktree_root) {
        Ok(tips) => tips,
        Err(err) => {
            let note = format_removed_artifacts_suffix(&removed_inner_artifacts);
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                format!("failed to inspect unprotected worktree tips: {err}{note}"),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
    };

    let Some(repo) = item.repository.as_mut() else {
        item.decision = PruneDecision::Keep;
        push_reason(
            &mut item.reasons,
            PruneReason::CheckFailed,
            "missing repository metadata for rescue refs".to_owned(),
        );
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    };
    repo.rescue_refs.clear();
    for (idx, tip) in unprotected.iter().enumerate() {
        let ref_name = format!(
            "refs/runleash/rescue/{}/{}-{idx}",
            ctx.options.apply_id, item.id
        );
        if let Err(err) = git.create_rescue_ref(&snap_identity.worktree_root, &ref_name, tip) {
            let note = format_removed_artifacts_suffix(&removed_inner_artifacts);
            item.decision = PruneDecision::Keep;
            push_reason(
                &mut item.reasons,
                PruneReason::CheckFailed,
                format!("failed to create rescue ref `{ref_name}` for {tip}: {err}{note}"),
            );
            item.result = Some(PruneApplyResult::Refused);
            return Ok(());
        }
        repo.rescue_refs.push(ref_name);
    }

    // Step 5b: Re-verify repository identity, worktree (dev, ino), handles, HEAD,
    // reflog tips, per-worktree refs, lock state, and operations in progress against step 2.
    let mut step5_reasons: Vec<PruneReasonEntry> = Vec::new();
    // Removing inner artifacts may update the worktree directory itself, but it
    // must not change the index, HEAD or HEAD reflog.
    match activity.unchanged(fs) {
        Ok(true) => {}
        Ok(false) => push_reason(
            &mut step5_reasons,
            PruneReason::ChangedSincePlan,
            "worktree activity changed before removal".to_owned(),
        ),
        Err(err) => push_reason(
            &mut step5_reasons,
            PruneReason::CheckFailed,
            format!("failed to recheck worktree activity: {err}"),
        ),
    }
    match git.verify_identity(&snap_identity.worktree_root) {
        Ok(fresh_id) => {
            if fresh_id != snap_identity {
                push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "repository identity changed before worktree removal".to_owned(),
                );
            }
        }
        Err(err) => {
            push_reason(
                &mut step5_reasons,
                PruneReason::CheckFailed,
                format!("repository identity recheck failed: {err}"),
            );
        }
    }

    match open_without_symlinks_from_root(
        fs,
        matching_root,
        matching_root_dir,
        &snap_identity.worktree_root,
        ctx.opts,
    ) {
        Ok(wt_dir) => {
            match fs.identity(&wt_dir) {
                Ok(id) if id == snap_identity.worktree_id => {}
                Ok(_) => push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "worktree root device or inode changed before removal".to_owned(),
                ),
                Err(err) => push_reason(
                    &mut step5_reasons,
                    PruneReason::CheckFailed,
                    format!("failed to verify worktree identity: {err}"),
                ),
            }
            match fs.mounts_beneath(&wt_dir) {
                Ok(mounts) if !mounts.is_empty() => push_reason(
                    &mut step5_reasons,
                    PruneReason::MountBoundary,
                    format!(
                        "mount point `{}` appeared inside worktree",
                        mounts[0].to_string_lossy()
                    ),
                ),
                Ok(_) => {}
                Err(err) => push_reason(
                    &mut step5_reasons,
                    PruneReason::CheckFailed,
                    format!("failed to recheck mounts beneath worktree: {err}"),
                ),
            }
        }
        Err(err) => push_reason(
            &mut step5_reasons,
            PruneReason::UnsafePath,
            format!("worktree path cannot be reopened without symlinks: {err}"),
        ),
    }

    check_handles_and_live_runs_fresh(
        fs,
        handles,
        live_runs,
        wt_slice,
        Some(&wt_resolved),
        true,
        &ctx.options.scan_options,
        ctx.opts,
        &mut step5_reasons,
    );

    match git.worktrees(&snap_identity.worktree_root) {
        Ok(wts) => {
            let matched = wts.iter().find(|info| {
                fs.resolve(&info.path).is_ok_and(|r| {
                    components_inside(&r, &wt_resolved, ctx.opts)
                        && components_inside(&wt_resolved, &r, ctx.opts)
                })
            });
            match matched {
                Some(info) => {
                    if info.is_locked {
                        push_reason(
                            &mut step5_reasons,
                            PruneReason::WorktreeLocked,
                            "worktree became locked before removal".to_owned(),
                        );
                    }
                    if info.is_main || info.is_bare {
                        push_reason(
                            &mut step5_reasons,
                            PruneReason::MainWorktree,
                            "worktree is main or bare".to_owned(),
                        );
                    }
                }
                None => push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "worktree disappeared from `git worktree list`".to_owned(),
                ),
            }
        }
        Err(err) => push_reason(
            &mut step5_reasons,
            PruneReason::CheckFailed,
            format!("failed to recheck worktree list: {err}"),
        ),
    }

    match git.status(&snap_identity.worktree_root) {
        Ok(fresh_st) => {
            check_worktree_status_clean(&fresh_st, &mut step5_reasons);
            let remaining_ignored = find_non_empty_ignored_paths(
                fs,
                &snap_identity.worktree_root,
                &fresh_st.ignored_paths,
            );
            if !remaining_ignored.is_empty() {
                push_reason(
                    &mut step5_reasons,
                    PruneReason::IgnoredFiles,
                    "new ignored files appeared before worktree removal".to_owned(),
                );
            }
            if fresh_st.head != snap_head {
                push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "worktree HEAD changed during apply".to_owned(),
                );
            }
            let fresh_reflog: BTreeSet<String> =
                fresh_st.reflog_tips.iter().map(|o| o.0.clone()).collect();
            if fresh_reflog != snap_reflog_tips {
                push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "worktree HEAD reflog changed during apply".to_owned(),
                );
            }
            let fresh_wt_refs: BTreeSet<(String, String)> = fresh_st
                .worktree_refs
                .iter()
                .map(|(k, v)| (k.clone(), v.0.clone()))
                .collect();
            if fresh_wt_refs != snap_worktree_refs {
                push_reason(
                    &mut step5_reasons,
                    PruneReason::ChangedSincePlan,
                    "per-worktree refs changed during apply".to_owned(),
                );
            }
        }
        Err(err) => push_reason(
            &mut step5_reasons,
            PruneReason::CheckFailed,
            format!("failed to recheck worktree status: {err}"),
        ),
    }

    match git.head_is_pushed(&snap_identity.worktree_root) {
        Ok(true) => {}
        Ok(false) => push_reason(
            &mut step5_reasons,
            PruneReason::UnpushedCommits,
            "HEAD is no longer pushed".to_owned(),
        ),
        Err(err) => push_reason(
            &mut step5_reasons,
            PruneReason::CheckFailed,
            format!("failed to recheck pushed status: {err}"),
        ),
    }

    if !step5_reasons.is_empty() {
        let note = format_removed_artifacts_suffix(&removed_inner_artifacts);
        item.decision = PruneDecision::Keep;
        for r in step5_reasons {
            push_reason(&mut item.reasons, r.code, format!("{}{note}", r.message));
        }
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }

    // Step 6: Append `WORKTREE` to the journal and sync it.
    let wt_entry = JournalDirEntry {
        original_path: snap_identity.worktree_root.clone(),
        trash_path: None,
        id: snap_identity.worktree_id,
    };
    let wt_record = JournalRecord {
        apply_id: ctx.options.apply_id.clone(),
        item_id: item.id.clone(),
        kind: JournalRecordKind::Worktree,
        timestamp_utc: now_rfc3339_utc(),
        directories: vec![wt_entry.clone()],
        worktree_branch: wt_branch.clone(),
        worktree_git_dir: Some(snap_identity.git_dir.clone()),
        message: None,
    };
    journal
        .append(&wt_record)
        .map_err(ApplyFatalError::JournalWriteFailed)?;

    #[cfg(any(test, feature = "test-hooks"))]
    if matches!(
        hook(ApplyFaultPoint::AfterWorktreeRecord {
            item_id: &item.id,
            worktree_root: &snap_identity.worktree_root,
        }),
        FaultAction::Crash
    ) {
        return Err(ApplyFatalError::InjectedCrash);
    }

    // Step 7: Immediately before running `git worktree remove`, verify from the pinned
    // open root descriptor without following symlinks that the worktree is still a real
    // directory with the exact expected FileId, and verify that the live path string about
    // to be passed to `git worktree remove` still resolves to the exact pinned root and
    // worktree identity (invariant P2 / section 3.5.8).
    let pre_remove_check = match open_parent_without_symlinks_from_root(
        fs,
        matching_root,
        matching_root_dir,
        &snap_identity.worktree_root,
        ctx.opts,
    ) {
        Ok((parent_dir, wt_name)) => match fs.lstat_at(&parent_dir, &wt_name) {
            Ok(st) if st.kind == FileKind::Directory && st.id == snap_identity.worktree_id => {
                match fs.resolve(&snap_identity.worktree_root) {
                    Ok(live)
                        if live.path == snap_identity.worktree_root
                            && live.ids.first().copied() == Some(snap_identity.worktree_id)
                            && is_inside_for_deletion(&live, matching_root, ctx.opts) =>
                    {
                        Ok(())
                    }
                    Ok(live) => Err(GitError::IdentityCheckFailed(format!(
                        "refusing to remove worktree `{}`: live path `{}` no longer resolves to pinned root and worktree identity (possible directory swap)",
                        snap_identity.worktree_root.to_string_lossy(),
                        live.path.to_string_lossy()
                    ))),
                    Err(err) => Err(GitError::IdentityCheckFailed(format!(
                        "refusing to remove worktree `{}`: failed to resolve live path before removal: {err}",
                        snap_identity.worktree_root.to_string_lossy()
                    ))),
                }
            }
            Ok(st) if st.kind != FileKind::Directory => {
                Err(GitError::IdentityCheckFailed(format!(
                    "refusing to remove worktree `{}`: entry is no longer a directory (possible symlink swap)",
                    snap_identity.worktree_root.to_string_lossy()
                )))
            }
            Ok(st) => Err(GitError::IdentityCheckFailed(format!(
                "refusing to remove worktree `{}`: directory identity changed before removal (expected {:?}, found {:?})",
                snap_identity.worktree_root.to_string_lossy(),
                snap_identity.worktree_id,
                st.id
            ))),
            Err(err) => Err(GitError::Io(err)),
        },
        Err(err) => Err(GitError::IdentityCheckFailed(format!(
            "refusing to remove worktree `{}`: cannot reach parent without symlinks: {err}",
            snap_identity.worktree_root.to_string_lossy()
        ))),
    };

    // Run `git worktree remove` WITHOUT `--force` and WITHOUT timeout.
    let remove_res = match pre_remove_check {
        Ok(()) => git.remove_worktree(&snap_identity.worktree_root),
        Err(err) => Err(err),
    };

    #[cfg(any(test, feature = "test-hooks"))]
    if matches!(
        hook(ApplyFaultPoint::AfterWorktreeRemove {
            item_id: &item.id,
            worktree_root: &snap_identity.worktree_root,
        }),
        FaultAction::Crash
    ) {
        return Err(ApplyFatalError::InjectedCrash);
    }

    // Step 8: Confirm directory and admin entry are gone and branch still exists -> DONE;
    // otherwise FAILED.
    let dir_gone = match open_parent_without_symlinks_from_root(
        fs,
        matching_root,
        matching_root_dir,
        &snap_identity.worktree_root,
        ctx.opts,
    ) {
        Ok((parent_dir, name)) => matches!(
            fs.lstat_at(&parent_dir, &name),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    };
    let admin_gone = is_path_gone_safefs(fs, &snap_identity.git_dir);
    let branch_issue = branch_problem(
        git,
        Some(&snap_identity.common_dir),
        Some(snap_identity.common_dir_id),
        wt_branch.as_deref(),
    );

    if remove_res.is_ok() && dir_gone && admin_gone && branch_issue.is_none() {
        let done_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Done,
            timestamp_utc: now_rfc3339_utc(),
            directories: vec![wt_entry],
            worktree_branch: wt_branch,
            worktree_git_dir: Some(snap_identity.git_dir),
            message: None,
        };
        journal
            .append(&done_rec)
            .map_err(ApplyFatalError::JournalWriteFailed)?;
        item.result = Some(PruneApplyResult::Removed);
    } else {
        let mut probs = Vec::new();
        if let Err(err) = remove_res {
            probs.push(format!("git worktree remove failed: {err}"));
        }
        if !dir_gone {
            probs.push("worktree directory still exists".to_owned());
        }
        if !admin_gone {
            probs.push("worktree administrative entry still exists".to_owned());
        }
        if let Some(problem) = branch_issue {
            probs.push(problem);
        }
        let msg = format!(
            "worktree removal failed for `{}` ({}); inspect with `git -C {} worktree list`",
            snap_identity.worktree_root.to_string_lossy(),
            probs.join("; "),
            snap_identity.common_dir.to_string_lossy()
        );
        let failed_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Failed,
            timestamp_utc: now_rfc3339_utc(),
            directories: vec![wt_entry],
            worktree_branch: wt_branch,
            worktree_git_dir: Some(snap_identity.git_dir),
            message: Some(msg.clone()),
        };
        journal
            .append(&failed_rec)
            .map_err(ApplyFatalError::JournalWriteFailed)?;
        push_reason(&mut item.reasons, PruneReason::CheckFailed, msg.clone());
        ctx.warnings.push(msg);
        item.result = Some(PruneApplyResult::Failed);
    }

    Ok(())
}

struct VerifiedDirTarget {
    path: PathBuf,
    expected_id: FileId,
    expected_mtime_ns: i128,
    root_idx: usize,
}

struct ArtifactRecheckResult {
    reasons: Vec<PruneReasonEntry>,
    targets: Vec<VerifiedDirTarget>,
    owning_project: Option<ResolvedPath>,
    baseline_repos: Vec<(RepoIdentity, StatusReport)>,
    activity: Activity,
}

fn is_eloop(err: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        err.raw_os_error() == Some(40)
    }
    #[cfg(target_os = "macos")]
    {
        err.raw_os_error() == Some(62)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        false
    }
}

fn classify_open_error(err: &io::Error) -> PruneReason {
    if is_eloop(err)
        || matches!(
            err.kind(),
            io::ErrorKind::InvalidInput | io::ErrorKind::NotADirectory
        )
    {
        PruneReason::UnsafePath
    } else {
        PruneReason::CheckFailed
    }
}

/// Step 1 recheck for an artifact item: repeats every safety rule from section 3.5.3
/// (age uses the value from the initial scan so sibling deletions never cause false RECENT).
fn recheck_artifact_step1<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    item: &PruneItemDoc,
    ctx: &ApplyContext<'_, F::Dir>,
) -> ArtifactRecheckResult
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    let mut reasons = Vec::new();
    let mut targets = Vec::with_capacity(item.directories.len());
    let mut dir_resolved = Vec::with_capacity(item.directories.len());
    let mut member_paths = Vec::with_capacity(item.directories.len());
    let mut seen_inodes = HashSet::new();

    for d in &item.directories {
        let orig_path = match decode_path_doc(&d.path, d.path_b64.as_deref()) {
            Ok(p) => p,
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!("failed to decode directory path: {err}"),
                );
                continue;
            }
        };
        let expected_id = FileId {
            device: d.device,
            inode: d.inode,
        };
        let resolved = match fs.resolve(&orig_path) {
            Ok(r) => r,
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::ChangedSincePlan,
                    format!("cannot resolve `{}`: {err}", orig_path.to_string_lossy()),
                );
                continue;
            }
        };

        let root_idx = match find_root_for_deletion(&resolved, ctx.open_roots, ctx.opts) {
            RootMatch::Strict(idx) => idx,
            RootMatch::EqualsRoot(_) => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    format!(
                        "refusing to delete `{}` because it is itself a requested scan root; pass its parent directory instead",
                        resolved.path.to_string_lossy()
                    ),
                );
                continue;
            }
            RootMatch::Outside => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    format!(
                        "`{}` is no longer inside the requested scan roots",
                        orig_path.to_string_lossy()
                    ),
                );
                continue;
            }
        };
        let (matching_root, matching_root_dir) = &ctx.open_roots[root_idx];

        // Open parent from pinned root descriptor without symlinks and verify identity + ownership + same device.
        match open_parent_without_symlinks_from_root(
            fs,
            matching_root,
            matching_root_dir,
            &resolved.path,
            ctx.opts,
        ) {
            Ok((parent_dir, name)) => {
                let parent_dev = fs.identity(&parent_dir).ok().map(|id| id.device);
                match fs.lstat_at(&parent_dir, &name) {
                    Ok(st) => {
                        if st.kind != FileKind::Directory {
                            push_reason(
                                &mut reasons,
                                PruneReason::UnsafePath,
                                format!(
                                    "`{}` is no longer a directory",
                                    resolved.path.to_string_lossy()
                                ),
                            );
                        }
                        if st.id != expected_id || st.mtime_ns != d.mtime_ns {
                            push_reason(
                                &mut reasons,
                                PruneReason::ChangedSincePlan,
                                format!(
                                    "`{}` identity or mtime changed since plan",
                                    resolved.path.to_string_lossy()
                                ),
                            );
                        }
                        if let Some(pdev) = parent_dev {
                            if st.id.device != pdev {
                                push_reason(
                                    &mut reasons,
                                    PruneReason::MountBoundary,
                                    format!(
                                        "`{}` is on a different filesystem from its parent",
                                        resolved.path.to_string_lossy()
                                    ),
                                );
                            }
                        }
                        if st.uid != ctx.options.scan_options.current_uid {
                            push_reason(
                                &mut reasons,
                                PruneReason::NotOwner,
                                format!(
                                    "`{}` is owned by uid {}, expected {}",
                                    resolved.path.to_string_lossy(),
                                    st.uid,
                                    ctx.options.scan_options.current_uid
                                ),
                            );
                        }
                    }
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            PruneReason::ChangedSincePlan,
                            format!(
                                "failed to stat `{}`: {err}",
                                resolved.path.to_string_lossy()
                            ),
                        );
                    }
                }
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    format!(
                        "`{}` cannot be reached without symlinks below `{}`: {err}",
                        resolved.path.to_string_lossy(),
                        matching_root.path.to_string_lossy()
                    ),
                );
            }
        }

        // Open candidate directory from pinned root descriptor without symlinks; check mounts + subtree walk.
        match open_without_symlinks_from_root(
            fs,
            matching_root,
            matching_root_dir,
            &resolved.path,
            ctx.opts,
        ) {
            Ok(dir_handle) => {
                match fs.mounts_beneath(&dir_handle) {
                    Ok(mounts) if !mounts.is_empty() => {
                        push_reason(
                            &mut reasons,
                            PruneReason::MountBoundary,
                            format!(
                                "mount point `{}` inside candidate",
                                mounts[0].to_string_lossy()
                            ),
                        );
                    }
                    Ok(_) => {}
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            PruneReason::CheckFailed,
                            format!("failed to check mount table: {err}"),
                        );
                    }
                }
                let walk = walk_subtree_metrics(
                    fs,
                    &dir_handle,
                    expected_id.device,
                    ctx.options.scan_options.current_uid,
                    true,
                    &mut seen_inodes,
                );
                if let Some(m) = walk.mount_boundary {
                    push_reason(&mut reasons, PruneReason::MountBoundary, m);
                }
                if let Some(o) = walk.not_owner {
                    push_reason(&mut reasons, PruneReason::NotOwner, o);
                }
                if let Some(g) = walk.nested_repo {
                    push_reason(&mut reasons, PruneReason::NestedRepo, g);
                }
                if let Some(e) = walk.check_error {
                    push_reason(&mut reasons, PruneReason::CheckFailed, e);
                }
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    format!(
                        "`{}` cannot be opened without symlinks: {err}",
                        resolved.path.to_string_lossy()
                    ),
                );
            }
        }

        member_paths.push(resolved.path.clone());
        targets.push(VerifiedDirTarget {
            path: resolved.path.clone(),
            expected_id,
            expected_mtime_ns: d.mtime_ns,
            root_idx,
        });
        dir_resolved.push(resolved);
    }

    // Signature recheck on the primary directory (fail closed on open error, using pinned parent descriptor).
    let mut owning_project_path: Option<PathBuf> = None;
    if let Some(first) = targets.first() {
        let (root, root_dir) = &ctx.open_roots[first.root_idx];
        match open_parent_without_symlinks_from_root(fs, root, root_dir, &first.path, ctx.opts) {
            Ok((primary_parent_dir, primary_name)) => {
                match fs.open_dir_beneath(&primary_parent_dir, Path::new(&primary_name)) {
                    Ok(primary_dir) => {
                        owning_project_path = recheck_artifact_signature(
                            fs,
                            item.kind,
                            &first.path,
                            &primary_parent_dir,
                            &primary_dir,
                            &member_paths,
                            &mut reasons,
                        );
                    }
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            classify_open_error(&err),
                            format!(
                                "failed to open `{}` without symlinks for signature recheck: {err}",
                                first.path.to_string_lossy()
                            ),
                        );
                    }
                }
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    classify_open_error(&err),
                    format!(
                        "failed to open parent of `{}` without symlinks for signature recheck: {err}",
                        first.path.to_string_lossy()
                    ),
                );
            }
        }
    }

    // `--keep` recheck.
    check_keep_protection(&dir_resolved, ctx.keep_resolved, ctx.opts, &mut reasons);

    // Enclosing Git repository identity, tracked files check, and baseline status for step 9
    // across every enclosing repository (fail closed on any check failure, invariant P4).
    let mut baseline_repos: Vec<(RepoIdentity, StatusReport)> = Vec::new();
    let mut seen_baseline_roots: HashSet<PathBuf> = HashSet::new();
    let mut consumers = WorktreeConsumers::default();
    let mut enclosing_wt_resolved: Option<ResolvedPath> = None;

    for (d, identity) in checked_repositories(
        fs,
        &dir_resolved,
        ctx.options.scan_options.current_uid,
        |root| git.verify_identity(root).map_err(|err| err.to_string()),
        &mut reasons,
    ) {
        let root = &identity.worktree_root;
        check_tracked_files(git, root, &d.path, &mut reasons);
        if !seen_baseline_roots.insert(root.clone()) {
            continue;
        }
        match git.worktrees(root) {
            Ok(wts) => consumers.include(&identity, &wts),
            Err(err) => push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!(
                    "failed to list worktrees for repository {}: {err}",
                    root.display()
                ),
            ),
        }
        match fs.resolve(root) {
            Ok(wt) => {
                if enclosing_wt_resolved
                    .as_ref()
                    .is_none_or(|prev| is_inside_for_protection(prev, &wt, ctx.opts))
                {
                    enclosing_wt_resolved = Some(wt);
                }
            }
            Err(err) => push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!(
                    "failed to resolve enclosing repository {}: {err}",
                    root.display()
                ),
            ),
        }
        match git.status(root) {
            Ok(st) => baseline_repos.push((identity, st)),
            Err(err) => push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!("failed to read baseline git status: {err}"),
            ),
        }
    }

    let base_owner = match owning_project_path.as_deref() {
        Some(p) => match fs.resolve(p) {
            Ok(r) => Some(r),
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!(
                        "failed to resolve owning project `{}`: {err}",
                        p.to_string_lossy()
                    ),
                );
                None
            }
        },
        None => None,
    };
    let owning_project_resolved = match (&base_owner, &enclosing_wt_resolved) {
        (Some(base), Some(wt)) if is_inside_for_protection(base, wt, ctx.opts) => Some(wt.clone()),
        (Some(base), _) => Some(base.clone()),
        (None, Some(wt)) => Some(wt.clone()),
        (None, None) => None,
    };

    // Fresh open handles & LiveRuns check.
    check_handles_and_live_runs_fresh(
        fs,
        handles,
        live_runs,
        &dir_resolved,
        owning_project_resolved.as_ref(),
        false,
        &ctx.options.scan_options,
        ctx.opts,
        &mut reasons,
    );

    // Fresh external dependency check.
    check_external_dependencies_fresh(
        fs,
        git,
        item.kind,
        &dir_resolved,
        base_owner.as_ref(),
        consumers,
        ctx,
        &mut reasons,
    );

    let readings = Activity::capture(
        fs,
        item.kind,
        &item.directories,
        owning_project_path.as_deref(),
        baseline_repos.iter().map(|(id, _)| id.git_dir.as_path()),
    );
    let activity = check_activity(readings, &mut reasons);
    activity.check_plan(
        ctx.options.scan_options.approved_activity.as_deref(),
        item,
        &mut reasons,
    );
    ArtifactRecheckResult {
        reasons,
        targets,
        owning_project: owning_project_resolved,
        baseline_repos,
        activity,
    }
}

#[allow(clippy::too_many_arguments)]
fn check_external_dependencies_fresh<F: SafeFs, G: GitInspector>(
    fs: &F,
    git: &G,
    kind: ArtifactKind,
    dir_resolved: &[ResolvedPath],
    own_project: Option<&ResolvedPath>,
    consumers: WorktreeConsumers,
    ctx: &ApplyContext<'_, F::Dir>,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    let options = &ctx.options.scan_options;
    match consumers.recheck(
        fs,
        git,
        ctx.open_roots,
        options.current_uid,
        &options.consumer_roots,
    ) {
        Ok(resolved) => {
            for dep in resolved.external_dependents(kind, dir_resolved, own_project, ctx.opts) {
                push_reason(reasons, PruneReason::ExternalDependency, dep);
            }
        }
        Err(err) => {
            push_reason(
                reasons,
                PruneReason::CheckFailed,
                format!("failed to rebuild dependency graph: {err}"),
            );
        }
    }
}

/// Refuses an artifact item before writing `RENAMING` for the current directory; if earlier
/// sibling directories of the item were already moved, restores them and writes a final record.
fn abort_or_restore_artifact<F: SafeFs, J: Journal>(
    fs: &F,
    journal: &mut J,
    item: &mut PruneItemDoc,
    ctx: &mut ApplyContext<'_, F::Dir>,
    moved: Vec<MovedDir<'_, F::Dir>>,
    reason_code: PruneReason,
    message: String,
) -> Result<(), ApplyFatalError> {
    if moved.is_empty() {
        item.decision = PruneDecision::Keep;
        push_reason(&mut item.reasons, reason_code, message);
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }
    restore_and_close_artifact(fs, journal, item, ctx, moved, reason_code, message, false)
}

/// Called after `RENAMING` has been written for the current directory, when `rename_exclusive`
/// failed for it: if no prior directory moved, writes `ABORTED`; otherwise restores prior dirs.
fn abort_or_restore_after_journal_started<F: SafeFs, J: Journal>(
    fs: &F,
    journal: &mut J,
    item: &mut PruneItemDoc,
    ctx: &mut ApplyContext<'_, F::Dir>,
    moved: Vec<MovedDir<'_, F::Dir>>,
    reason_code: PruneReason,
    message: String,
) -> Result<(), ApplyFatalError> {
    if moved.is_empty() {
        let aborted_rec = JournalRecord {
            apply_id: ctx.options.apply_id.clone(),
            item_id: item.id.clone(),
            kind: JournalRecordKind::Aborted,
            timestamp_utc: now_rfc3339_utc(),
            directories: Vec::new(),
            worktree_branch: None,
            worktree_git_dir: None,
            message: Some(message.clone()),
        };
        journal
            .append(&aborted_rec)
            .map_err(ApplyFatalError::JournalWriteFailed)?;
        item.decision = PruneDecision::Keep;
        push_reason(&mut item.reasons, reason_code, message);
        item.result = Some(PruneApplyResult::Refused);
        return Ok(());
    }
    restore_and_close_artifact(fs, journal, item, ctx, moved, reason_code, message, false)
}

/// Restores all directories in `moved` using `rename_exclusive` (never overwriting a
/// recreated original path) and writes the closing final record (`RESTORED` or
/// `RESTORE_BLOCKED`, or `FAILED` if `force_failed`).
#[allow(clippy::too_many_arguments)]
fn restore_and_close_artifact<F: SafeFs, J: Journal>(
    fs: &F,
    journal: &mut J,
    item: &mut PruneItemDoc,
    ctx: &mut ApplyContext<'_, F::Dir>,
    moved: Vec<MovedDir<'_, F::Dir>>,
    reason_code: PruneReason,
    reason_message: String,
    force_failed: bool,
) -> Result<(), ApplyFatalError> {
    let all_entries: Vec<JournalDirEntry> = moved.iter().map(MovedDir::to_journal_entry).collect();
    let (remaining, restore_notes) = restore_moved_dirs(fs, &moved);

    let (final_kind, apply_result, full_msg) = if force_failed {
        let mut msg = reason_message.clone();
        if !restore_notes.is_empty() {
            msg.push_str("; ");
            msg.push_str(&restore_notes.join("; "));
        }
        ctx.warnings.push(msg.clone());
        (JournalRecordKind::Failed, PruneApplyResult::Failed, msg)
    } else if remaining.is_empty() {
        (
            JournalRecordKind::Restored,
            PruneApplyResult::Restored,
            reason_message.clone(),
        )
    } else {
        let msg = format!("{reason_message}; {}", restore_notes.join("; "));
        ctx.warnings.push(msg.clone());
        (
            JournalRecordKind::RestoreBlocked,
            PruneApplyResult::Failed,
            msg,
        )
    };

    let final_rec = JournalRecord {
        apply_id: ctx.options.apply_id.clone(),
        item_id: item.id.clone(),
        kind: final_kind,
        timestamp_utc: now_rfc3339_utc(),
        directories: if remaining.is_empty() {
            all_entries
        } else {
            remaining
        },
        worktree_branch: None,
        worktree_git_dir: None,
        message: Some(full_msg.clone()),
    };
    journal
        .append(&final_rec)
        .map_err(ApplyFatalError::JournalWriteFailed)?;

    item.decision = PruneDecision::Keep;
    push_reason(&mut item.reasons, reason_code, full_msg);
    item.result = Some(apply_result);
    Ok(())
}

/// Attempts to restore each directory in `moved` via `rename_exclusive`.
/// Returns `(unrestored_entries, diagnostic_notes)`. Never overwrites an existing original path.
fn restore_moved_dirs<F: SafeFs>(
    fs: &F,
    moved: &[MovedDir<'_, F::Dir>],
) -> (Vec<JournalDirEntry>, Vec<String>) {
    let mut remaining = Vec::new();
    let mut notes = Vec::new();
    for m in moved.iter().rev() {
        // Verify trash entry still matches expected identity before renaming back.
        match fs.lstat_at(&m.parent_dir, &m.trash_name) {
            Ok(st) if st.kind == FileKind::Directory && st.id == m.id => {
                match fs.rename_exclusive(&m.parent_dir, &m.trash_name, &m.orig_name) {
                    Ok(()) => {
                        let _ = fs.sync_dir(&m.parent_dir);
                    }
                    Err(err) => {
                        remaining.push(m.to_journal_entry());
                        notes.push(format!(
                            "could not restore `{}` from `{}` (both paths kept): {err}",
                            m.original_path.to_string_lossy(),
                            m.trash_path.to_string_lossy()
                        ));
                    }
                }
            }
            Ok(st) => {
                remaining.push(m.to_journal_entry());
                notes.push(format!(
                    "trash `{}` identity changed before restore (expected {:?}, found {:?}); kept both",
                    m.trash_path.to_string_lossy(),
                    m.id,
                    st.id
                ));
            }
            Err(err) => {
                remaining.push(m.to_journal_entry());
                notes.push(format!(
                    "trash `{}` missing or unreadable before restore: {err}",
                    m.trash_path.to_string_lossy()
                ));
            }
        }
    }
    (remaining, notes)
}

/// Calls `SafeFs::remove_tree`, retrying once on `DirectoryNotEmpty` (section 5.7).
fn remove_tree_with_single_retry<F: SafeFs>(
    fs: &F,
    parent: &F::Dir,
    name: &OsStr,
    expected: FileId,
) -> io::Result<()> {
    match fs.remove_tree(parent, name, expected) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {
            fs.remove_tree(parent, name, expected)
        }
        Err(err) => Err(err),
    }
}

fn check_worktree_status_clean(status: &StatusReport, reasons: &mut Vec<PruneReasonEntry>) {
    if let Some(op) = &status.operation_in_progress {
        push_reason(
            reasons,
            PruneReason::OperationInProgress,
            format!("Git `{op}` operation is in progress"),
        );
    }
    if status.staged_count > 0
        || status.modified_count > 0
        || status.conflicted_count > 0
        || status.untracked_count > 0
    {
        push_reason(
            reasons,
            PruneReason::Dirty,
            "worktree has uncommitted or untracked changes".to_owned(),
        );
    }
    if !status.assume_unchanged_paths.is_empty() || !status.skip_worktree_present_paths.is_empty() {
        push_reason(
            reasons,
            PruneReason::HiddenChanges,
            "index contains hidden change flags".to_owned(),
        );
    }
    if !status.initialized_submodules.is_empty() {
        push_reason(
            reasons,
            PruneReason::Submodules,
            "worktree has initialized submodules".to_owned(),
        );
    }
}

fn format_removed_artifacts_suffix(removed: &[String]) -> String {
    if removed.is_empty() {
        String::new()
    } else {
        format!(" (already removed artifacts: {})", removed.join(", "))
    }
}

fn resolve_validated_roots<F: SafeFs>(
    fs: &F,
    roots: &[PathBuf],
    home_dir: Option<&Path>,
) -> Result<Vec<(ResolvedPath, F::Dir)>, ApplyFatalError> {
    let mut out = Vec::with_capacity(roots.len());
    let mut seen = HashSet::new();
    for r in roots {
        let resolved = validate_scan_root(fs, r, home_dir).map_err(ApplyFatalError::InvalidRoot)?;
        let dir = fs.open_root(&resolved.path).map_err(ApplyFatalError::Io)?;
        let id = fs.identity(&dir).map_err(ApplyFatalError::Io)?;
        if resolved.ids.first().copied() != Some(id) {
            return Err(ApplyFatalError::InvalidRoot(format!(
                "scan root `{}` changed identity while opening",
                resolved.path.to_string_lossy()
            )));
        }
        if seen.insert(id) {
            out.push((resolved, dir));
        }
    }
    Ok(out)
}

fn resolve_keep_paths<F: SafeFs>(
    fs: &F,
    keep: &[PathBuf],
) -> Result<Vec<ResolvedPath>, ApplyFatalError> {
    let mut out = Vec::with_capacity(keep.len());
    for p in keep {
        let resolved = fs.resolve(p).map_err(|err| {
            ApplyFatalError::InvalidRoot(format!(
                "failed to resolve configured keep path `{}`: {err}",
                p.to_string_lossy()
            ))
        })?;
        if resolved.ids.len() != resolved.path.components().count() {
            return Err(ApplyFatalError::InvalidRoot(format!(
                "configured keep path `{}` does not exist",
                p.to_string_lossy()
            )));
        }
        out.push(resolved);
    }
    Ok(out)
}

fn find_root_index_for_path<F: SafeFs>(
    fs: &F,
    path: &Path,
    open_roots: &[(ResolvedPath, F::Dir)],
    opts: PathMatchOptions,
) -> Option<usize> {
    let resolved = fs.resolve(path).ok()?;
    match find_root_for_deletion(&resolved, open_roots, opts) {
        RootMatch::Strict(idx) => Some(idx),
        RootMatch::EqualsRoot(_) | RootMatch::Outside => None,
    }
}

fn format_recovery_command<D>(
    current_roots: &[(ResolvedPath, D)],
    dirs: &[JournalDirEntry],
    opts: PathMatchOptions,
) -> String {
    let mut roots_needed: Vec<PathBuf> =
        current_roots.iter().map(|(r, _)| r.path.clone()).collect();
    for d in dirs {
        let covered = roots_needed
            .iter()
            .any(|r| runleash_core::paths::path_components_inside(&d.original_path, r, opts));
        if !covered {
            let needed = d
                .original_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| d.original_path.clone());
            if !roots_needed.contains(&needed) {
                roots_needed.push(needed);
            }
        }
    }
    let quoted: Vec<String> = roots_needed.iter().map(|p| shell_display_arg(p)).collect();
    format!("runleash prune --apply {}", quoted.join(" "))
}

fn shell_display_arg(path: &Path) -> String {
    let s = path.to_string_lossy();
    if s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        s.into_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Validates that `trash_path` is an immediate sibling of `original_path` whose file name
/// begins with `.runleash-trash-`.
fn validate_trash_sibling(original_path: &Path, trash_path: &Path) -> Option<OsString> {
    if original_path.parent() != trash_path.parent() {
        return None;
    }
    let name = trash_path.file_name()?;
    let name_str = name.to_str()?;
    if !name_str.starts_with(TRASH_DIR_PREFIX) {
        return None;
    }
    Some(name.to_os_string())
}

/// Checks via `SafeFs` whether `path` no longer exists (returning `true` on `NotFound`
/// of the entry or its parent).
fn is_path_gone_safefs<F: SafeFs>(fs: &F, path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let Some(name) = path.file_name() else {
        return false;
    };
    match fs.open_root(parent) {
        Ok(parent_dir) => matches!(
            fs.lstat_at(&parent_dir, name),
            Err(err) if err.kind() == io::ErrorKind::NotFound
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use core::ops::ControlFlow;
    use std::cell::RefCell;
    use std::ffi::OsStr;
    use std::rc::Rc;
    use std::sync::Mutex;

    use runleash_core::traits::{
        EntryStat, GitError, HandleKind, HandleReport, HandleUse, ObjectId, ProcId, ProcInfo,
        ReadError, WorktreeInfo,
    };
    use runleash_testkit::fs::{FakeDir, FakeJournal, FakeSafeFs};
    use runleash_testkit::git::{FakeGitError, FakeGitInspector};
    use runleash_testkit::handles::FakeHandleProbe;

    use super::*;
    use crate::plan::intersect_with_plan_for_apply;
    use crate::scan::{ScanOptions, scan_roots_with_options};

    #[derive(Default)]
    struct EmptyLiveRuns;

    impl LiveRuns for EmptyLiveRuns {
        fn working_directories(&self) -> io::Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }
    }

    /// Wrapper around `FakeSafeFs` allowing selective injection of `rename_exclusive`
    /// and `remove_tree` errors in unit tests.
    struct FaultySafeFs {
        inner: Rc<FakeSafeFs>,
        fail_rename_with: Mutex<Option<io::ErrorKind>>,
        fail_remove_with: Mutex<Option<io::ErrorKind>>,
    }

    impl FaultySafeFs {
        fn new(inner: Rc<FakeSafeFs>) -> Self {
            Self {
                inner,
                fail_rename_with: Mutex::new(None),
                fail_remove_with: Mutex::new(None),
            }
        }
    }

    impl SafeFs for FaultySafeFs {
        type Dir = FakeDir;

        fn open_root(&self, path: &Path) -> io::Result<Self::Dir> {
            self.inner.open_root(path)
        }
        fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir> {
            self.inner.open_dir_beneath(root, relative)
        }
        fn identity(&self, dir: &Self::Dir) -> io::Result<FileId> {
            self.inner.identity(dir)
        }
        fn read_dir(
            &self,
            dir: &Self::Dir,
            visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
        ) -> io::Result<()> {
            self.inner.read_dir(dir, visit)
        }
        fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat> {
            self.inner.lstat_at(dir, name)
        }
        fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf> {
            self.inner.read_link_at(dir, name)
        }
        fn read_regular_file_capped(
            &self,
            dir: &Self::Dir,
            name: &OsStr,
            max_bytes: usize,
        ) -> Result<Vec<u8>, ReadError> {
            self.inner.read_regular_file_capped(dir, name, max_bytes)
        }
        fn resolve(&self, path: &Path) -> io::Result<ResolvedPath> {
            self.inner.resolve(path)
        }
        fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
            self.inner.mounts_beneath(dir)
        }
        fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()> {
            self.inner.sync_dir(dir)
        }
        fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
            if let Some(kind) = *self.fail_rename_with.lock().unwrap() {
                return Err(io::Error::new(kind, "injected rename failure"));
            }
            self.inner.rename_exclusive(parent, from, to)
        }
        fn remove_tree(
            &self,
            parent: &Self::Dir,
            name: &OsStr,
            expected: FileId,
        ) -> io::Result<()> {
            if let Some(kind) = *self.fail_remove_with.lock().unwrap() {
                return Err(io::Error::new(kind, "injected remove_tree failure"));
            }
            self.inner.remove_tree(parent, name, expected)
        }
    }

    /// Dynamic `HandleProbe` whose active handles can be mutated from a fault hook.
    #[derive(Clone, Default)]
    struct DynamicHandleProbe {
        report: Rc<RefCell<HandleReport>>,
    }

    impl HandleProbe for DynamicHandleProbe {
        fn users_of(&self, _roots: &[PathBuf]) -> io::Result<HandleReport> {
            Ok(self.report.borrow().clone())
        }
    }

    /// Dynamic `GitInspector` wrapping `FakeGitInspector` inside `Rc<RefCell<_>>` so fault
    /// hooks can mutate HEAD/status mid-apply and `remove_worktree` can remove paths in `FakeSafeFs`.
    struct DynamicGit {
        inner: Rc<RefCell<FakeGitInspector>>,
        fs: Rc<FakeSafeFs>,
        actually_remove_in_fs: bool,
        fail_second_ref: bool,
    }

    impl BranchInspector for FakeGitInspector {
        fn branch_exists(
            &self,
            common: &Path,
            _expected_id: Option<FileId>,
            branch: &str,
        ) -> Result<bool, GitError> {
            Ok(self.status(common)?.branch.as_deref() == Some(branch))
        }
    }

    impl BranchInspector for DynamicGit {
        fn branch_exists(
            &self,
            common: &Path,
            expected_id: Option<FileId>,
            branch: &str,
        ) -> Result<bool, GitError> {
            self.inner
                .borrow()
                .branch_exists(common, expected_id, branch)
        }
    }

    impl GitInspector for DynamicGit {
        fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError> {
            self.inner.borrow().verify_identity(worktree)
        }
        fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError> {
            self.inner.borrow().worktrees(repo)
        }
        fn status(&self, worktree: &Path) -> Result<StatusReport, GitError> {
            self.inner.borrow().status(worktree)
        }
        fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError> {
            self.inner.borrow().tracks_files_in(worktree, dir)
        }
        fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError> {
            self.inner.borrow().head_is_pushed(worktree)
        }
        fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError> {
            self.inner.borrow().unprotected_tips(worktree)
        }
        fn create_rescue_ref(
            &self,
            repo: &Path,
            name: &str,
            tip: &ObjectId,
        ) -> Result<(), GitError> {
            if self.fail_second_ref && name.ends_with("-1") {
                return Err(GitError::Io(io::Error::other("cannot lock second ref")));
            }
            self.inner.borrow().create_rescue_ref(repo, name, tip)
        }
        fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError> {
            let id = self.inner.borrow().verify_identity(worktree)?;
            self.inner.borrow().remove_worktree(worktree)?;
            if self.actually_remove_in_fs {
                if let (Some(p), Some(n)) =
                    (id.worktree_root.parent(), id.worktree_root.file_name())
                {
                    let pdir = self.fs.open_root(p).map_err(GitError::Io)?;
                    self.fs
                        .remove_tree(&pdir, n, id.worktree_id)
                        .map_err(GitError::Io)?;
                }
                if let (Some(p), Some(n)) = (id.git_dir.parent(), id.git_dir.file_name()) {
                    let pdir = self.fs.open_root(p).map_err(GitError::Io)?;
                    self.fs
                        .remove_tree(&pdir, n, id.git_dir_id)
                        .map_err(GitError::Io)?;
                }
            }
            Ok(())
        }
    }

    /// Journal wrapper that fails on the first record whose kind matches `fail_on`.
    struct FailingJournal {
        inner: FakeJournal,
        fail_on: Option<JournalRecordKind>,
    }

    impl Journal for FailingJournal {
        fn append(&mut self, record: &JournalRecord) -> io::Result<()> {
            if self.fail_on == Some(record.kind) {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "injected journal write error",
                ));
            }
            self.inner.append(record)
        }
        fn unfinished(&self) -> io::Result<Vec<JournalRecord>> {
            self.inner.unfinished()
        }
    }

    fn base_scan_opts() -> ScanOptions {
        ScanOptions {
            kinds: crate::scan::DEFAULT_ARTIFACT_KINDS.to_vec(),
            older_than: std::time::Duration::ZERO,
            min_size_bytes: 0,
            current_uid: 1000,
            now_utc_ns: 1_000_000_000_000,
            ..ScanOptions::default()
        }
    }

    fn make_venv(fs: &FakeSafeFs, proj: &str) -> FileId {
        let proj_path = Path::new(proj);
        if fs.open_root(proj_path).is_err() {
            fs.add_dir(proj_path, 1, 1000, 100);
        }
        let venv = proj_path.join(".venv");
        let venv_id = fs.add_dir(&venv, 1, 1000, 100);
        fs.add_dir(&venv.join("bin"), 1, 1000, 100);
        fs.add_file(
            &venv.join("pyvenv.cfg"),
            1,
            1000,
            100,
            b"home = /usr/bin\nversion_info = 3.12.3\n".to_vec(),
        );
        fs.add_file(
            &venv.join("bin/python"),
            1,
            1000,
            100,
            b"#!/bin/sh\n".to_vec(),
        );
        venv_id
    }

    fn make_workspace_nm(fs: &FakeSafeFs, ws: &str) -> (FileId, FileId) {
        let ws_p = Path::new(ws);
        fs.add_dir(ws_p, 1, 1000, 100);
        fs.add_file(
            &ws_p.join("package.json"),
            1,
            1000,
            100,
            br#"{"name":"mono","workspaces":["packages/*"]}"#.to_vec(),
        );
        fs.add_file(
            &ws_p.join("package-lock.json"),
            1,
            1000,
            100,
            b"{}".to_vec(),
        );
        let nm_root = fs.add_dir(&ws_p.join("node_modules"), 1, 1000, 100);
        fs.add_file(&ws_p.join("node_modules/a.js"), 1, 1000, 100, b"1".to_vec());
        fs.add_dir(&ws_p.join("packages"), 1, 1000, 100);
        fs.add_dir(&ws_p.join("packages/pkg-a"), 1, 1000, 100);
        fs.add_file(
            &ws_p.join("packages/pkg-a/package.json"),
            1,
            1000,
            100,
            br#"{"name":"pkg-a"}"#.to_vec(),
        );
        let nm_pkg = fs.add_dir(&ws_p.join("packages/pkg-a/node_modules"), 1, 1000, 100);
        fs.add_file(
            &ws_p.join("packages/pkg-a/node_modules/b.js"),
            1,
            1000,
            100,
            b"2".to_vec(),
        );
        (nm_root, nm_pkg)
    }

    fn recover_for_test(fs: &FakeSafeFs, journal: &mut FakeJournal, root: &str) -> RecoveryReport {
        recover_unfinished(
            fs,
            &FakeGitInspector::new(),
            journal,
            &[PathBuf::from(root)],
            None,
            1000,
        )
        .unwrap()
    }

    fn count_final_records(
        journal: &FakeJournal,
        apply_id: &str,
        item_id: &str,
    ) -> Vec<JournalRecordKind> {
        journal
            .records
            .iter()
            .filter(|r| r.apply_id == apply_id && r.item_id == item_id && r.kind.is_final())
            .map(|r| r.kind)
            .collect()
    }

    #[test]
    fn recovery_table_every_row_produces_one_final_record_and_second_apply_is_noop() {
        // Row 1: RENAMING, not moved -> ABORTED.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/p1");
            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a1".to_owned(),
                    item_id: "i1".to_owned(),
                    kind: JournalRecordKind::Renaming,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p1/.venv"),
                        trash_path: Some(PathBuf::from("/code/p1/.runleash-trash-a1-i1-0")),
                        id: venv_id,
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(!r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a1", "i1"),
                vec![JournalRecordKind::Aborted]
            );
            assert!(fs.open_root(Path::new("/code/p1/.venv")).is_ok());

            let r2 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r2.recovered.is_empty());
            assert_eq!(
                count_final_records(&journal, "a1", "i1"),
                vec![JournalRecordKind::Aborted]
            );
        }

        // Row 2: RENAMING, moved + original free -> RESTORED.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/p2");
            let parent = fs.open_root(Path::new("/code/p2")).unwrap();
            fs.rename_exclusive(
                &parent,
                OsStr::new(".venv"),
                OsStr::new(".runleash-trash-a2-i2-0"),
            )
            .unwrap();

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a2".to_owned(),
                    item_id: "i2".to_owned(),
                    kind: JournalRecordKind::Renaming,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p2/.venv"),
                        trash_path: Some(PathBuf::from("/code/p2/.runleash-trash-a2-i2-0")),
                        id: venv_id,
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(!r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a2", "i2"),
                vec![JournalRecordKind::Restored]
            );
            assert_eq!(
                fs.lstat_at(&parent, OsStr::new(".venv")).unwrap().id,
                venv_id
            );
            assert!(
                fs.lstat_at(&parent, OsStr::new(".runleash-trash-a2-i2-0"))
                    .is_err()
            );

            let r2 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r2.recovered.is_empty());
        }

        // Row 3: RENAMING, moved + original recreated -> keep BOTH, RESTORE_BLOCKED.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/p3");
            let parent = fs.open_root(Path::new("/code/p3")).unwrap();
            fs.rename_exclusive(
                &parent,
                OsStr::new(".venv"),
                OsStr::new(".runleash-trash-a3-i3-0"),
            )
            .unwrap();
            let recreated_id = make_venv(&fs, "/code/p3");

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a3".to_owned(),
                    item_id: "i3".to_owned(),
                    kind: JournalRecordKind::Renaming,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p3/.venv"),
                        trash_path: Some(PathBuf::from("/code/p3/.runleash-trash-a3-i3-0")),
                        id: venv_id,
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a3", "i3"),
                vec![JournalRecordKind::RestoreBlocked]
            );
            // The replacement is a complete, eligible venv. Recovery must also
            // protect it from the fresh scan in this same invocation.
            let opts = ScanOptions {
                recovery_keep: r1.protected_paths,
                ..base_scan_opts()
            };
            let scan = scan_roots_with_options(
                &fs,
                &FakeHandleProbe::default(),
                &FakeGitInspector::new(),
                &EmptyLiveRuns,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(scan.totals.remove_count, 0);
            assert!(
                scan.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::Kept)
            );
            // Both directories exist untouched!
            assert_eq!(
                fs.lstat_at(&parent, OsStr::new(".venv")).unwrap().id,
                recreated_id
            );
            assert_eq!(
                fs.lstat_at(&parent, OsStr::new(".runleash-trash-a3-i3-0"))
                    .unwrap()
                    .id,
                venv_id
            );

            // Second recovery does nothing (does not retry RESTORE_BLOCKED).
            let r2 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r2.recovered.is_empty());
        }

        // Row 4: DELETING, trash remains -> finishes deletion -> DONE.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/p4");
            let parent = fs.open_root(Path::new("/code/p4")).unwrap();
            fs.rename_exclusive(
                &parent,
                OsStr::new(".venv"),
                OsStr::new(".runleash-trash-a4-i4-0"),
            )
            .unwrap();

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a4".to_owned(),
                    item_id: "i4".to_owned(),
                    kind: JournalRecordKind::Deleting,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p4/.venv"),
                        trash_path: Some(PathBuf::from("/code/p4/.runleash-trash-a4-i4-0")),
                        id: venv_id,
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(!r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a4", "i4"),
                vec![JournalRecordKind::Done]
            );
            assert!(
                fs.lstat_at(&parent, OsStr::new(".runleash-trash-a4-i4-0"))
                    .is_err()
            );

            let r2 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r2.recovered.is_empty());
        }

        // Row 5: DELETING, none remains -> DONE.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/p5"), 1, 1000, 100);
            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a5".to_owned(),
                    item_id: "i5".to_owned(),
                    kind: JournalRecordKind::Deleting,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p5/.venv"),
                        trash_path: Some(PathBuf::from("/code/p5/.runleash-trash-a5-i5-0")),
                        id: FileId {
                            device: 1,
                            inode: 999,
                        },
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(!r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a5", "i5"),
                vec![JournalRecordKind::Done]
            );
        }

        // Row 6a: RENAMING, missing under both names -> FAILED.
        // Row 6b: DELETING, identity mismatch -> touch nothing, FAILED.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/p6"), 1, 1000, 100);
            let other_id = fs.add_dir(
                Path::new("/code/p6/.runleash-trash-a6b-i6b-0"),
                1,
                1000,
                100,
            );

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a6a".to_owned(),
                    item_id: "i6a".to_owned(),
                    kind: JournalRecordKind::Renaming,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p6/.venv"),
                        trash_path: Some(PathBuf::from("/code/p6/.runleash-trash-a6a-i6a-0")),
                        id: FileId {
                            device: 1,
                            inode: 777,
                        },
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();
            journal
                .append(&JournalRecord {
                    apply_id: "a6b".to_owned(),
                    item_id: "i6b".to_owned(),
                    kind: JournalRecordKind::Deleting,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/p6/.venv2"),
                        trash_path: Some(PathBuf::from("/code/p6/.runleash-trash-a6b-i6b-0")),
                        id: FileId {
                            device: 1,
                            inode: other_id.inode + 100,
                        },
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let r1 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a6a", "i6a"),
                vec![JournalRecordKind::Failed]
            );
            assert_eq!(
                count_final_records(&journal, "a6b", "i6b"),
                vec![JournalRecordKind::Failed]
            );
            // Identity-mismatched trash directory was NOT touched.
            let parent = fs.open_root(Path::new("/code/p6")).unwrap();
            assert_eq!(
                fs.lstat_at(&parent, OsStr::new(".runleash-trash-a6b-i6b-0"))
                    .unwrap()
                    .id,
                other_id
            );
        }

        // Row 7: WORKTREE -> dir & admin gone + branch exists => DONE; otherwise => FAILED (never retried).
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/main"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/main/.git"), 1, 1000, 100);
            // No loose or packed ref files. Git can still confirm a reftable branch.
            let mut git = FakeGitInspector::new();
            git.statuses.insert(
                PathBuf::from("/code/main/.git"),
                Ok(StatusReport {
                    branch: Some("feat-done".to_owned()),
                    ..StatusReport::default()
                }),
            );
            fs.add_dir(Path::new("/code/main/.git/worktrees"), 1, 1000, 100);
            // Still-present worktree for the FAILED case.
            let wt_still_id = fs.add_dir(Path::new("/code/wt-still"), 1, 1000, 100);
            fs.add_dir(
                Path::new("/code/main/.git/worktrees/wt-still"),
                1,
                1000,
                100,
            );

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a7a".to_owned(),
                    item_id: "wt-done".to_owned(),
                    kind: JournalRecordKind::Worktree,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/wt-done"),
                        trash_path: None,
                        id: FileId {
                            device: 1,
                            inode: 123,
                        },
                    }],
                    worktree_branch: Some("feat-done".to_owned()),
                    worktree_git_dir: Some(PathBuf::from("/code/main/.git/worktrees/wt-done")),
                    message: None,
                })
                .unwrap();
            journal
                .append(&JournalRecord {
                    apply_id: "a7b".to_owned(),
                    item_id: "wt-still".to_owned(),
                    kind: JournalRecordKind::Worktree,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/wt-still"),
                        trash_path: None,
                        id: wt_still_id,
                    }],
                    worktree_branch: Some("feat-done".to_owned()),
                    worktree_git_dir: Some(PathBuf::from("/code/main/.git/worktrees/wt-still")),
                    message: None,
                })
                .unwrap();

            let r1 = recover_unfinished(
                &fs,
                &git,
                &mut journal,
                &[PathBuf::from("/code")],
                None,
                1000,
            )
            .unwrap();
            assert!(r1.any_failed);
            assert_eq!(
                count_final_records(&journal, "a7a", "wt-done"),
                vec![JournalRecordKind::Done]
            );
            assert_eq!(
                count_final_records(&journal, "a7b", "wt-still"),
                vec![JournalRecordKind::Failed]
            );
            assert_eq!(r1.protected_paths, [PathBuf::from("/code/wt-still")]);
            // Recovery must never delete or retry worktree removal.
            assert!(fs.open_root(Path::new("/code/wt-still")).is_ok());

            let r2 = recover_for_test(&fs, &mut journal, "/code");
            assert!(r2.recovered.is_empty());
        }
    }

    #[test]
    fn recovery_multi_dir_restores_possible_dirs_and_uses_severity_precedence() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let (nm_root, nm_pkg) = make_workspace_nm(&fs, "/code/mono");

        // Move both to trash, then recreate pkg-a's node_modules so dir 0 restores while dir 1 is RESTORE_BLOCKED.
        let p0 = fs.open_root(Path::new("/code/mono")).unwrap();
        let p1 = fs
            .open_root(Path::new("/code/mono/packages/pkg-a"))
            .unwrap();
        fs.rename_exclusive(
            &p0,
            OsStr::new("node_modules"),
            OsStr::new(".runleash-trash-a-ws-0"),
        )
        .unwrap();
        fs.rename_exclusive(
            &p1,
            OsStr::new("node_modules"),
            OsStr::new(".runleash-trash-a-ws-1"),
        )
        .unwrap();
        fs.add_dir(
            Path::new("/code/mono/packages/pkg-a/node_modules"),
            1,
            1000,
            200,
        );

        let mut journal = FakeJournal::default();
        journal
            .append(&JournalRecord {
                apply_id: "a".to_owned(),
                item_id: "ws".to_owned(),
                kind: JournalRecordKind::Renaming,
                timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                directories: vec![
                    JournalDirEntry {
                        original_path: PathBuf::from("/code/mono/node_modules"),
                        trash_path: Some(PathBuf::from("/code/mono/.runleash-trash-a-ws-0")),
                        id: nm_root,
                    },
                    JournalDirEntry {
                        original_path: PathBuf::from("/code/mono/packages/pkg-a/node_modules"),
                        trash_path: Some(PathBuf::from(
                            "/code/mono/packages/pkg-a/.runleash-trash-a-ws-1",
                        )),
                        id: nm_pkg,
                    },
                ],
                worktree_branch: None,
                worktree_git_dir: None,
                message: None,
            })
            .unwrap();

        let rec = recover_for_test(&fs, &mut journal, "/code");
        assert!(rec.any_failed);
        // Dir 0 was restored!
        assert_eq!(
            fs.lstat_at(&p0, OsStr::new("node_modules")).unwrap().id,
            nm_root
        );
        // Dir 1 kept both and drove the item final record to RESTORE_BLOCKED > RESTORED.
        assert_eq!(
            count_final_records(&journal, "a", "ws"),
            vec![JournalRecordKind::RestoreBlocked]
        );
    }

    #[test]
    fn recovery_leaves_item_outside_or_partly_inside_roots_untouched() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/root_a"), 1, 1000, 100);
        fs.add_dir(Path::new("/root_b"), 1, 1000, 100);
        let id_a = make_venv(&fs, "/root_a/p1");
        let id_b = make_venv(&fs, "/root_b/p2");

        let pa = fs.open_root(Path::new("/root_a/p1")).unwrap();
        let pb = fs.open_root(Path::new("/root_b/p2")).unwrap();
        fs.rename_exclusive(&pa, OsStr::new(".venv"), OsStr::new(".runleash-trash-x-0"))
            .unwrap();
        fs.rename_exclusive(&pb, OsStr::new(".venv"), OsStr::new(".runleash-trash-x-1"))
            .unwrap();

        let mut journal = FakeJournal::default();
        journal
            .append(&JournalRecord {
                apply_id: "x".to_owned(),
                item_id: "split-item".to_owned(),
                kind: JournalRecordKind::Renaming,
                timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                directories: vec![
                    JournalDirEntry {
                        original_path: PathBuf::from("/root_a/p1/.venv"),
                        trash_path: Some(PathBuf::from("/root_a/p1/.runleash-trash-x-0")),
                        id: id_a,
                    },
                    JournalDirEntry {
                        original_path: PathBuf::from("/root_b/p2/.venv"),
                        trash_path: Some(PathBuf::from("/root_b/p2/.runleash-trash-x-1")),
                        id: id_b,
                    },
                ],
                worktree_branch: None,
                worktree_git_dir: None,
                message: None,
            })
            .unwrap();

        // Recovering with only `/root_a` leaves the WHOLE item untouched (neither dir restored!).
        let rec = recover_for_test(&fs, &mut journal, "/root_a");
        assert!(rec.recovered.is_empty());
        assert_eq!(rec.untouched_outside_roots.len(), 1);
        assert!(
            rec.warnings
                .iter()
                .any(|w| w.contains("runleash prune --apply")
                    && w.contains("/root_a")
                    && w.contains("/root_b/p2")),
            "expected recovery command with both roots, got: {:?}",
            rec.warnings
        );
        assert!(fs.lstat_at(&pa, OsStr::new(".runleash-trash-x-0")).is_ok());
        assert!(fs.lstat_at(&pb, OsStr::new(".runleash-trash-x-1")).is_ok());
        assert_eq!(journal.unfinished().unwrap().len(), 1);
    }

    #[test]
    fn apply_post_scan_open_handle_restores_and_recreated_orig_is_restore_blocked() {
        // 1. Process opens handle after rename -> restored intact with RESTORED record.
        {
            let fs = Rc::new(FakeSafeFs::new());
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/app");

            let handles = DynamicHandleProbe::default();
            let git = FakeGitInspector::new();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "apply-handle".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };

            let handles_hook = handles.clone();
            let mut hook = |pt: ApplyFaultPoint<'_>| {
                if let ApplyFaultPoint::AfterRenameToTrash { trash_path, .. } = pt {
                    handles_hook.report.borrow_mut().uses.push(HandleUse {
                        proc: ProcInfo {
                            id: ProcId {
                                pid: 4242,
                                start: Some(1),
                            },
                            ppid: 1,
                            pgid: 4242,
                            sid: 4242,
                            uid: 1000,
                            name: OsString::from("python3"),
                            zombie: false,
                        },
                        path: trash_path.join("bin/python"),
                        kind: HandleKind::OpenFd,
                        file_id: Some(venv_id),
                    });
                }
                FaultAction::Continue
            };

            let out = apply_plan_with_hooks(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
                &mut hook,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Restored));
            assert_eq!(
                count_final_records(&journal, "apply-handle", &plan.items[0].id),
                vec![JournalRecordKind::Restored]
            );
            // Original contents intact!
            let bin = fs.open_root(Path::new("/code/app/.venv/bin")).unwrap();
            assert_eq!(
                fs.read_regular_file_capped(&bin, OsStr::new("python"), 64)
                    .unwrap(),
                b"#!/bin/sh\n"
            );
        }

        // 2. Original directory recreated before Step 6 restore -> keeps BOTH, RESTORE_BLOCKED.
        {
            let fs = Rc::new(FakeSafeFs::new());
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let venv_id = make_venv(&fs, "/code/app");

            let handles = DynamicHandleProbe::default();
            let git = FakeGitInspector::new();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "apply-blocked".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };

            let handles_hook = handles.clone();
            let fs_hook = fs.clone();
            let mut recorded_trash = PathBuf::new();
            let mut hook = |pt: ApplyFaultPoint<'_>| {
                if let ApplyFaultPoint::AfterRenameToTrash {
                    original_path,
                    trash_path,
                    ..
                } = pt
                {
                    recorded_trash = trash_path.to_path_buf();
                    fs_hook.add_dir(original_path, 1, 1000, 300);
                    handles_hook.report.borrow_mut().uses.push(HandleUse {
                        proc: ProcInfo {
                            id: ProcId {
                                pid: 5555,
                                start: Some(1),
                            },
                            ppid: 1,
                            pgid: 5555,
                            sid: 5555,
                            uid: 1000,
                            name: OsString::from("python3"),
                            zombie: false,
                        },
                        path: trash_path.to_path_buf(),
                        kind: HandleKind::Cwd,
                        file_id: Some(venv_id),
                    });
                }
                FaultAction::Continue
            };

            let out = apply_plan_with_hooks(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
                &mut hook,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Failed));
            assert_eq!(
                count_final_records(&journal, "apply-blocked", &plan.items[0].id),
                vec![JournalRecordKind::RestoreBlocked]
            );
            assert!(fs.open_root(Path::new("/code/app/.venv")).is_ok());
            assert!(fs.open_root(&recorded_trash).is_ok());
        }
    }

    #[test]
    fn apply_rename_permission_denied_0555_records_aborted_and_nothing_to_recover() {
        let base_fs = Rc::new(FakeSafeFs::new());
        base_fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_venv(&base_fs, "/code/ro");

        let fs = FaultySafeFs::new(base_fs.clone());
        let handles = FakeHandleProbe::default();
        let git = FakeGitInspector::new();
        let live = EmptyLiveRuns;
        let opts = base_scan_opts();

        let plan =
            scan_roots_with_options(&fs, &handles, &git, &live, &[PathBuf::from("/code")], &opts)
                .unwrap();
        assert_eq!(plan.totals.remove_count, 1);

        // Simulate mode 0555 parent directory blocking rename_exclusive.
        *fs.fail_rename_with.lock().unwrap() = Some(io::ErrorKind::PermissionDenied);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-0555".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: opts,
        };
        let out =
            apply_plan_with_options(&fs, &handles, &git, &live, &mut journal, &plan, &apply_opts)
                .unwrap();
        assert!(out.any_issue);
        assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
        assert_eq!(
            count_final_records(&journal, "apply-0555", &plan.items[0].id),
            vec![JournalRecordKind::Aborted]
        );
        assert!(journal.unfinished().unwrap().is_empty());
        assert!(base_fs.open_root(Path::new("/code/ro/.venv")).is_ok());
    }

    #[test]
    fn apply_multi_dir_workspace_crash_during_deleting_recovered_completely() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_workspace_nm(&fs, "/code/mono");

        let handles = FakeHandleProbe::default();
        let git = FakeGitInspector::new();
        let live = EmptyLiveRuns;
        let opts = base_scan_opts();

        let plan =
            scan_roots_with_options(&fs, &handles, &git, &live, &[PathBuf::from("/code")], &opts)
                .unwrap();
        assert_eq!(plan.totals.remove_count, 1);
        assert_eq!(plan.items[0].directories.len(), 2);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-ws-crash".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: opts,
        };

        // Crash right after deleting dir 0, before deleting dir 1!
        let mut hook = |pt: ApplyFaultPoint<'_>| match pt {
            ApplyFaultPoint::BeforeRemoveDir { dir_index: 1, .. } => FaultAction::Crash,
            _ => FaultAction::Continue,
        };
        let err = apply_plan_with_hooks(
            &fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap_err();
        assert!(matches!(err, ApplyFatalError::InjectedCrash));
        assert_eq!(journal.unfinished().unwrap().len(), 1);
        assert_eq!(
            journal.unfinished().unwrap()[0].kind,
            JournalRecordKind::Deleting
        );

        // Next apply recovers the interrupted DELETING record and finishes deleting dir 1.
        let rec = recover_for_test(&fs, &mut journal, "/code");
        assert!(!rec.any_failed);
        assert_eq!(
            count_final_records(&journal, "apply-ws-crash", &plan.items[0].id),
            vec![JournalRecordKind::Done]
        );
        assert!(fs.open_root(Path::new("/code/mono/node_modules")).is_err());
        assert!(
            fs.open_root(Path::new("/code/mono/packages/pkg-a/node_modules"))
                .is_err()
        );
        assert!(journal.unfinished().unwrap().is_empty());
    }

    #[test]
    fn p5_confirmation_pins_each_activity_signal_and_directory_mtime() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_workspace_nm(&fs, "/code/mono");
        let lock = Path::new("/code/mono/package-lock.json");
        fs.add_file(lock, 1, 1000, 500, b"{}".to_vec());
        let git = FakeGitInspector::new();
        let handles = FakeHandleProbe::default();
        let mut opts = ApplyOptions {
            apply_id: "confirm".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: base_scan_opts(),
        };
        let plan = crate::scan::scan_roots_for_apply(
            &fs,
            &handles,
            &git,
            &EmptyLiveRuns,
            &opts.roots,
            &mut opts.scan_options,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 1);
        let mut changed_dir = plan.clone();
        changed_dir.items[0].directories[1].mtime_ns += 1;
        let mut journal = FakeJournal::default();
        for approved in [&changed_dir, &plan] {
            if approved == &plan {
                // Still older than the lockfile, so the aggregate timestamp is unchanged.
                fs.add_file(
                    Path::new("/code/mono/packages/pkg-a/package.json"),
                    1,
                    1000,
                    200,
                    b"{}".to_vec(),
                );
            }
            let out = apply_plan_with_options(
                &fs,
                &handles,
                &git,
                &EmptyLiveRuns,
                &mut journal,
                approved,
                &opts,
            )
            .unwrap();
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
            assert!(
                out.report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::ChangedSincePlan)
            );
        }
        assert!(journal.records.is_empty());
    }

    #[test]
    fn p5_lockfile_change_before_second_rename_restores_first_member() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_workspace_nm(&fs, "/code/mono");
        let handles = FakeHandleProbe::default();
        let git = FakeGitInspector::new();
        let mut opts = ApplyOptions {
            apply_id: "confirm-group".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: base_scan_opts(),
        };
        let plan = crate::scan::scan_roots_for_apply(
            &fs,
            &handles,
            &git,
            &EmptyLiveRuns,
            &opts.roots,
            &mut opts.scan_options,
        )
        .unwrap();
        let mut journal = FakeJournal::default();
        let mut hook = |point: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterRenamingRecord { dir_index: 1, .. } = point {
                let lock = Path::new("/code/mono/package-lock.json");
                fs.add_file(lock, 1, 1000, 101, b"{}".to_vec());
            }
            FaultAction::Continue
        };
        let out = apply_plan_with_hooks(
            &fs,
            &handles,
            &git,
            &EmptyLiveRuns,
            &mut journal,
            &plan,
            &opts,
            &mut hook,
        )
        .unwrap();
        assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Restored));
        assert!(journal.unfinished().unwrap().is_empty());
        for dir in &plan.items[0].directories {
            assert!(fs.open_root(Path::new(&dir.path)).is_ok());
        }
    }

    #[test]
    fn apply_saved_plan_narrowing_p5_never_deletes_added_or_altered_items() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_venv(&fs, "/code/a");
        make_venv(&fs, "/code/b");

        let handles = FakeHandleProbe::default();
        let git = FakeGitInspector::new();
        let live = EmptyLiveRuns;
        let opts = base_scan_opts();

        let mut saved =
            scan_roots_with_options(&fs, &handles, &git, &live, &[PathBuf::from("/code")], &opts)
                .unwrap();

        // Alter item b's mtime in saved plan, and add a third directory c on disk after plan.
        for item in &mut saved.items {
            if item.path == "/code/b/.venv" {
                item.directories[0].mtime_ns = 999_999;
            }
        }
        make_venv(&fs, "/code/c");

        let fresh =
            scan_roots_with_options(&fs, &handles, &git, &live, &[PathBuf::from("/code")], &opts)
                .unwrap();
        let narrowed = intersect_with_plan_for_apply(&fresh, &saved).unwrap();
        assert!(narrowed.any_saved_selected_refused);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-p5".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: opts,
        };
        let out = apply_plan_with_options(
            &fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &narrowed.report,
            &apply_opts,
        )
        .unwrap();
        assert!(out.any_issue);
        // Only /code/a/.venv was deleted; /code/b/.venv (altered) and /code/c/.venv (added) survive!
        assert!(fs.open_root(Path::new("/code/a/.venv")).is_err());
        assert!(fs.open_root(Path::new("/code/b/.venv")).is_ok());
        assert!(fs.open_root(Path::new("/code/c/.venv")).is_ok());
    }

    #[test]
    fn apply_commit_on_detached_head_during_artifact_removal_refuses_worktree() {
        let fs = Rc::new(FakeSafeFs::new());
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let main_id = fs.add_dir(Path::new("/code/main"), 1, 1000, 100);
        let common_id = fs.add_dir(Path::new("/code/main/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/main/.git/worktrees"), 1, 1000, 100);
        let wt_git_id = fs.add_dir(Path::new("/code/main/.git/worktrees/wt1"), 1, 1000, 100);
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

        let wt_id = fs.add_dir(Path::new("/code/wt1"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/wt1/.git"),
            1,
            1000,
            100,
            b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
        );
        // Add an inner venv inside the worktree.
        fs.add_dir(Path::new("/code/wt1/.venv"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/wt1/.venv/bin"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/wt1/.venv/pyvenv.cfg"),
            1,
            1000,
            100,
            b"home = /usr/bin\n".to_vec(),
        );
        fs.add_file(
            Path::new("/code/wt1/.venv/bin/python"),
            1,
            1000,
            100,
            b"#!/bin/sh\n".to_vec(),
        );

        let head1 = ObjectId("1111111111111111111111111111111111111111".to_owned());
        let head2 = ObjectId("2222222222222222222222222222222222222222".to_owned());

        let mut fake_git = FakeGitInspector::new();
        let main_identity = RepoIdentity {
            worktree_root: PathBuf::from("/code/main"),
            worktree_id: main_id,
            git_dir: PathBuf::from("/code/main/.git"),
            git_dir_id: common_id,
            common_dir: PathBuf::from("/code/main/.git"),
            common_dir_id: common_id,
            is_linked_worktree: false,
            is_partial_clone: false,
        };
        let wt_identity = RepoIdentity {
            worktree_root: PathBuf::from("/code/wt1"),
            worktree_id: wt_id,
            git_dir: PathBuf::from("/code/main/.git/worktrees/wt1"),
            git_dir_id: wt_git_id,
            common_dir: PathBuf::from("/code/main/.git"),
            common_dir_id: common_id,
            is_linked_worktree: true,
            is_partial_clone: false,
        };
        let wt_list = vec![
            WorktreeInfo {
                path: PathBuf::from("/code/main"),
                git_dir: Some(PathBuf::from("/code/main/.git")),
                head: Some(head1.clone()),
                branch: Some("main".to_owned()),
                is_main: true,
                is_bare: false,
                is_detached: false,
                is_locked: false,
                lock_reason: None,
                is_prunable: false,
            },
            WorktreeInfo {
                path: PathBuf::from("/code/wt1"),
                git_dir: Some(PathBuf::from("/code/main/.git/worktrees/wt1")),
                head: Some(head1.clone()),
                branch: None,
                is_main: false,
                is_bare: false,
                is_detached: true,
                is_locked: false,
                lock_reason: None,
                is_prunable: false,
            },
        ];
        fake_git
            .identities
            .insert(PathBuf::from("/code/main"), Ok(main_identity));
        fake_git
            .identities
            .insert(PathBuf::from("/code/wt1"), Ok(wt_identity));
        fake_git
            .worktrees
            .insert(PathBuf::from("/code/main"), Ok(wt_list.clone()));
        fake_git
            .worktrees
            .insert(PathBuf::from("/code/wt1"), Ok(wt_list));
        fake_git.statuses.insert(
            PathBuf::from("/code/wt1"),
            Ok(StatusReport {
                head: Some(head1.clone()),
                branch: None,
                ignored_paths: vec![PathBuf::from(".venv/")],
                reflog_tips: vec![head1.clone()],
                ..StatusReport::default()
            }),
        );
        fake_git
            .statuses
            .insert(PathBuf::from("/code/main"), Ok(StatusReport::default()));
        fake_git.tracked_dirs.insert(
            (PathBuf::from("/code/wt1"), PathBuf::from("/code/wt1/.venv")),
            Ok(false),
        );
        fake_git.pushed.insert(PathBuf::from("/code/wt1"), Ok(true));
        fake_git
            .pushed
            .insert(PathBuf::from("/code/main"), Ok(true));
        fake_git
            .unprotected
            .insert(PathBuf::from("/code/wt1"), Ok(Vec::new()));

        let git_rc = Rc::new(RefCell::new(fake_git));
        let git = DynamicGit {
            inner: git_rc.clone(),
            fs: fs.clone(),
            actually_remove_in_fs: true,
            fail_second_ref: false,
        };
        let handles = FakeHandleProbe::default();
        let live = EmptyLiveRuns;

        let mut opts = base_scan_opts();
        opts.kinds = vec![ArtifactKind::Worktree];

        let plan = scan_roots_with_options(
            fs.as_ref(),
            &handles,
            &git,
            &live,
            &[PathBuf::from("/code")],
            &opts,
        )
        .unwrap();
        let wt_item = plan.items.iter().find(|i| i.path == "/code/wt1").unwrap();
        assert_eq!(wt_item.decision, PruneDecision::Remove);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-detached".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: opts,
        };

        // Simulate a new commit arriving on detached HEAD while artifacts were being removed!
        let git_for_hook = git_rc.clone();
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterWorktreeArtifactsRemoved { .. } = pt {
                let mut g = git_for_hook.borrow_mut();
                g.statuses.insert(
                    PathBuf::from("/code/wt1"),
                    Ok(StatusReport {
                        head: Some(head2.clone()),
                        branch: None,
                        ignored_paths: Vec::new(),
                        reflog_tips: vec![head2.clone(), head1.clone()],
                        ..StatusReport::default()
                    }),
                );
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            fs.as_ref(),
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();
        assert!(out.any_issue);
        let wt_res = out
            .report
            .items
            .iter()
            .find(|i| i.path == "/code/wt1")
            .unwrap();
        assert_eq!(wt_res.decision, PruneDecision::Keep);
        assert_eq!(wt_res.result, Some(PruneApplyResult::Refused));
        assert!(
            wt_res
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::ChangedSincePlan),
            "expected CHANGED_SINCE_PLAN, got: {:?}",
            wt_res.reasons
        );
        // `git worktree remove` was NEVER called and the worktree still exists!
        assert!(git_rc.borrow().removed_worktrees.lock().unwrap().is_empty());
        assert!(fs.open_root(Path::new("/code/wt1")).is_ok());
    }

    #[test]
    fn apply_journal_write_failure_stops_immediately_and_missing_tracked_file_halts_repo() {
        // 1. Journal failure on final record stops immediately before second item.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&fs, "/code/a");
            make_venv(&fs, "/code/b");
            let handles = FakeHandleProbe::default();
            let git = FakeGitInspector::new();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                &fs,
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 2);

            let mut journal = FailingJournal {
                inner: FakeJournal::default(),
                fail_on: Some(JournalRecordKind::Done),
            };
            let apply_opts = ApplyOptions {
                apply_id: "apply-jfail".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let err = apply_plan_with_options(
                &fs,
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap_err();
            assert!(matches!(err, ApplyFatalError::JournalWriteFailed(_)));
            // Second item was NEVER touched!
            assert!(fs.open_root(Path::new("/code/b/.venv")).is_ok());
            // First item remains interrupted in journal for next apply.
            assert_eq!(journal.unfinished().unwrap().len(), 1);
        }

        // 2. Rescue ref creation failure refuses worktree with CHECK_FAILED.
        {
            let fs = Rc::new(FakeSafeFs::new());
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let main_id = fs.add_dir(Path::new("/code/main"), 1, 1000, 100);
            let common_id = fs.add_dir(Path::new("/code/main/.git"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/main/.git/worktrees"), 1, 1000, 100);
            let wt_git_id = fs.add_dir(Path::new("/code/main/.git/worktrees/wt1"), 1, 1000, 100);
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
            let wt_id = fs.add_dir(Path::new("/code/wt1"), 1, 1000, 100);
            fs.add_file(
                Path::new("/code/wt1/.git"),
                1,
                1000,
                100,
                b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
            );

            let head1 = ObjectId("1111111111111111111111111111111111111111".to_owned());
            let tip_unp = ObjectId("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned());
            let mut fake_git = FakeGitInspector::new();
            fake_git.identities.insert(
                PathBuf::from("/code/main"),
                Ok(RepoIdentity {
                    worktree_root: PathBuf::from("/code/main"),
                    worktree_id: main_id,
                    git_dir: PathBuf::from("/code/main/.git"),
                    git_dir_id: common_id,
                    common_dir: PathBuf::from("/code/main/.git"),
                    common_dir_id: common_id,
                    is_linked_worktree: false,
                    is_partial_clone: false,
                }),
            );
            fake_git.identities.insert(
                PathBuf::from("/code/wt1"),
                Ok(RepoIdentity {
                    worktree_root: PathBuf::from("/code/wt1"),
                    worktree_id: wt_id,
                    git_dir: PathBuf::from("/code/main/.git/worktrees/wt1"),
                    git_dir_id: wt_git_id,
                    common_dir: PathBuf::from("/code/main/.git"),
                    common_dir_id: common_id,
                    is_linked_worktree: true,
                    is_partial_clone: false,
                }),
            );
            let wts = vec![
                WorktreeInfo {
                    path: PathBuf::from("/code/main"),
                    git_dir: Some(PathBuf::from("/code/main/.git")),
                    head: Some(head1.clone()),
                    branch: Some("main".to_owned()),
                    is_main: true,
                    is_bare: false,
                    is_detached: false,
                    is_locked: false,
                    lock_reason: None,
                    is_prunable: false,
                },
                WorktreeInfo {
                    path: PathBuf::from("/code/wt1"),
                    git_dir: Some(PathBuf::from("/code/main/.git/worktrees/wt1")),
                    head: Some(head1.clone()),
                    branch: Some("feat".to_owned()),
                    is_main: false,
                    is_bare: false,
                    is_detached: false,
                    is_locked: false,
                    lock_reason: None,
                    is_prunable: false,
                },
            ];
            fake_git
                .worktrees
                .insert(PathBuf::from("/code/main"), Ok(wts.clone()));
            fake_git
                .worktrees
                .insert(PathBuf::from("/code/wt1"), Ok(wts));
            fake_git.statuses.insert(
                PathBuf::from("/code/wt1"),
                Ok(StatusReport {
                    head: Some(head1.clone()),
                    branch: Some("feat".to_owned()),
                    reflog_tips: vec![head1.clone(), tip_unp.clone()],
                    ..StatusReport::default()
                }),
            );
            fake_git
                .statuses
                .insert(PathBuf::from("/code/main"), Ok(StatusReport::default()));
            fake_git.pushed.insert(PathBuf::from("/code/wt1"), Ok(true));
            let second = ObjectId("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned());
            fake_git
                .unprotected
                .insert(PathBuf::from("/code/wt1"), Ok(vec![tip_unp, second]));

            let git_rc = Rc::new(RefCell::new(fake_git));
            let git = DynamicGit {
                inner: git_rc.clone(),
                fs: fs.clone(),
                actually_remove_in_fs: true,
                fail_second_ref: true,
            };
            let handles = FakeHandleProbe::default();
            let live = EmptyLiveRuns;
            let mut opts = base_scan_opts();
            opts.kinds = vec![ArtifactKind::Worktree];
            let plan = scan_roots_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "apply-rescue-fail".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            let wt_res = out
                .report
                .items
                .iter()
                .find(|i| i.path == "/code/wt1")
                .unwrap();
            assert_eq!(wt_res.result, Some(PruneApplyResult::Refused));
            assert!(
                wt_res
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
            let refs = &wt_res.repository.as_ref().unwrap().rescue_refs;
            assert_eq!(refs.len(), 1);
            let fake = git_rc.borrow();
            let created = fake.created_rescue_refs.lock().unwrap();
            assert_eq!(created.len(), 1);
            assert_eq!(refs[0], created[0].1);
            assert!(fake.removed_worktrees.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn apply_step9_missing_tracked_file_halts_further_deletions_in_repo() {
        let fs = Rc::new(FakeSafeFs::new());
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let repo_id = fs.add_dir(Path::new("/code/repo"), 1, 1000, 100);
        let git_id = fs.add_dir(Path::new("/code/repo/.git"), 1, 1000, 100);
        make_venv(&fs, "/code/repo/a");
        make_venv(&fs, "/code/repo/b");

        let mut fake_git = FakeGitInspector::new();
        fake_git.identities.insert(
            PathBuf::from("/code/repo"),
            Ok(RepoIdentity {
                worktree_root: PathBuf::from("/code/repo"),
                worktree_id: repo_id,
                git_dir: PathBuf::from("/code/repo/.git"),
                git_dir_id: git_id,
                common_dir: PathBuf::from("/code/repo/.git"),
                common_dir_id: git_id,
                is_linked_worktree: false,
                is_partial_clone: false,
            }),
        );
        fake_git
            .worktrees
            .insert(PathBuf::from("/code/repo"), Ok(Vec::new()));
        fake_git
            .statuses
            .insert(PathBuf::from("/code/repo"), Ok(StatusReport::default()));
        fake_git.tracked_dirs.insert(
            (
                PathBuf::from("/code/repo"),
                PathBuf::from("/code/repo/a/.venv"),
            ),
            Ok(false),
        );
        fake_git.tracked_dirs.insert(
            (
                PathBuf::from("/code/repo"),
                PathBuf::from("/code/repo/b/.venv"),
            ),
            Ok(false),
        );

        let git_rc = Rc::new(RefCell::new(fake_git));
        let git = DynamicGit {
            inner: git_rc.clone(),
            fs: fs.clone(),
            actually_remove_in_fs: false,
            fail_second_ref: false,
        };
        let handles = FakeHandleProbe::default();
        let live = EmptyLiveRuns;
        let opts = base_scan_opts();

        let plan = scan_roots_with_options(
            fs.as_ref(),
            &handles,
            &git,
            &live,
            &[PathBuf::from("/code")],
            &opts,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 2);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-step9".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: opts,
        };

        // Right before deleting item 0, flip git status to report a missing tracked file!
        let git_for_hook = git_rc.clone();
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterDeletingRecord { .. } = pt {
                git_for_hook.borrow_mut().statuses.insert(
                    PathBuf::from("/code/repo"),
                    Ok(StatusReport {
                        modified_count: 1,
                        ..StatusReport::default()
                    }),
                );
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            fs.as_ref(),
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();
        assert!(out.any_issue);
        let item_a = out
            .report
            .items
            .iter()
            .find(|i| i.path == "/code/repo/a/.venv")
            .unwrap();
        let item_b = out
            .report
            .items
            .iter()
            .find(|i| i.path == "/code/repo/b/.venv")
            .unwrap();
        assert_eq!(item_a.result, Some(PruneApplyResult::Failed));
        assert_eq!(item_b.result, Some(PruneApplyResult::Refused));
        assert_eq!(
            count_final_records(&journal, "apply-step9", &item_a.id),
            vec![JournalRecordKind::Failed]
        );
        // Second item in the halted repository was NEVER touched!
        assert!(fs.open_root(Path::new("/code/repo/b/.venv")).is_ok());
    }

    /// Flexible `SafeFs` wrapper for injecting targeted failures on `open_root`,
    /// `open_dir_beneath`, and `resolve` in regression tests.
    struct HookedSafeFs {
        inner: Rc<FakeSafeFs>,
        fail_open_dir_beneath_matching: Mutex<Option<(String, usize, io::ErrorKind)>>,
        open_dir_beneath_hits: Mutex<usize>,
        fail_resolve_matching: Mutex<Option<(String, usize, io::ErrorKind)>>,
        resolve_hits: Mutex<usize>,
        recorded_open_roots: Mutex<Vec<PathBuf>>,
    }

    impl HookedSafeFs {
        fn new(inner: Rc<FakeSafeFs>) -> Self {
            Self {
                inner,
                fail_open_dir_beneath_matching: Mutex::new(None),
                open_dir_beneath_hits: Mutex::new(0),
                fail_resolve_matching: Mutex::new(None),
                resolve_hits: Mutex::new(0),
                recorded_open_roots: Mutex::new(Vec::new()),
            }
        }
    }

    impl SafeFs for HookedSafeFs {
        type Dir = FakeDir;

        fn open_root(&self, path: &Path) -> io::Result<Self::Dir> {
            self.recorded_open_roots
                .lock()
                .unwrap()
                .push(path.to_path_buf());
            self.inner.open_root(path)
        }

        fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir> {
            if let Some((needle, fail_on_hit, kind)) =
                self.fail_open_dir_beneath_matching.lock().unwrap().clone()
            {
                if relative.to_string_lossy().contains(&needle) {
                    let mut hits = self.open_dir_beneath_hits.lock().unwrap();
                    *hits += 1;
                    if *hits == fail_on_hit {
                        return Err(io::Error::new(kind, "injected open_dir_beneath failure"));
                    }
                }
            }
            self.inner.open_dir_beneath(root, relative)
        }

        fn identity(&self, dir: &Self::Dir) -> io::Result<FileId> {
            self.inner.identity(dir)
        }

        fn read_dir(
            &self,
            dir: &Self::Dir,
            visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
        ) -> io::Result<()> {
            self.inner.read_dir(dir, visit)
        }

        fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat> {
            self.inner.lstat_at(dir, name)
        }

        fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf> {
            self.inner.read_link_at(dir, name)
        }

        fn read_regular_file_capped(
            &self,
            dir: &Self::Dir,
            name: &OsStr,
            max_bytes: usize,
        ) -> Result<Vec<u8>, ReadError> {
            self.inner.read_regular_file_capped(dir, name, max_bytes)
        }

        fn resolve(&self, path: &Path) -> io::Result<ResolvedPath> {
            if let Some((needle, fail_on_hit, kind)) =
                self.fail_resolve_matching.lock().unwrap().clone()
            {
                if path.to_string_lossy().contains(&needle) {
                    let mut hits = self.resolve_hits.lock().unwrap();
                    *hits += 1;
                    if *hits >= fail_on_hit {
                        return Err(io::Error::new(kind, "injected resolve failure"));
                    }
                }
            }
            self.inner.resolve(path)
        }

        fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
            self.inner.mounts_beneath(dir)
        }

        fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()> {
            self.inner.sync_dir(dir)
        }

        fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
            self.inner.rename_exclusive(parent, from, to)
        }

        fn remove_tree(
            &self,
            parent: &Self::Dir,
            name: &OsStr,
            expected: FileId,
        ) -> io::Result<()> {
            self.inner.remove_tree(parent, name, expected)
        }
    }

    #[test]
    fn apply_refuses_target_equal_to_scan_root_for_artifact_and_worktree() {
        // 1. Artifact target == scan root (`/code/app/.venv` passed directly as scan root).
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_venv(&fs, "/code/app");

        let git = FakeGitInspector::new();
        let handles = FakeHandleProbe::default();
        let live = EmptyLiveRuns;
        let opts = base_scan_opts();

        let venv_root = PathBuf::from("/code/app/.venv");
        let plan = scan_roots_with_options(
            &fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&venv_root),
            &opts,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 0);
        assert!(
            plan.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
        );

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "apply-root-eq".to_owned(),
            roots: vec![venv_root.clone()],
            scan_options: opts,
        };
        let out =
            apply_plan_with_options(&fs, &handles, &git, &live, &mut journal, &plan, &apply_opts)
                .unwrap();
        assert!(out.any_issue);
        assert_eq!(out.report.items[0].decision, PruneDecision::Keep);
        assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
        assert!(
            out.report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
        );
        // Directory untouched and no sibling trash created outside requested root.
        assert!(fs.open_root(&venv_root).is_ok());
        assert!(journal.records.is_empty());

        // 2. Worktree target == scan root (`/code/wt1` passed directly as scan root).
        let main_repo = Path::new("/code/main");
        fs.add_dir(main_repo, 1, 1000, 100);
        let common_id = fs.add_dir(&main_repo.join(".git"), 1, 1000, 100);
        fs.add_dir(&main_repo.join(".git/worktrees"), 1, 1000, 100);
        let admin_id = fs.add_dir(&main_repo.join(".git/worktrees/wt1"), 1, 1000, 100);
        fs.add_file(
            &main_repo.join(".git/worktrees/wt1/gitdir"),
            1,
            1000,
            100,
            b"/code/wt1/.git\n".to_vec(),
        );
        fs.add_file(
            &main_repo.join(".git/worktrees/wt1/commondir"),
            1,
            1000,
            100,
            b"../..\n".to_vec(),
        );
        let wt_root = PathBuf::from("/code/wt1");
        let wt_id = fs.add_dir(&wt_root, 1, 1000, 100);
        fs.add_file(
            &wt_root.join(".git"),
            1,
            1000,
            100,
            b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
        );

        let oid = ObjectId("0123456789abcdef0123456789abcdef01234567".to_owned());
        let mut wt_git = FakeGitInspector::new();
        wt_git.identities.insert(
            wt_root.clone(),
            Ok(RepoIdentity {
                worktree_root: wt_root.clone(),
                worktree_id: wt_id,
                git_dir: main_repo.join(".git/worktrees/wt1"),
                git_dir_id: admin_id,
                common_dir: main_repo.join(".git"),
                common_dir_id: common_id,
                is_linked_worktree: true,
                is_partial_clone: false,
            }),
        );
        wt_git.worktrees.insert(
            wt_root.clone(),
            Ok(vec![WorktreeInfo {
                path: wt_root.clone(),
                git_dir: Some(main_repo.join(".git/worktrees/wt1")),
                head: Some(oid.clone()),
                branch: Some("feat".to_owned()),
                is_main: false,
                is_bare: false,
                is_detached: false,
                is_locked: false,
                lock_reason: None,
                is_prunable: false,
            }]),
        );
        wt_git.statuses.insert(
            wt_root.clone(),
            Ok(StatusReport {
                head: Some(oid),
                branch: Some("feat".to_owned()),
                ..StatusReport::default()
            }),
        );
        wt_git.pushed.insert(wt_root.clone(), Ok(true));

        let mut wt_opts = base_scan_opts();
        wt_opts.kinds = vec![ArtifactKind::Worktree];
        let wt_plan = scan_roots_with_options(
            &fs,
            &handles,
            &wt_git,
            &live,
            std::slice::from_ref(&wt_root),
            &wt_opts,
        )
        .unwrap();
        assert_eq!(wt_plan.totals.remove_count, 0);
        assert!(
            wt_plan.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
        );

        let mut wt_journal = FakeJournal::default();
        let wt_apply_opts = ApplyOptions {
            apply_id: "apply-wt-root-eq".to_owned(),
            roots: vec![wt_root.clone()],
            scan_options: wt_opts,
        };
        let wt_out = apply_plan_with_options(
            &fs,
            &handles,
            &wt_git,
            &live,
            &mut wt_journal,
            &wt_plan,
            &wt_apply_opts,
        )
        .unwrap();
        assert!(wt_out.any_issue);
        assert_eq!(wt_out.report.items[0].decision, PruneDecision::Keep);
        assert_eq!(
            wt_out.report.items[0].result,
            Some(PruneApplyResult::Refused)
        );
        assert!(
            wt_out.report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
        );
        assert!(wt_git.removed_worktrees.lock().unwrap().is_empty());
    }

    #[test]
    fn p4_apply_refreshes_worktrees_registered_by_a_sibling_repository() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_venv(&fs, "/code/app");
        let sibling = PathBuf::from("/code/sibling");
        let worktree_id = fs.add_dir(&sibling, 1, 1000, 100);
        let common = sibling.join(".git");
        let common_dir_id = fs.add_dir(&common, 1, 1000, 100);
        let mut git = FakeGitInspector::new();
        git.identities.insert(
            sibling.clone(),
            Ok(RepoIdentity {
                worktree_root: sibling.clone(),
                worktree_id,
                git_dir: common.clone(),
                git_dir_id: common_dir_id,
                common_dir: common,
                common_dir_id,
                is_linked_worktree: false,
                is_partial_clone: false,
            }),
        );
        git.worktrees.insert(sibling.clone(), Ok(Vec::new()));
        let opts = ApplyOptions {
            apply_id: "sibling".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: base_scan_opts(),
        };
        let handles = FakeHandleProbe::default();
        let plan = scan_roots_with_options(
            &fs,
            &handles,
            &git,
            &EmptyLiveRuns,
            &opts.roots,
            &opts.scan_options,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 1);

        // A new registration after the scan is only visible through the sibling.
        let outside = PathBuf::from("/outside");
        fs.add_dir(&outside, 1, 1000, 100);
        fs.add_symlink(
            &outside.join(".venv"),
            1,
            1000,
            100,
            PathBuf::from("/code/app/.venv"),
        );
        let consumer = WorktreeInfo {
            path: outside,
            git_dir: None,
            head: None,
            branch: None,
            is_main: false,
            is_bare: false,
            is_detached: true,
            is_locked: false,
            lock_reason: None,
            is_prunable: false,
        };
        for (registration, reason) in [
            (Ok(vec![consumer]), PruneReason::ExternalDependency),
            (Err(FakeGitError::Timeout), PruneReason::CheckFailed),
        ] {
            git.worktrees.insert(sibling.clone(), registration);
            let mut journal = FakeJournal::default();
            let out = apply_plan_with_options(
                &fs,
                &handles,
                &git,
                &EmptyLiveRuns,
                &mut journal,
                &plan,
                &opts,
            )
            .unwrap();
            let item = &out.report.items[0];
            assert_eq!(item.result, Some(PruneApplyResult::Refused));
            assert!(item.reasons.iter().any(|r| r.code == reason));
            assert!(journal.records.is_empty());
            assert!(fs.open_root(Path::new("/code/app/.venv")).is_ok());
        }
    }

    #[test]
    fn p4_incomplete_consumer_metadata_blocks_both_scan_and_apply() {
        let fs = Rc::new(FakeSafeFs::new());
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        make_venv(&fs, "/code/app");
        make_venv(&fs, "/consumer");
        let lib = Path::new("/consumer/.venv/lib");
        fs.add_dir(lib, 1, 1000, 100);
        fs.add_dir(&lib.join("python3"), 1, 1000, 100);
        let site = lib.join("python3/site-packages");
        fs.add_dir(&site, 1, 1000, 100);
        let git = FakeGitInspector::new();
        let handles = FakeHandleProbe::default();
        let opts = ApplyOptions {
            apply_id: "incomplete-graph".to_owned(),
            roots: vec![PathBuf::from("/code")],
            scan_options: ScanOptions {
                consumer_roots: vec![PathBuf::from("/consumer")],
                ..base_scan_opts()
            },
        };
        let hooked = HookedSafeFs::new(fs.clone());
        let scan = || {
            scan_roots_with_options(
                &hooked,
                &handles,
                &git,
                &EmptyLiveRuns,
                &opts.roots,
                &opts.scan_options,
            )
            .unwrap()
        };
        let plan = scan();
        assert_eq!(plan.totals.remove_count, 1);
        *hooked.fail_open_dir_beneath_matching.lock().unwrap() = Some((
            "site-packages".to_owned(),
            1,
            io::ErrorKind::PermissionDenied,
        ));
        let unreadable = scan();
        fs.add_file(
            &site.join("editable.pth"),
            1,
            1000,
            100,
            vec![b'x'; crate::MAX_READ_BYTES + 1],
        );
        let mut journal = FakeJournal::default();
        let applied = apply_plan_with_options(
            &hooked,
            &handles,
            &git,
            &EmptyLiveRuns,
            &mut journal,
            &plan,
            &opts,
        )
        .unwrap();
        for report in [unreadable, scan(), applied.report] {
            assert_eq!(report.totals.remove_count, 0);
            assert!(
                report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
        }
        assert!(journal.records.is_empty());
        assert!(fs.open_root(Path::new("/code/app/.venv")).is_ok());
    }

    #[test]
    fn apply_fails_closed_on_signature_open_git_worktrees_resolve_keep_consumer_and_step6_resolve()
    {
        let handles = FakeHandleProbe::default();
        let live = EmptyLiveRuns;

        // Site 1: open failure during step 1 signature recheck refuses (never skips signature check).
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&base, "/code/app");
            let git = FakeGitInspector::new();
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            // In recheck_artifact_step1:
            //   1st open_dir_beneath on ".venv" is mount/subtree walk (`app/.venv`),
            //   2nd open_dir_beneath on ".venv" is signature recheck (`parent_dir` + `.venv`).
            let hooked = HookedSafeFs::new(base.clone());
            *hooked.fail_open_dir_beneath_matching.lock().unwrap() =
                Some((".venv".to_owned(), 2, io::ErrorKind::PermissionDenied));

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "fail-closed-sig".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                &hooked,
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
            assert!(
                out.report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
            assert!(base.open_root(Path::new("/code/app/.venv")).is_ok());
        }

        // Site 2: `git.worktrees` returning Err during step 1 fails closed with CHECK_FAILED.
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            let repo_id = base.add_dir(Path::new("/code/repo"), 1, 1000, 100);
            let git_id = base.add_dir(Path::new("/code/repo/.git"), 1, 1000, 100);
            make_venv(&base, "/code/repo");

            let mut git = FakeGitInspector::new();
            git.identities.insert(
                PathBuf::from("/code/repo"),
                Ok(RepoIdentity {
                    worktree_root: PathBuf::from("/code/repo"),
                    worktree_id: repo_id,
                    git_dir: PathBuf::from("/code/repo/.git"),
                    git_dir_id: git_id,
                    common_dir: PathBuf::from("/code/repo/.git"),
                    common_dir_id: git_id,
                    is_linked_worktree: false,
                    is_partial_clone: false,
                }),
            );
            git.worktrees
                .insert(PathBuf::from("/code/repo"), Ok(Vec::new()));
            git.statuses
                .insert(PathBuf::from("/code/repo"), Ok(StatusReport::default()));
            git.tracked_dirs.insert(
                (
                    PathBuf::from("/code/repo"),
                    PathBuf::from("/code/repo/.venv"),
                ),
                Ok(false),
            );

            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            // Inject `git.worktrees` failure for apply step 1.
            git.worktrees.insert(
                PathBuf::from("/code/repo"),
                Err(FakeGitError::CommandFailed {
                    status: Some(1),
                    stderr: "worktree list failed".to_owned(),
                }),
            );
            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "fail-closed-wt-list".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
            assert!(
                out.report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
            assert!(base.open_root(Path::new("/code/repo/.venv")).is_ok());
        }

        // Site 3a: missing `--keep` path returns fatal error instead of silently dropping it.
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&base, "/code/app");
            let git = FakeGitInspector::new();
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            let mut bad_keep_opts = opts.clone();
            bad_keep_opts.keep = vec![PathBuf::from("/code/does-not-exist")];
            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "fail-closed-keep".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: bad_keep_opts,
            };
            let err = apply_plan_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap_err();
            assert!(matches!(err, ApplyFatalError::InvalidRoot(_)));
            assert!(base.open_root(Path::new("/code/app/.venv")).is_ok());
        }

        // Site 3b: missing `consumer_roots` path fails closed with CHECK_FAILED (never silently skipped).
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&base, "/code/app");
            let git = FakeGitInspector::new();
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            let mut bad_cr_opts = opts.clone();
            bad_cr_opts.consumer_roots = vec![PathBuf::from("/consumers/missing")];
            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "fail-closed-consumer".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: bad_cr_opts,
            };
            let out = apply_plan_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Refused));
            assert!(
                out.report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
            assert!(base.open_root(Path::new("/code/app/.venv")).is_ok());
        }

        // Site 4: step 6 `fs.resolve(&m.trash_path)` error fails closed as CHECK_FAILED and restores.
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&base, "/code/app");
            let git = FakeGitInspector::new();
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            let hooked = HookedSafeFs::new(base.clone());
            *hooked.fail_resolve_matching.lock().unwrap() = Some((
                TRASH_DIR_PREFIX.to_owned(),
                1,
                io::ErrorKind::PermissionDenied,
            ));

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "fail-closed-step6".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                &hooked,
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Restored));
            assert!(
                out.report.items[0]
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::CheckFailed)
            );
            assert_eq!(
                count_final_records(&journal, "fail-closed-step6", &plan.items[0].id),
                vec![JournalRecordKind::Restored]
            );
            assert!(base.open_root(Path::new("/code/app/.venv")).is_ok());
        }
    }

    #[test]
    fn apply_step5_open_dir_beneath_records_failed_and_recovery_deleting_checks_uid() {
        // 1. Step 5 `open_dir_beneath` failure on renamed trash records FAILED (not RESTORE_BLOCKED).
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            make_venv(&base, "/code/app");
            let git = FakeGitInspector::new();
            let handles = FakeHandleProbe::default();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();
            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);

            let hooked = HookedSafeFs::new(base.clone());
            *hooked.fail_open_dir_beneath_matching.lock().unwrap() =
                Some((TRASH_DIR_PREFIX.to_owned(), 1, io::ErrorKind::NotADirectory));

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "step5-failed".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                &hooked,
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Failed));
            assert_eq!(
                count_final_records(&journal, "step5-failed", &plan.items[0].id),
                vec![JournalRecordKind::Failed]
            );
        }

        // 2. `recover_deleting_item` refuses to delete a trash directory owned by a different uid.
        {
            let fs = FakeSafeFs::new();
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            fs.add_dir(Path::new("/code/app"), 1, 1000, 100);
            let trash_path = PathBuf::from("/code/app/.runleash-trash-a-i-0");
            let wrong_uid_id = fs.add_dir(&trash_path, 1, 2000, 100);

            let mut journal = FakeJournal::default();
            journal
                .append(&JournalRecord {
                    apply_id: "a-uid".to_owned(),
                    item_id: "i-uid".to_owned(),
                    kind: JournalRecordKind::Deleting,
                    timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
                    directories: vec![JournalDirEntry {
                        original_path: PathBuf::from("/code/app/.venv"),
                        trash_path: Some(trash_path.clone()),
                        id: wrong_uid_id,
                    }],
                    worktree_branch: None,
                    worktree_git_dir: None,
                    message: None,
                })
                .unwrap();

            let rec = recover_for_test(&fs, &mut journal, "/code");
            assert!(rec.any_failed);
            assert_eq!(
                count_final_records(&journal, "a-uid", "i-uid"),
                vec![JournalRecordKind::Failed]
            );
            // Wrong-uid trash directory was NOT deleted.
            assert!(fs.open_root(&trash_path).is_ok());
        }
    }

    #[test]
    fn apply_multi_repo_baseline_checks_all_enclosing_repos_and_cargo_target_uses_pinned_parent() {
        // 1. Multi-dir item spanning two enclosing repos: missing tracked file in repo 2 is caught in step 9!
        {
            let fs = Rc::new(FakeSafeFs::new());
            fs.add_dir(Path::new("/code"), 1, 1000, 100);
            let repo1_id = fs.add_dir(Path::new("/code/mono"), 1, 1000, 100);
            let git1_id = fs.add_dir(Path::new("/code/mono/.git"), 1, 1000, 100);
            fs.add_file(
                Path::new("/code/mono/package.json"),
                1,
                1000,
                100,
                b"{}".to_vec(),
            );
            fs.add_file(
                Path::new("/code/mono/pnpm-workspace.yaml"),
                1,
                1000,
                100,
                b"packages:\n  - packages/*\n".to_vec(),
            );
            fs.add_file(
                Path::new("/code/mono/pnpm-lock.yaml"),
                1,
                1000,
                100,
                b"lockfileVersion: '9.0'\n".to_vec(),
            );
            fs.add_dir(Path::new("/code/mono/node_modules"), 1, 1000, 100);
            fs.add_file(
                Path::new("/code/mono/node_modules/.modules.yaml"),
                1,
                1000,
                100,
                b"hoistPattern: []\n".to_vec(),
            );
            fs.add_dir(Path::new("/code/mono/packages"), 1, 1000, 100);
            let repo2_id = fs.add_dir(Path::new("/code/mono/packages/sub"), 1, 1000, 100);
            let git2_id = fs.add_dir(Path::new("/code/mono/packages/sub/.git"), 1, 1000, 100);
            fs.add_file(
                Path::new("/code/mono/packages/sub/package.json"),
                1,
                1000,
                100,
                b"{}".to_vec(),
            );
            fs.add_dir(
                Path::new("/code/mono/packages/sub/node_modules"),
                1,
                1000,
                100,
            );
            fs.add_file(
                Path::new("/code/mono/packages/sub/node_modules/a.js"),
                1,
                1000,
                100,
                b"x".to_vec(),
            );

            let mut fake_git = FakeGitInspector::new();
            fake_git.identities.insert(
                PathBuf::from("/code/mono"),
                Ok(RepoIdentity {
                    worktree_root: PathBuf::from("/code/mono"),
                    worktree_id: repo1_id,
                    git_dir: PathBuf::from("/code/mono/.git"),
                    git_dir_id: git1_id,
                    common_dir: PathBuf::from("/code/mono/.git"),
                    common_dir_id: git1_id,
                    is_linked_worktree: false,
                    is_partial_clone: false,
                }),
            );
            fake_git.identities.insert(
                PathBuf::from("/code/mono/packages/sub"),
                Ok(RepoIdentity {
                    worktree_root: PathBuf::from("/code/mono/packages/sub"),
                    worktree_id: repo2_id,
                    git_dir: PathBuf::from("/code/mono/packages/sub/.git"),
                    git_dir_id: git2_id,
                    common_dir: PathBuf::from("/code/mono/packages/sub/.git"),
                    common_dir_id: git2_id,
                    is_linked_worktree: false,
                    is_partial_clone: false,
                }),
            );
            fake_git
                .worktrees
                .insert(PathBuf::from("/code/mono"), Ok(Vec::new()));
            fake_git
                .worktrees
                .insert(PathBuf::from("/code/mono/packages/sub"), Ok(Vec::new()));
            fake_git
                .statuses
                .insert(PathBuf::from("/code/mono"), Ok(StatusReport::default()));
            fake_git.statuses.insert(
                PathBuf::from("/code/mono/packages/sub"),
                Ok(StatusReport::default()),
            );
            fake_git.tracked_dirs.insert(
                (
                    PathBuf::from("/code/mono"),
                    PathBuf::from("/code/mono/node_modules"),
                ),
                Ok(false),
            );
            fake_git.tracked_dirs.insert(
                (
                    PathBuf::from("/code/mono/packages/sub"),
                    PathBuf::from("/code/mono/packages/sub/node_modules"),
                ),
                Ok(false),
            );

            fake_git.tracked_dirs.insert(
                (
                    PathBuf::from("/code/mono"),
                    PathBuf::from("/code/mono/packages/sub/node_modules"),
                ),
                Ok(false),
            );

            let git_rc = Rc::new(RefCell::new(fake_git));
            let git = DynamicGit {
                inner: git_rc.clone(),
                fs: fs.clone(),
                actually_remove_in_fs: false,
                fail_second_ref: false,
            };
            let handles = FakeHandleProbe::default();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();

            let plan = scan_roots_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);
            assert_eq!(plan.items[0].directories.len(), 2);

            // P3: the outer index can track a file ignored by the inner repository,
            // even when the scan starts at the inner repository.
            let outer_key = (
                PathBuf::from("/code/mono"),
                PathBuf::from("/code/mono/packages/sub/node_modules"),
            );
            git_rc
                .borrow_mut()
                .tracked_dirs
                .insert(outer_key.clone(), Ok(true));
            let nested = scan_roots_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code/mono/packages/sub")],
                &opts,
            )
            .unwrap();
            let tracked = |item: &PruneItemDoc| {
                item.reasons
                    .iter()
                    .any(|r| r.code == PruneReason::TrackedFiles)
            };
            assert!(tracked(&nested.items[0]));

            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "multi-repo-step9".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };

            let refused = apply_plan_with_options(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(tracked(&refused.report.items[0]));
            assert!(journal.records.is_empty());
            git_rc
                .borrow_mut()
                .tracked_dirs
                .insert(outer_key, Ok(false));

            let git_for_hook = git_rc.clone();
            let mut hook = |pt: ApplyFaultPoint<'_>| {
                if let ApplyFaultPoint::AfterDeletingRecord { .. } = pt {
                    // Only the SECOND enclosing repo has a missing tracked file after delete!
                    git_for_hook.borrow_mut().statuses.insert(
                        PathBuf::from("/code/mono/packages/sub"),
                        Ok(StatusReport {
                            modified_count: 1,
                            ..StatusReport::default()
                        }),
                    );
                }
                FaultAction::Continue
            };

            let out = apply_plan_with_hooks(
                fs.as_ref(),
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
                &mut hook,
            )
            .unwrap();
            assert!(out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Failed));
            assert_eq!(
                count_final_records(&journal, "multi-repo-step9", &plan.items[0].id),
                vec![JournalRecordKind::Failed]
            );
        }

        // 2. CargoTarget signature recheck uses pinned parent_dir without calling `fs.open_root(parent)`.
        {
            let base = Rc::new(FakeSafeFs::new());
            base.add_dir(Path::new("/code"), 1, 1000, 100);
            base.add_dir(Path::new("/code/crate_a"), 1, 1000, 100);
            base.add_file(
                Path::new("/code/crate_a/Cargo.toml"),
                1,
                1000,
                100,
                b"[package]\nname = \"a\"\nversion = \"0.1.0\"\n".to_vec(),
            );
            base.add_file(
                Path::new("/code/crate_a/Cargo.lock"),
                1,
                1000,
                100,
                b"# lock\n".to_vec(),
            );
            base.add_dir(Path::new("/code/crate_a/target"), 1, 1000, 100);
            base.add_file(
                Path::new("/code/crate_a/target/CACHEDIR.TAG"),
                1,
                1000,
                100,
                b"Signature: 8a477f597d28d172789f06886806bc55\n".to_vec(),
            );
            base.add_file(
                Path::new("/code/crate_a/target/.rustc_info.json"),
                1,
                1000,
                100,
                br#"{"rustc_fingerprint":1}"#.to_vec(),
            );
            base.add_file(
                Path::new("/code/crate_a/target/.cargo-lock"),
                1,
                1000,
                100,
                b"".to_vec(),
            );
            base.add_dir(Path::new("/code/crate_a/target/debug"), 1, 1000, 100);
            base.add_dir(
                Path::new("/code/crate_a/target/debug/.fingerprint"),
                1,
                1000,
                100,
            );
            base.add_file(
                Path::new("/code/crate_a/target/debug/bin"),
                1,
                1000,
                100,
                b"elf".to_vec(),
            );

            let git = FakeGitInspector::new();
            let handles = FakeHandleProbe::default();
            let live = EmptyLiveRuns;
            let opts = base_scan_opts();

            let plan = scan_roots_with_options(
                base.as_ref(),
                &handles,
                &git,
                &live,
                &[PathBuf::from("/code")],
                &opts,
            )
            .unwrap();
            assert_eq!(plan.totals.remove_count, 1);
            assert_eq!(plan.items[0].kind, ArtifactKind::CargoTarget);

            // Directly verify `recheck_artifact_signature` for CargoTarget uses the passed
            // `parent_dir` descriptor and makes ZERO `fs.open_root` calls.
            let sig_hooked = HookedSafeFs::new(base.clone());
            let parent_dir = base.open_root(Path::new("/code/crate_a")).unwrap();
            let target_dir = base
                .open_dir_beneath(&parent_dir, Path::new("target"))
                .unwrap();
            let mut sig_reasons = Vec::new();
            let owner = recheck_artifact_signature(
                &sig_hooked,
                ArtifactKind::CargoTarget,
                Path::new("/code/crate_a/target"),
                &parent_dir,
                &target_dir,
                &[PathBuf::from("/code/crate_a/target")],
                &mut sig_reasons,
            );
            assert_eq!(owner, Some(PathBuf::from("/code/crate_a")));
            assert!(
                sig_reasons.is_empty(),
                "unexpected reasons: {sig_reasons:?}"
            );
            assert!(
                sig_hooked.recorded_open_roots.lock().unwrap().is_empty(),
                "recheck_artifact_signature(CargoTarget) must not call fs.open_root; got {:?}",
                sig_hooked.recorded_open_roots.lock().unwrap()
            );

            let hooked = HookedSafeFs::new(base.clone());
            let mut journal = FakeJournal::default();
            let apply_opts = ApplyOptions {
                apply_id: "cargo-pinned".to_owned(),
                roots: vec![PathBuf::from("/code")],
                scan_options: opts,
            };
            let out = apply_plan_with_options(
                &hooked,
                &handles,
                &git,
                &live,
                &mut journal,
                &plan,
                &apply_opts,
            )
            .unwrap();
            assert!(!out.any_issue);
            assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Removed));
        }
    }
}
