//! Artifact and worktree discovery scanner and safety rule evaluator (section 3.5; Milestone 9).
//!
//! All filesystem reads inside scanned trees go exclusively through `SafeFs`.
//! Dry runs never modify anything on disk (invariant P1).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use runleash_core::paths::{
    PathMatchOptions, chain_contains, components_inside, is_inside_for_deletion,
    is_inside_for_protection, path_components_inside, relative_components,
};
use runleash_core::reason::{ArtifactKind, PruneDecision, PruneReason};
use runleash_core::schema::PRUNE_SCHEMA_V1;
use runleash_core::schema::prune::{
    PruneDirDoc, PruneItemDoc, PruneModeDoc, PruneReasonEntry, PruneRepoDoc, PruneReport,
};
use runleash_core::traits::{
    FileId, FileKind, GitInspector, HandleKind, HandleProbe, HandleUse, LiveRuns, ProcInfo,
    RepoIdentity, ResolvedPath, SafeFs, WorktreeInfo,
};

pub use crate::activity::ScanActivity;
use crate::activity::{Activity, format_activity};
use crate::graph::{DependencyGraph, ResolvedDependencyGraph};
use crate::plan::compute_totals;
use crate::repo::enclosing_repositories;
use crate::signatures::SignatureOutcome;
use crate::signatures::cache::inspect_cache;
use crate::signatures::cargo_target::inspect_cargo_target;
use crate::signatures::node_modules::{NodeModulesOutcome, inspect_node_modules};
use crate::signatures::venv::inspect_venv;
use crate::{encode_path_doc, fnv1a_64, read_dir_sorted};

/// Default artifact kinds scanned when `--kind` is not provided (`worktree` is excluded).
pub const DEFAULT_ARTIFACT_KINDS: &[ArtifactKind] = &[
    ArtifactKind::Venv,
    ArtifactKind::NodeModules,
    ArtifactKind::CargoTarget,
    ArtifactKind::Cache,
];

/// Exact top-level directories that are refused as scan roots, while subdirectories are allowed.
const FORBIDDEN_EXACT_ROOTS: &[&str] = &[
    "/",
    "/home",
    "/Users",
    "/Volumes",
    "/tmp",
    "/private",
    "/private/tmp",
    "/var",
    "/private/var",
    "/opt",
    "/srv",
    "/snap",
];

/// System directory subtrees refused as scan roots (both the directory and anything inside it).
const FORBIDDEN_SYSTEM_TREES: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr",
    "/lib",
    "/lib64",
    "/etc",
    "/private/etc",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/root",
    "/run",
    "/System",
    "/Library",
    "/Applications",
    "/cores",
];

/// Known shells, interpreters, compilers, build tools, test runners, and editors whose
/// unreadable handles cause `CHECK_FAILED` rather than a warning (section 5.8).
const CRITICAL_PROCESS_NAMES: &[&str] = &[
    // Shells
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ash",
    "csh",
    "tcsh",
    "ksh",
    "nu",
    "nushell",
    // Interpreters
    "python",
    "node",
    "nodejs",
    "bun",
    "deno",
    "ruby",
    "perl",
    "php",
    "java",
    "dotnet",
    "elixir",
    "erl",
    "beam",
    "beam.smp",
    "lua",
    "julia",
    // Compilers, build tools, package managers
    "rustc",
    "cargo",
    "cc",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "lld",
    "ld",
    "swift",
    "swiftc",
    "xcodebuild",
    "go",
    "tsc",
    "esbuild",
    "swc",
    "webpack",
    "vite",
    "turbo",
    "nx",
    "make",
    "gmake",
    "cmake",
    "ninja",
    "bazel",
    "gradle",
    "mvn",
    "npm",
    "pnpm",
    "yarn",
    "pip",
    "uv",
    "poetry",
    "pdm",
    "rye",
    "ruff",
    "mypy",
    "eslint",
    // Test runners
    "pytest",
    "jest",
    "vitest",
    "mocha",
    "playwright",
    "cypress",
    "nextest",
    "cargo-nextest",
    // Editors and language servers
    "vim",
    "nvim",
    "vi",
    "emacs",
    "nano",
    "code",
    "code helper",
    "cursor",
    "zed",
    "idea",
    "pycharm",
    "goland",
    "rustrover",
    "clion",
    "webstorm",
    "sublime_text",
    "rust-analyzer",
    "pyright",
    "basedpyright",
    "typescript-language-server",
    "tsserver",
    "gopls",
    "clangd",
    "pylsp",
    "jedi-language-server",
];

/// Full options controlling a `runleash prune` scan.
#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub kinds: Vec<ArtifactKind>,
    pub older_than: Duration,
    pub min_size_bytes: u64,
    pub keep: Vec<PathBuf>,
    /// Invocation-local protections from recovery, which may include missing paths.
    pub recovery_keep: Vec<PathBuf>,
    /// Independent activity readings captured before interactive confirmation.
    pub approved_activity: Option<Arc<ScanActivity>>,
    pub consumer_roots: Vec<PathBuf>,
    pub agent_names: Vec<String>,
    pub current_uid: u32,
    pub now_utc_ns: i128,
    pub home_dir: Option<PathBuf>,
    pub caller_ancestors: HashSet<i32>,
    pub unreadable_exe_names: HashMap<i32, OsString>,
    pub interrupted_warnings: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
            .unwrap_or(0);
        Self {
            kinds: DEFAULT_ARTIFACT_KINDS.to_vec(),
            older_than: Duration::from_secs(7 * 24 * 60 * 60),
            min_size_bytes: 1024 * 1024,
            keep: Vec::new(),
            recovery_keep: Vec::new(),
            approved_activity: None,
            consumer_roots: Vec::new(),
            agent_names: vec![
                "claude".to_owned(),
                "codex".to_owned(),
                "cursor-agent".to_owned(),
                "gemini".to_owned(),
                "opencode".to_owned(),
                "aider".to_owned(),
            ],
            current_uid: 0,
            now_utc_ns: now_ns,
            home_dir: None,
            caller_ancestors: HashSet::new(),
            unreadable_exe_names: HashMap::new(),
            interrupted_warnings: Vec::new(),
        }
    }
}

/// Validates a single requested scan root against section 3.5.1 rules.
///
/// Refuses `/`, system directories, and the password-database home directory itself
/// (while allowing subdirectories of home). Returns the resolved root path on success.
pub fn validate_scan_root<F: SafeFs>(
    fs: &F,
    root: &Path,
    home_dir: Option<&Path>,
) -> Result<ResolvedPath, String> {
    if !root.is_absolute() {
        return Err(format!(
            "scan root `{}` must be an absolute path",
            root.to_string_lossy()
        ));
    }
    let resolved = fs.resolve(root).map_err(|err| {
        format!(
            "cannot resolve scan root `{}`: {err}",
            root.to_string_lossy()
        )
    })?;
    let dir = fs.open_root(&resolved.path).map_err(|err| {
        format!(
            "cannot open scan root `{}` as a directory: {err}",
            resolved.path.to_string_lossy()
        )
    })?;
    let root_id = fs.identity(&dir).map_err(|err| {
        format!(
            "cannot inspect scan root `{}`: {err}",
            resolved.path.to_string_lossy()
        )
    })?;
    let opts = PathMatchOptions::platform_default();

    for exact in FORBIDDEN_EXACT_ROOTS {
        let forbidden = Path::new(exact);
        let exact_resolved = ResolvedPath {
            path: forbidden.to_path_buf(),
            ids: Vec::new(),
        };
        if components_inside(&resolved, &exact_resolved, opts)
            && components_inside(&exact_resolved, &resolved, opts)
        {
            return Err(format!(
                "refusing scan root `{}`: scanning `/` or top-level system directories is not allowed",
                resolved.path.to_string_lossy()
            ));
        }
    }

    for sys_tree in FORBIDDEN_SYSTEM_TREES {
        let sys_resolved = ResolvedPath {
            path: PathBuf::from(sys_tree),
            ids: Vec::new(),
        };
        if components_inside(&resolved, &sys_resolved, opts) {
            return Err(format!(
                "refusing scan root `{}`: system directory `{sys_tree}` cannot be scanned",
                resolved.path.to_string_lossy()
            ));
        }
    }

    if let Some(home) = home_dir {
        if let Ok(resolved_home) = fs.resolve(home) {
            let same_path = components_inside(&resolved, &resolved_home, opts)
                && components_inside(&resolved_home, &resolved, opts);
            let same_id = resolved_home.ids.first() == Some(&root_id);
            if same_path || same_id {
                return Err(format!(
                    "refusing scan root `{}`: the home directory itself cannot be scanned; pass a subdirectory such as `{}/code` instead",
                    resolved.path.to_string_lossy(),
                    resolved_home.path.to_string_lossy()
                ));
            }
        }
    }

    Ok(resolved)
}

/// Scans requested roots with default options without modifying anything outside state (invariant P1).
pub fn scan_roots<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    roots: &[PathBuf],
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    scan_roots_with_options(fs, handles, git, live_runs, roots, &ScanOptions::default())
}

/// Scans requested roots using `options` and produces a dry-run `runleash.prune/v1` plan.
pub fn scan_roots_with_options<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    roots: &[PathBuf],
    options: &ScanOptions,
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    scan_inner(fs, handles, git, live_runs, roots, options, None)
}

/// Scan once before confirmation and retain exact activity readings independently
/// of any serialized plan, including members folded into worktrees.
pub fn scan_roots_for_apply<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    roots: &[PathBuf],
    options: &mut ScanOptions,
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    let mut activity = ScanActivity::default();
    let plan = scan_inner(
        fs,
        handles,
        git,
        live_runs,
        roots,
        options,
        Some(&mut activity),
    )?;
    options.approved_activity = Some(Arc::new(activity));
    Ok(plan)
}

fn scan_inner<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    roots: &[PathBuf],
    options: &ScanOptions,
    mut activity: Option<&mut ScanActivity>,
) -> io::Result<PruneReport>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    let opts = PathMatchOptions::platform_default();
    let mut warnings = options.interrupted_warnings.clone();
    let mut global_check_errors: Vec<String> = Vec::new();

    // 1. Validate and resolve every requested scan root, holding its descriptor open.
    let mut resolved_roots: Vec<ResolvedPath> = Vec::new();
    let mut open_roots: Vec<(ResolvedPath, F::Dir)> = Vec::new();
    let mut seen_root_ids: HashSet<FileId> = HashSet::new();

    for root in roots {
        let resolved = validate_scan_root(fs, root, options.home_dir.as_deref())
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        let dir = fs.open_root(&resolved.path)?;
        let id = fs.identity(&dir)?;
        if resolved.ids.first().copied() != Some(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "scan root `{}` changed identity while opening",
                    resolved.path.to_string_lossy()
                ),
            ));
        }
        if seen_root_ids.insert(id) {
            resolved_roots.push(resolved.clone());
            open_roots.push((resolved, dir));
        }
    }

    // 2. Resolve `--keep` paths and `consumer_roots` (warning on nonexistent paths in dry run).
    let mut keep_resolved: Vec<ResolvedPath> = Vec::new();
    for keep_path in &options.keep {
        match fs.resolve(keep_path) {
            Ok(res) => {
                if res.ids.len() != res.path.components().count() {
                    warnings.push(format!(
                        "keep path `{}` does not exist",
                        keep_path.to_string_lossy()
                    ));
                }
                keep_resolved.push(res);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                warnings.push(format!(
                    "keep path `{}` does not exist",
                    keep_path.to_string_lossy()
                ));
            }
            Err(err) => {
                global_check_errors.push(format!(
                    "failed to resolve keep path `{}`: {err}",
                    keep_path.to_string_lossy()
                ));
            }
        }
    }

    for path in &options.recovery_keep {
        match fs.resolve(path) {
            Ok(resolved) => keep_resolved.push(resolved),
            Err(err) => global_check_errors.push(format!(
                "failed to resolve protected recovery path {}: {err}",
                path.display()
            )),
        }
    }

    let mut valid_consumer_roots: Vec<PathBuf> = Vec::new();
    for cr in &options.consumer_roots {
        match fs.resolve(cr) {
            Ok(res) if res.ids.len() == res.path.components().count() => {
                valid_consumer_roots.push(res.path);
            }
            Ok(_) => {
                let message = format!("consumer_roots path `{}` does not exist", cr.display());
                warnings.push(message.clone());
                global_check_errors.push(message);
            }
            Err(err) => {
                global_check_errors.push(format!(
                    "failed to resolve consumer_roots path `{}`: {err}",
                    cr.to_string_lossy()
                ));
            }
        }
    }

    // 3. First discovery pass over requested roots: find worktree roots, artifacts,
    //    custom Cargo target-dirs, and leftover `.runleash-trash-*` directories.
    let mut discovery = DiscoveryState::default();
    let mut enclosing_repo_errors: HashMap<PathBuf, String> = HashMap::new();
    for (root_res, root_dir) in &open_roots {
        // Also check if this scan root sits inside an enclosing repository above it.
        // Any identity verification failure (submodule, forged/symlink .git, wrong owner)
        // must fail closed for all candidates under this root.
        match enclosing_repositories(fs, &root_res.path, options.current_uid) {
            Ok(repos) => discovery
                .enclosing_repo_roots
                .extend(repos.into_iter().map(|repo| repo.worktree_root)),
            Err(err) => {
                enclosing_repo_errors.insert(root_res.path.clone(), err.to_string());
            }
        }
        discover_in_dir(
            fs,
            root_res,
            root_dir,
            &root_res.path,
            root_dir,
            true,
            &mut discovery,
            &mut warnings,
        );
    }

    // 4. Verify discovered & enclosing repositories and collect all registered worktrees
    //    for the dependency graph (section 3.5.4) and prunable worktree warnings (section 3.5.5).
    let mut repo_identities: HashMap<PathBuf, Result<RepoIdentity, String>> = HashMap::new();
    let mut repo_worktrees: HashMap<PathBuf, Result<Vec<WorktreeInfo>, String>> = HashMap::new();
    let mut registered_wt_paths: BTreeSet<PathBuf> = BTreeSet::new();

    let all_repo_roots: BTreeSet<PathBuf> = discovery
        .worktree_roots
        .iter()
        .chain(discovery.enclosing_repo_roots.iter())
        .cloned()
        .collect();

    for repo_root in &all_repo_roots {
        match git.verify_identity(repo_root) {
            Ok(id) => {
                match git.worktrees(&id.worktree_root) {
                    Ok(wts) => {
                        for wt in &wts {
                            if wt.is_prunable {
                                warnings.push(format!(
                                    "registered worktree `{}` is missing on disk; run `git -C {} worktree prune`",
                                    wt.path.to_string_lossy(),
                                    id.worktree_root.to_string_lossy()
                                ));
                            } else if !wt.is_bare {
                                registered_wt_paths.insert(wt.path.clone());
                            }
                        }
                        repo_worktrees.insert(id.common_dir.clone(), Ok(wts));
                    }
                    Err(err) => {
                        global_check_errors.push(format!(
                            "failed to enumerate worktree consumers for {}: {err}",
                            id.worktree_root.display()
                        ));
                        repo_worktrees.insert(id.common_dir.clone(), Err(err.to_string()));
                    }
                }
                repo_identities.insert(repo_root.clone(), Ok(id));
            }
            Err(err) => {
                repo_identities.insert(repo_root.clone(), Err(err.to_string()));
            }
        }
    }

    for (root_path, err_msg) in enclosing_repo_errors {
        repo_identities.insert(root_path, Err(err_msg));
    }

    // 5. Build and resolve the dependency graph across requested roots, registered worktrees,
    //    and configured `consumer_roots` (section 3.5.4).
    let mut graph_roots: Vec<PathBuf> = resolved_roots.iter().map(|r| r.path.clone()).collect();
    graph_roots.extend(registered_wt_paths.iter().cloned());
    graph_roots.extend(valid_consumer_roots.iter().cloned());
    let graph = DependencyGraph::build(fs, &graph_roots).and_then(|g| g.resolve(fs));
    let resolved_graph = match graph {
        Ok(graph) => graph,
        Err(err) => {
            let message = format!("failed to build dependency graph: {err}");
            warnings.push(message.clone());
            global_check_errors.push(message);
            ResolvedDependencyGraph::default()
        }
    };

    // Ensure any custom Cargo `build.target-dir` discovered in `.cargo/config.toml` inside a
    // scanned root is also registered as a `cargo-target` candidate (even if not named `target`).
    register_custom_cargo_targets(
        fs,
        &resolved_roots,
        &resolved_graph.cargo_target_dirs,
        &mut discovery,
        opts,
    );

    // 6. One pass of `HandleProbe` and `LiveRuns` across all roots + owning projects.
    let mut handle_roots: Vec<PathBuf> = resolved_roots.iter().map(|r| r.path.clone()).collect();
    for cand in &discovery.artifacts {
        if let Some(owner) = &cand.owning_project {
            if !handle_roots.contains(owner) {
                handle_roots.push(owner.clone());
            }
        }
    }
    for repo_root in &all_repo_roots {
        if !handle_roots.contains(repo_root) {
            handle_roots.push(repo_root.clone());
        }
    }

    let (handle_uses, handle_error, critical_unreadable) = match handles.users_of(&handle_roots) {
        Ok(report) => {
            let mut critical = Vec::new();
            for proc_info in &report.unreadable {
                if is_critical_unreadable_proc(
                    proc_info,
                    &options.agent_names,
                    &options.unreadable_exe_names,
                ) {
                    critical.push(format!(
                        "pid {} {}",
                        proc_info.id.pid,
                        display_proc_name(proc_info, &options.unreadable_exe_names)
                    ));
                } else {
                    warnings.push(format!(
                        "could not inspect open handles of pid {} ({})",
                        proc_info.id.pid,
                        display_proc_name(proc_info, &options.unreadable_exe_names)
                    ));
                }
            }
            let mut resolved_uses = Vec::with_capacity(report.uses.len());
            for u in report.uses {
                let resolved = match fs.resolve(&u.path) {
                    Ok(r) => Some(r),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                    Err(err) => {
                        global_check_errors.push(format!(
                            "failed to resolve open handle path `{}`: {err}",
                            u.path.to_string_lossy()
                        ));
                        None
                    }
                };
                resolved_uses.push(ResolvedHandleUse {
                    handle: u,
                    resolved,
                });
            }
            (resolved_uses, None, critical)
        }
        Err(err) => (
            Vec::new(),
            Some(format!("open-handle probe failed: {err}")),
            Vec::new(),
        ),
    };

    let (live_run_cwds, live_runs_error) = match live_runs.working_directories() {
        Ok(cwds) => {
            let mut resolved_cwds = Vec::with_capacity(cwds.len());
            let mut resolve_err = None;
            for cwd in cwds {
                match fs.resolve(&cwd) {
                    Ok(r) => resolved_cwds.push(r),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        resolve_err = Some(format!(
                            "failed to resolve live run cwd `{}`: {err}",
                            cwd.to_string_lossy()
                        ));
                    }
                }
            }
            (resolved_cwds, resolve_err)
        }
        Err(err) => (
            Vec::new(),
            Some(format!("failed to read live run directories: {err}")),
        ),
    };

    let eval_ctx = EvalContext {
        open_roots: &open_roots,
        keep_resolved: &keep_resolved,
        resolved_graph: &resolved_graph,
        repo_identities: &repo_identities,
        repo_worktrees: &repo_worktrees,
        handle_uses: &handle_uses,
        handle_error: handle_error.as_deref(),
        critical_unreadable: &critical_unreadable,
        live_run_cwds: &live_run_cwds,
        live_runs_error: live_runs_error.as_deref(),
        global_check_errors: &global_check_errors,
        options,
        opts,
    };

    // 7a. Evaluate EVERY artifact candidate (independent of `--kind` and `--min-size`,
    //     because worktree `IGNORED_FILES` needs to know which artifacts inside it pass!).
    let mut evaluated_artifacts: Vec<EvaluatedArtifact> = Vec::new();
    for cand in &discovery.artifacts {
        let eval = evaluate_artifact(fs, git, cand, &eval_ctx, activity.as_deref_mut());
        evaluated_artifacts.push(eval);
    }

    // 7b. Evaluate worktree candidates if `--kind` includes `worktree`.
    let want_worktrees = options.kinds.contains(&ArtifactKind::Worktree);
    let mut evaluated_worktrees: Vec<EvaluatedWorktree> = Vec::new();
    if want_worktrees {
        for wt_path in &discovery.worktree_roots {
            let eval = evaluate_worktree(
                fs,
                git,
                wt_path,
                &evaluated_artifacts,
                &eval_ctx,
                activity.as_deref_mut(),
            );
            evaluated_worktrees.push(eval);
        }
    }

    // 7c. Fold artifacts inside selected (`REMOVE`) worktrees into the worktree item
    //     (section 3.5.5) and filter the remaining items by `--kind` and `--min-size`.
    let selected_worktree_dirs: Vec<ResolvedPath> = evaluated_worktrees
        .iter()
        .filter(|w| w.doc.decision == PruneDecision::Remove)
        .map(|w| w.resolved.clone())
        .collect();

    let mut final_items: Vec<PruneItemDoc> = Vec::new();

    for wt in evaluated_worktrees {
        final_items.push(wt.doc);
    }

    for art in evaluated_artifacts {
        if !options.kinds.contains(&art.doc.kind) {
            continue;
        }
        // Artifacts inside a selected worktree are part of the worktree item and are
        // not listed separately (section 3.5.5).
        let inside_selected_wt = selected_worktree_dirs.iter().any(|wt_res| {
            art.dir_resolved
                .iter()
                .all(|d| is_inside_for_protection(d, wt_res, opts))
        });
        if inside_selected_wt {
            continue;
        }
        if art.doc.allocated_bytes < options.min_size_bytes {
            continue;
        }
        final_items.push(art.doc);
    }

    // Deterministic ordering: REMOVE items first, then KEEP items, sorted by path.
    final_items.sort_by(|a, b| {
        let da = usize::from(a.decision != PruneDecision::Remove);
        let db = usize::from(b.decision != PruneDecision::Remove);
        da.cmp(&db).then_with(|| a.path.cmp(&b.path))
    });

    let totals = compute_totals(&final_items, None);

    let mut limitations = vec![
        "Consumers outside the scanned roots cannot be detected.".to_owned(),
        "Processes of other users cannot be inspected for open handles.".to_owned(),
    ];
    if want_worktrees {
        limitations.push(
            "Removing a worktree deletes its regenerable artifacts before final Git checks; if the worktree changes during apply, it is kept while artifacts may already be gone."
                .to_owned(),
        );
    }

    warnings.sort();
    warnings.dedup();

    Ok(PruneReport {
        schema: PRUNE_SCHEMA_V1.to_owned(),
        mode: PruneModeDoc::DryRun,
        roots: resolved_roots
            .iter()
            .map(|r| r.path.to_string_lossy().into_owned())
            .collect(),
        items: final_items,
        totals,
        limitations,
        warnings,
    })
}

/// Raw artifact candidate gathered during discovery.
#[derive(Clone, Debug)]
struct DiscoveredArtifact {
    kind: ArtifactKind,
    primary_path: PathBuf,
    /// Every directory belonging to this item (1 for most kinds; >=1 for workspace `node-modules`).
    member_dirs: Vec<PathBuf>,
    /// Owning project or workspace root directory.
    owning_project: Option<PathBuf>,
    /// Signature check outcome (`Match` or `Refused`).
    signature: SignatureOutcome,
    /// For workspace `node-modules`, the workspace root to name if any member lies outside roots.
    workspace_root: Option<PathBuf>,
}

#[derive(Default)]
struct DiscoveryState {
    visited_dirs: HashSet<FileId>,
    worktree_roots: BTreeSet<PathBuf>,
    enclosing_repo_roots: BTreeSet<PathBuf>,
    artifacts: Vec<DiscoveredArtifact>,
    /// Deduplication keys for workspace `node-modules` groups `(workspace_root, lockfile)`.
    seen_nm_groups: HashSet<(PathBuf, PathBuf)>,
    /// Deduplication keys for refused workspace `node-modules` groups by workspace root.
    seen_refused_nm_workspaces: HashSet<PathBuf>,
    /// Member `node_modules` paths already accounted for by a discovered workspace group.
    seen_nm_members: HashSet<PathBuf>,
    /// Deduplication keys for single-directory artifacts by resolved path.
    seen_artifact_paths: HashSet<PathBuf>,
}

enum ClassifyOutcome {
    NotCandidate,
    Classified(Box<DiscoveredArtifact>),
    AlreadyAccountedFor,
}

#[allow(clippy::too_many_arguments)]
fn discover_in_dir<F: SafeFs>(
    fs: &F,
    scan_root: &ResolvedPath,
    scan_root_dir: &F::Dir,
    dir_path: &Path,
    dir: &F::Dir,
    is_scan_root: bool,
    state: &mut DiscoveryState,
    warnings: &mut Vec<String>,
) {
    let Ok(dir_id) = fs.identity(dir) else {
        return;
    };
    if !state.visited_dirs.insert(dir_id) {
        return;
    }

    let Ok(entries) = read_dir_sorted(fs, dir) else {
        return;
    };

    // Detect Git worktree / repository root (contains a `.git` entry of any kind).
    if entries.iter().any(|e| e.as_os_str() == OsStr::new(".git")) {
        state.worktree_roots.insert(dir_path.to_path_buf());
    }

    // Check whether this directory itself is an artifact candidate (only when not the scan root,
    // or even when the user passed the artifact directory itself as a scan root!).
    match try_classify_artifact_dir(fs, dir_path, dir, state) {
        ClassifyOutcome::Classified(cand) => {
            if state.seen_artifact_paths.insert(cand.primary_path.clone()) {
                state.artifacts.push(*cand);
            }
            // Do not descend inside a matched or refused artifact looking for nested artifacts.
            return;
        }
        ClassifyOutcome::AlreadyAccountedFor => {
            // Already represented by its workspace group; do not emit duplicate or descend.
            return;
        }
        ClassifyOutcome::NotCandidate => {}
    }

    let _ = (scan_root, scan_root_dir, is_scan_root);

    // Recurse into real child directories (never following symlinks!).
    for entry in entries {
        if entry == OsStr::new(".git") {
            continue;
        }
        if let Some(name_str) = entry.to_str() {
            if name_str.starts_with(".runleash-trash-") {
                warnings.push(format!(
                    "leftover trash directory `{}` from an earlier interrupted or failed apply",
                    dir_path.join(&entry).to_string_lossy()
                ));
                continue;
            }
        }
        let Ok(st) = fs.lstat_at(dir, &entry) else {
            continue;
        };
        if st.kind != FileKind::Directory {
            continue;
        }
        let Ok(child_dir) = fs.open_dir_beneath(dir, Path::new(&entry)) else {
            continue;
        };
        let child_path = dir_path.join(&entry);
        discover_in_dir(
            fs,
            scan_root,
            scan_root_dir,
            &child_path,
            &child_dir,
            false,
            state,
            warnings,
        );
    }
}

/// Attempts to classify `dir_path` against the 4 artifact signatures in priority order:
/// `venv` -> `node-modules` -> `cache` -> `cargo-target`.
fn try_classify_artifact_dir<F: SafeFs>(
    fs: &F,
    dir_path: &Path,
    dir: &F::Dir,
    state: &mut DiscoveryState,
) -> ClassifyOutcome {
    let dir_name = dir_path.file_name();
    let parent_path = dir_path.parent().map(Path::to_path_buf);

    // 1. Python virtual environments (`pyvenv.cfg` entry or named `.venv`/`venv`).
    if let Ok(outcome) = inspect_venv(fs, dir, dir_name) {
        match outcome {
            SignatureOutcome::NotCandidate => {}
            SignatureOutcome::Match(_) | SignatureOutcome::Refused(_) => {
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::Venv,
                    primary_path: dir_path.to_path_buf(),
                    member_dirs: vec![dir_path.to_path_buf()],
                    owning_project: parent_path,
                    signature: outcome,
                    workspace_root: None,
                }));
            }
        }
    }

    // 2. `node_modules` (standalone or grouped workspace).
    if dir_name == Some(OsStr::new("node_modules")) {
        if state.seen_nm_members.contains(dir_path) {
            return ClassifyOutcome::AlreadyAccountedFor;
        }
        match inspect_node_modules(fs, dir_path, dir) {
            Ok(NodeModulesOutcome::NotCandidate) => {}
            Ok(NodeModulesOutcome::Match(group)) => {
                for m in &group.member_dirs {
                    state.seen_nm_members.insert(m.clone());
                }
                let key = (group.workspace_root.clone(), group.lockfile.clone());
                if !state.seen_nm_groups.insert(key) {
                    return ClassifyOutcome::AlreadyAccountedFor;
                }
                remove_standalone_nm_members(state, &group.member_dirs);
                let root_nm = group.workspace_root.join("node_modules");
                let primary_path = if group.member_dirs.contains(&root_nm) {
                    root_nm
                } else {
                    group
                        .member_dirs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| dir_path.to_path_buf())
                };
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::NodeModules,
                    primary_path,
                    member_dirs: group.member_dirs,
                    owning_project: Some(group.workspace_root.clone()),
                    signature: SignatureOutcome::Match(group.signature),
                    workspace_root: Some(group.workspace_root),
                }));
            }
            Ok(NodeModulesOutcome::RefusedWorkspace {
                workspace_root,
                member_dirs,
                reason,
            }) => {
                for m in &member_dirs {
                    state.seen_nm_members.insert(m.clone());
                }
                if !state
                    .seen_refused_nm_workspaces
                    .insert(workspace_root.clone())
                {
                    return ClassifyOutcome::AlreadyAccountedFor;
                }
                remove_standalone_nm_members(state, &member_dirs);
                let root_nm = workspace_root.join("node_modules");
                let primary_path = if member_dirs.contains(&root_nm) {
                    root_nm
                } else {
                    member_dirs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| dir_path.to_path_buf())
                };
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::NodeModules,
                    primary_path,
                    member_dirs,
                    owning_project: Some(workspace_root.clone()),
                    signature: SignatureOutcome::Refused(reason),
                    workspace_root: Some(workspace_root),
                }));
            }
            Ok(NodeModulesOutcome::Refused(reason)) => {
                state.seen_nm_members.insert(dir_path.to_path_buf());
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::NodeModules,
                    primary_path: dir_path.to_path_buf(),
                    member_dirs: vec![dir_path.to_path_buf()],
                    owning_project: parent_path,
                    signature: SignatureOutcome::Refused(reason),
                    workspace_root: None,
                }));
            }
            Err(err) => {
                state.seen_nm_members.insert(dir_path.to_path_buf());
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::NodeModules,
                    primary_path: dir_path.to_path_buf(),
                    member_dirs: vec![dir_path.to_path_buf()],
                    owning_project: parent_path,
                    signature: SignatureOutcome::Refused(format!(
                        "failed to inspect node_modules: {err}"
                    )),
                    workspace_root: None,
                }));
            }
        }
    }

    // 3. Named test and linter caches (`.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `__pycache__`).
    if let Some(name) = dir_name {
        if let Ok(outcome) = inspect_cache(fs, dir, name) {
            match outcome {
                SignatureOutcome::NotCandidate => {}
                SignatureOutcome::Match(_) | SignatureOutcome::Refused(_) => {
                    return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                        kind: ArtifactKind::Cache,
                        primary_path: dir_path.to_path_buf(),
                        member_dirs: vec![dir_path.to_path_buf()],
                        owning_project: parent_path,
                        signature: outcome,
                        workspace_root: None,
                    }));
                }
            }
        }
    }

    // 4. Cargo target directory (`.rustc_info.json` present OR named `target` beside `Cargo.toml`).
    let (is_cargo_project_target, cargo_lock_path) = if let Some(parent) = parent_path.as_deref() {
        if let Ok(parent_dir) = fs.open_root(parent) {
            let has_cargo_toml = matches!(
                fs.lstat_at(&parent_dir, OsStr::new("Cargo.toml")),
                Ok(st) if st.kind == FileKind::Regular
            );
            let lock = match fs.lstat_at(&parent_dir, OsStr::new("Cargo.lock")) {
                Ok(st) if st.kind == FileKind::Regular => Some(parent.join("Cargo.lock")),
                _ => None,
            };
            (
                has_cargo_toml && dir_name == Some(OsStr::new("target")),
                lock,
            )
        } else {
            (false, None)
        }
    } else {
        (false, None)
    };

    if let Ok(outcome) =
        inspect_cargo_target(fs, dir, dir_name, is_cargo_project_target, cargo_lock_path)
    {
        match outcome {
            SignatureOutcome::NotCandidate => {}
            SignatureOutcome::Match(_) | SignatureOutcome::Refused(_) => {
                return ClassifyOutcome::Classified(Box::new(DiscoveredArtifact {
                    kind: ArtifactKind::CargoTarget,
                    primary_path: dir_path.to_path_buf(),
                    member_dirs: vec![dir_path.to_path_buf()],
                    owning_project: parent_path,
                    signature: outcome,
                    workspace_root: None,
                }));
            }
        }
    }

    ClassifyOutcome::NotCandidate
}

fn remove_standalone_nm_members(state: &mut DiscoveryState, member_dirs: &[PathBuf]) {
    let mut removed_paths = Vec::new();
    state.artifacts.retain(|existing| {
        let should_drop = existing.kind == ArtifactKind::NodeModules
            && existing.workspace_root.is_none()
            && member_dirs.contains(&existing.primary_path);
        if should_drop {
            removed_paths.push(existing.primary_path.clone());
        }
        !should_drop
    });
    for p in removed_paths {
        state.seen_artifact_paths.remove(&p);
    }
}

/// Ensures custom `build.target-dir` directories referenced by `.cargo/config.toml`
/// inside the scanned roots are registered as `cargo-target` candidates even if they
/// are missing `.rustc_info.json` (so they get a clear `SIGNATURE` refusal if invalid).
fn register_custom_cargo_targets<F: SafeFs>(
    fs: &F,
    resolved_roots: &[ResolvedPath],
    cargo_target_dirs: &[(PathBuf, PathBuf)],
    state: &mut DiscoveryState,
    opts: PathMatchOptions,
) {
    for (project_root, target_path) in cargo_target_dirs {
        let Ok(target_res) = fs.resolve(target_path) else {
            continue;
        };
        let inside_scan_root = resolved_roots
            .iter()
            .any(|r| is_inside_for_deletion(&target_res, r, opts));
        if !inside_scan_root {
            continue;
        }
        if state.seen_artifact_paths.contains(&target_res.path) {
            continue;
        }
        let Ok(target_dir) = fs.open_root(&target_res.path) else {
            continue;
        };
        let cargo_lock = fs.open_root(project_root).ok().and_then(|pd| {
            matches!(fs.lstat_at(&pd, OsStr::new("Cargo.lock")), Ok(st) if st.kind == FileKind::Regular)
                .then(|| project_root.join("Cargo.lock"))
        });
        if let Ok(outcome) = inspect_cargo_target(
            fs,
            &target_dir,
            target_res.path.file_name(),
            true,
            cargo_lock,
        ) {
            if !matches!(outcome, SignatureOutcome::NotCandidate)
                && state.seen_artifact_paths.insert(target_res.path.clone())
            {
                state.artifacts.push(DiscoveredArtifact {
                    kind: ArtifactKind::CargoTarget,
                    primary_path: target_res.path,
                    member_dirs: vec![target_path.clone()],
                    owning_project: Some(project_root.clone()),
                    signature: outcome,
                    workspace_root: None,
                });
            }
        }
    }
}

struct ResolvedHandleUse {
    handle: HandleUse,
    resolved: Option<ResolvedPath>,
}

struct EvalContext<'a, D> {
    open_roots: &'a [(ResolvedPath, D)],
    keep_resolved: &'a [ResolvedPath],
    resolved_graph: &'a ResolvedDependencyGraph,
    repo_identities: &'a HashMap<PathBuf, Result<RepoIdentity, String>>,
    repo_worktrees: &'a HashMap<PathBuf, Result<Vec<WorktreeInfo>, String>>,
    handle_uses: &'a [ResolvedHandleUse],
    handle_error: Option<&'a str>,
    critical_unreadable: &'a [String],
    live_run_cwds: &'a [ResolvedPath],
    live_runs_error: Option<&'a str>,
    global_check_errors: &'a [String],
    options: &'a ScanOptions,
    opts: PathMatchOptions,
}

struct EvaluatedArtifact {
    doc: PruneItemDoc,
    dir_resolved: Vec<ResolvedPath>,
    eligible: bool,
}

struct EvaluatedWorktree {
    doc: PruneItemDoc,
    resolved: ResolvedPath,
}

/// Evaluates all section 3.5.3 safety rules for one artifact candidate.
fn evaluate_artifact<F: SafeFs, G: GitInspector>(
    fs: &F,
    git: &G,
    cand: &DiscoveredArtifact,
    ctx: &EvalContext<'_, F::Dir>,
    activity: Option<&mut ScanActivity>,
) -> EvaluatedArtifact {
    let mut reasons: Vec<PruneReasonEntry> = Vec::new();

    for err in ctx.global_check_errors {
        push_reason(&mut reasons, PruneReason::CheckFailed, err.clone());
    }

    // 1. Signature outcome
    let rebuild = match &cand.signature {
        SignatureOutcome::Match(m) => Some(m.rebuild.clone()),
        SignatureOutcome::Refused(msg) => {
            push_reason(&mut reasons, PruneReason::Signature, msg.clone());
            None
        }
        SignatureOutcome::NotCandidate => {
            push_reason(
                &mut reasons,
                PruneReason::Signature,
                "directory does not match any artifact signature".to_owned(),
            );
            None
        }
    };

    // 2. Resolve each directory in the item, verify UNSAFE_PATH, MOUNT_BOUNDARY,
    //    NOT_OWNER, NESTED_REPO, and accumulate allocated_bytes & mtimes.
    let mut dir_docs: Vec<PruneDirDoc> = Vec::new();
    let mut dir_resolved: Vec<ResolvedPath> = Vec::new();
    let mut seen_inodes: HashSet<FileId> = HashSet::new();
    let mut total_allocated_bytes: u64 = 0;
    let mut git_dirs = Vec::new();
    let mut outside_member_found = false;

    for member_path in &cand.member_dirs {
        let resolved = match fs.resolve(member_path) {
            Ok(r) => r,
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!(
                        "failed to resolve `{}`: {err}",
                        member_path.to_string_lossy()
                    ),
                );
                continue;
            }
        };

        // Deletion permission requires BOTH resolved component match AND FileId match (section 3.5.3),
        // strict containment below a requested root (never deleting a scan root itself),
        // AND no symlink component below the matching requested root.
        let mut dir_handle_opt: Option<DirRef<'_, F::Dir>> = None;

        match find_root_for_deletion(&resolved, ctx.open_roots, ctx.opts) {
            RootMatch::Strict(idx) => {
                let (root, root_dir) = &ctx.open_roots[idx];
                match open_without_symlinks_from_root(fs, root, root_dir, &resolved.path, ctx.opts)
                {
                    Ok(handle) => {
                        dir_handle_opt = Some(handle);
                    }
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            PruneReason::UnsafePath,
                            format!(
                                "`{}` cannot be opened without following symlinks below `{}`: {err}",
                                resolved.path.to_string_lossy(),
                                root.path.to_string_lossy()
                            ),
                        );
                    }
                }
            }
            RootMatch::EqualsRoot(idx) => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    "artifact is a requested scan root, pass its parent instead".to_owned(),
                );
                dir_handle_opt = Some(DirRef::Borrowed(&ctx.open_roots[idx].1));
            }
            RootMatch::Outside => {
                outside_member_found = true;
                // Still open read-only to gather size/metadata for the report.
                dir_handle_opt = fs.open_root(&resolved.path).ok().map(DirRef::Owned);
            }
        }

        // Inspect entry stat from parent for device, inode, uid, mtime_ns.
        let entry_stat = stat_from_parent(fs, &resolved.path);
        match entry_stat {
            Ok((stat, parent_dev)) => {
                if stat.kind != FileKind::Directory {
                    push_reason(
                        &mut reasons,
                        PruneReason::UnsafePath,
                        format!(
                            "`{}` is not a real directory",
                            resolved.path.to_string_lossy()
                        ),
                    );
                }
                if let Some(pdev) = parent_dev {
                    if stat.id.device != pdev {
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
                if stat.uid != ctx.options.current_uid {
                    push_reason(
                        &mut reasons,
                        PruneReason::NotOwner,
                        format!(
                            "`{}` is owned by uid {}, expected {}",
                            resolved.path.to_string_lossy(),
                            stat.uid,
                            ctx.options.current_uid
                        ),
                    );
                }
                let (path_str, path_b64) = encode_path_doc(&resolved.path);
                dir_docs.push(PruneDirDoc {
                    path: path_str,
                    path_b64,
                    device: stat.id.device,
                    inode: stat.id.inode,
                    mtime_ns: stat.mtime_ns,
                });

                // Walk subtree via SafeFs: check mount points, nested `.git`, ownership, allocated bytes.
                if let Some(handle) = dir_handle_opt.as_ref() {
                    match fs.mounts_beneath(handle) {
                        Ok(mounts) if !mounts.is_empty() => {
                            let first = mounts[0].to_string_lossy();
                            push_reason(
                                &mut reasons,
                                PruneReason::MountBoundary,
                                format!("mount point `{first}` inside candidate"),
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
                        handle,
                        stat.id.device,
                        ctx.options.current_uid,
                        true,
                        &mut seen_inodes,
                    );
                    total_allocated_bytes =
                        total_allocated_bytes.saturating_add(walk.allocated_bytes);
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
            }
            Err(err) => {
                push_reason(
                    &mut reasons,
                    PruneReason::CheckFailed,
                    format!(
                        "failed to stat `{}`: {err}",
                        resolved.path.to_string_lossy()
                    ),
                );
            }
        }

        dir_resolved.push(resolved);
    }

    if outside_member_found {
        let msg = if let Some(ws_root) = &cand.workspace_root {
            format!(
                "workspace has member directories outside requested roots; pass workspace root `{}` instead",
                ws_root.to_string_lossy()
            )
        } else {
            "candidate lies outside the requested scan roots".to_owned()
        };
        push_reason(&mut reasons, PruneReason::UnsafePath, msg);
    }

    // 3. `--keep` protection (protects path, everything below it, and everything above it).
    check_keep_protection(&dir_resolved, ctx.keep_resolved, ctx.opts, &mut reasons);

    // 4. Enclosing Git repository check (`TRACKED_FILES`, repository identity, git activity mtimes)
    //    across every member directory of this candidate.
    let mut repo_doc: Option<PruneRepoDoc> = None;
    let mut enclosing_worktree_resolved: Option<ResolvedPath> = None;
    let mut seen_ok_repos: HashMap<PathBuf, Option<ResolvedPath>> = HashMap::new();
    for (d, identity) in checked_repositories(
        fs,
        &dir_resolved,
        ctx.options.current_uid,
        |root| {
            ctx.repo_identities
                .get(root)
                .cloned()
                .unwrap_or_else(|| Err("repository was not verified during discovery".to_owned()))
        },
        &mut reasons,
    ) {
        if !seen_ok_repos.contains_key(&identity.worktree_root) {
            git_dirs.push(identity.git_dir.clone());
            let wt_res = match fs.resolve(&identity.worktree_root) {
                Ok(r) => Some(r),
                Err(err) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to resolve enclosing repository: {err}"),
                    );
                    None
                }
            };
            seen_ok_repos.insert(identity.worktree_root.clone(), wt_res);
        }

        // The nearest index owns the displayed metadata. Every index protects the item.
        if repo_doc.is_none() {
            enclosing_worktree_resolved = seen_ok_repos
                .get(&identity.worktree_root)
                .cloned()
                .flatten();
            let (branch, head) =
                lookup_worktree_branch_head(fs, ctx, &identity.common_dir, &identity.worktree_root);
            let (root, root_b64) = encode_path_doc(&identity.worktree_root);
            repo_doc = Some(PruneRepoDoc {
                root,
                root_b64,
                branch,
                head,
                rescue_refs: Vec::new(),
            });
        }

        check_tracked_files(git, &identity.worktree_root, &d.path, &mut reasons);
    }

    // 5. Owning project resolution + manifest/lockfile mtimes for `last_activity` & `RECENT`.
    let base_owner_resolved =
        cand.owning_project
            .as_ref()
            .and_then(|path| match fs.resolve(path) {
                Ok(resolved) => Some(resolved),
                Err(err) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to resolve project {}: {err}", path.display()),
                    );
                    None
                }
            });
    let widest_enclosing = base_owner_resolved.as_ref().and_then(|base| {
        seen_ok_repos
            .values()
            .flatten()
            .filter(|wt| is_inside_for_protection(base, wt, ctx.opts))
            .min_by_key(|wt| wt.path.components().count())
            .cloned()
    });
    let owning_project_resolved = widest_enclosing
        .or_else(|| base_owner_resolved.clone())
        .or(enclosing_worktree_resolved);

    let signals = Activity::capture(
        fs,
        cand.kind,
        &dir_docs,
        cand.owning_project.as_deref(),
        git_dirs.iter().map(PathBuf::as_path),
    );
    let signals = check_activity(signals, &mut reasons);
    let newest_activity_ns = signals.newest();
    check_age_threshold(
        newest_activity_ns,
        ctx.options.now_utc_ns,
        ctx.options.older_than,
        &mut reasons,
    );

    // 6. Open handles (`IN_USE`), working directories (`PROJECT_IN_USE`), and `LiveRuns`.
    check_handles_and_live_runs(
        &dir_resolved,
        owning_project_resolved.as_ref(),
        false,
        ctx,
        &mut reasons,
    );

    // 7. External dependencies (`EXTERNAL_DEPENDENCY`).
    for dep in ctx.resolved_graph.external_dependents(
        cand.kind,
        &dir_resolved,
        base_owner_resolved.as_ref(),
        ctx.opts,
    ) {
        push_reason(&mut reasons, PruneReason::ExternalDependency, dep);
    }

    let eligible = reasons.is_empty();
    let decision = if eligible {
        PruneDecision::Remove
    } else {
        PruneDecision::Keep
    };

    let primary_resolved = dir_resolved
        .first()
        .map(|r| r.path.as_path())
        .unwrap_or(cand.primary_path.as_path());
    let (path_str, path_b64) = encode_path_doc(primary_resolved);
    let id = make_item_id(cand.kind, primary_resolved);
    if let Some(scan) = activity {
        scan.items.insert(id.clone(), signals);
    }

    let doc = PruneItemDoc {
        id,
        path: path_str,
        path_b64,
        kind: cand.kind,
        decision,
        reasons,
        allocated_bytes: total_allocated_bytes,
        last_activity: newest_activity_ns.and_then(format_activity),
        directories: dir_docs,
        repository: repo_doc,
        rebuild,
        result: None,
    };

    EvaluatedArtifact {
        doc,
        dir_resolved,
        eligible,
    }
}

/// Evaluates all section 3.5.3 and section 3.5.5 rules for one Git worktree candidate.
fn evaluate_worktree<F: SafeFs, G: GitInspector>(
    fs: &F,
    git: &G,
    wt_path: &Path,
    evaluated_artifacts: &[EvaluatedArtifact],
    ctx: &EvalContext<'_, F::Dir>,
    activity: Option<&mut ScanActivity>,
) -> EvaluatedWorktree {
    let mut reasons: Vec<PruneReasonEntry> = Vec::new();

    for err in ctx.global_check_errors {
        push_reason(&mut reasons, PruneReason::CheckFailed, err.clone());
    }

    let resolved = match fs.resolve(wt_path) {
        Ok(r) => r,
        Err(err) => {
            push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!(
                    "failed to resolve worktree `{}`: {err}",
                    wt_path.to_string_lossy()
                ),
            );
            let (path_str, path_b64) = encode_path_doc(wt_path);
            return EvaluatedWorktree {
                doc: PruneItemDoc {
                    id: make_item_id(ArtifactKind::Worktree, wt_path),
                    path: path_str,
                    path_b64,
                    kind: ArtifactKind::Worktree,
                    decision: PruneDecision::Keep,
                    reasons,
                    allocated_bytes: 0,
                    last_activity: None,
                    directories: Vec::new(),
                    repository: None,
                    rebuild: None,
                    result: None,
                },
                resolved: ResolvedPath {
                    path: wt_path.to_path_buf(),
                    ids: Vec::new(),
                },
            };
        }
    };

    check_outer_worktree_indexes(
        fs,
        git,
        &resolved.path,
        ctx.options.current_uid,
        &mut reasons,
    );

    // 1. Path & ownership & mount & nested-repo checks.
    let mut dir_docs = Vec::new();
    let mut total_allocated_bytes = 0u64;
    let mut git_dirs = Vec::new();

    let dir_handle_opt: Option<DirRef<'_, F::Dir>> =
        match find_root_for_deletion(&resolved, ctx.open_roots, ctx.opts) {
            RootMatch::Strict(idx) => {
                let (root, root_dir) = &ctx.open_roots[idx];
                match open_without_symlinks_from_root(fs, root, root_dir, &resolved.path, ctx.opts)
                {
                    Ok(h) => Some(h),
                    Err(err) => {
                        push_reason(
                            &mut reasons,
                            PruneReason::UnsafePath,
                            format!(
                                "worktree `{}` cannot be opened without symlinks below `{}`: {err}",
                                resolved.path.to_string_lossy(),
                                root.path.to_string_lossy()
                            ),
                        );
                        None
                    }
                }
            }
            RootMatch::EqualsRoot(idx) => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    "worktree is a requested scan root, pass its parent instead".to_owned(),
                );
                Some(DirRef::Borrowed(&ctx.open_roots[idx].1))
            }
            RootMatch::Outside => {
                push_reason(
                    &mut reasons,
                    PruneReason::UnsafePath,
                    "worktree lies outside the requested scan roots".to_owned(),
                );
                fs.open_root(&resolved.path).ok().map(DirRef::Owned)
            }
        };

    match stat_from_parent(fs, &resolved.path) {
        Ok((stat, parent_dev)) => {
            if let Some(pdev) = parent_dev {
                if stat.id.device != pdev {
                    push_reason(
                        &mut reasons,
                        PruneReason::MountBoundary,
                        "worktree is on a different filesystem from its parent".to_owned(),
                    );
                }
            }
            if stat.uid != ctx.options.current_uid {
                push_reason(
                    &mut reasons,
                    PruneReason::NotOwner,
                    format!(
                        "worktree is owned by uid {}, expected {}",
                        stat.uid, ctx.options.current_uid
                    ),
                );
            }
            let (path_str, path_b64) = encode_path_doc(&resolved.path);
            dir_docs.push(PruneDirDoc {
                path: path_str,
                path_b64,
                device: stat.id.device,
                inode: stat.id.inode,
                mtime_ns: stat.mtime_ns,
            });

            if let Some(handle) = dir_handle_opt.as_ref() {
                match fs.mounts_beneath(handle) {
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

                let mut seen_inodes = HashSet::new();
                // For a worktree, ignore its own top-level `.git` (check nested `.git` only at depth >= 1).
                let walk = walk_subtree_metrics(
                    fs,
                    handle,
                    stat.id.device,
                    ctx.options.current_uid,
                    false,
                    &mut seen_inodes,
                );
                total_allocated_bytes = walk.allocated_bytes;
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
        }
        Err(err) => {
            push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!("failed to stat worktree: {err}"),
            );
        }
    }

    // 2. `--keep` protection.
    let dir_slice = std::slice::from_ref(&resolved);
    check_keep_protection(dir_slice, ctx.keep_resolved, ctx.opts, &mut reasons);

    // 3. Git repository identity & section 3.5.5 worktree rules.
    let mut repo_doc: Option<PruneRepoDoc> = None;

    let identity_result: Result<RepoIdentity, String> = match ctx
        .repo_identities
        .get(&resolved.path)
        .or_else(|| ctx.repo_identities.get(wt_path))
    {
        Some(Ok(id)) => Ok(id.clone()),
        Some(Err(err_msg)) => Err(err_msg.clone()),
        None => git
            .verify_identity(&resolved.path)
            .map_err(|err| err.to_string()),
    };

    match identity_result {
        Ok(identity) => {
            if !identity.is_linked_worktree {
                push_reason(
                    &mut reasons,
                    PruneReason::MainWorktree,
                    "main worktree is never eligible for removal".to_owned(),
                );
            }

            git_dirs.push(identity.git_dir.clone());

            // Look up lock & main metadata from `git worktree list`.
            let mut wt_branch: Option<String> = None;
            let mut wt_head: Option<String> = None;

            match ctx.repo_worktrees.get(&identity.common_dir) {
                Some(Ok(wts)) => {
                    let matched = wts.iter().find(|info| {
                        fs.resolve(&info.path).is_ok_and(|r| {
                            components_inside(&r, &resolved, ctx.opts)
                                && components_inside(&resolved, &r, ctx.opts)
                        })
                    });
                    if let Some(info) = matched {
                        wt_branch = info.branch.clone();
                        wt_head = info.head.as_ref().map(|h| h.0.clone());
                        if (info.is_main || info.is_bare)
                            && !reasons.iter().any(|r| r.code == PruneReason::MainWorktree)
                        {
                            push_reason(
                                &mut reasons,
                                PruneReason::MainWorktree,
                                "main or bare worktree is never eligible for removal".to_owned(),
                            );
                        }
                        if info.is_locked {
                            let msg = match &info.lock_reason {
                                Some(r) if !r.is_empty() => format!("worktree is locked: {r}"),
                                _ => "worktree is locked with `git worktree lock`".to_owned(),
                            };
                            push_reason(&mut reasons, PruneReason::WorktreeLocked, msg);
                        }
                    } else if identity.is_linked_worktree {
                        push_reason(
                            &mut reasons,
                            PruneReason::CheckFailed,
                            "worktree is not listed by `git worktree list`".to_owned(),
                        );
                    }
                }
                Some(Err(err)) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to list worktrees: {err}"),
                    );
                }
                None => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        "worktree list unavailable for repository".to_owned(),
                    );
                }
            }

            // Inspect Git cleanliness, hidden changes, submodules, ignored files, and pushed state.
            match git.status(&identity.worktree_root) {
                Ok(status) => {
                    if wt_branch.is_none() {
                        wt_branch = status.branch.clone();
                    }
                    if wt_head.is_none() {
                        wt_head = status.head.as_ref().map(|h| h.0.clone());
                    }

                    if let Some(op) = &status.operation_in_progress {
                        push_reason(
                            &mut reasons,
                            PruneReason::OperationInProgress,
                            format!("Git `{op}` operation is in progress"),
                        );
                    }

                    if status.staged_count > 0
                        || status.modified_count > 0
                        || status.conflicted_count > 0
                        || status.untracked_count > 0
                    {
                        let mut parts = Vec::new();
                        if status.staged_count > 0 {
                            parts.push(format!("{} staged", status.staged_count));
                        }
                        if status.modified_count > 0 {
                            parts.push(format!("{} modified", status.modified_count));
                        }
                        if status.conflicted_count > 0 {
                            parts.push(format!("{} conflicted", status.conflicted_count));
                        }
                        if status.untracked_count > 0 {
                            parts.push(format!("{} untracked", status.untracked_count));
                        }
                        push_reason(
                            &mut reasons,
                            PruneReason::Dirty,
                            format!("worktree has uncommitted changes ({})", parts.join(", ")),
                        );
                    }

                    if !status.assume_unchanged_paths.is_empty()
                        || !status.skip_worktree_present_paths.is_empty()
                    {
                        let mut parts = Vec::new();
                        if !status.assume_unchanged_paths.is_empty() {
                            parts.push(format!(
                                "{} assume-unchanged",
                                status.assume_unchanged_paths.len()
                            ));
                        }
                        if !status.skip_worktree_present_paths.is_empty() {
                            parts.push(format!(
                                "{} skip-worktree",
                                status.skip_worktree_present_paths.len()
                            ));
                        }
                        push_reason(
                            &mut reasons,
                            PruneReason::HiddenChanges,
                            format!("index contains hidden change flags ({})", parts.join(", ")),
                        );
                    }

                    if !status.initialized_submodules.is_empty() {
                        let names: Vec<String> = status
                            .initialized_submodules
                            .iter()
                            .take(5)
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        push_reason(
                            &mut reasons,
                            PruneReason::Submodules,
                            format!("worktree has initialized submodules ({})", names.join(", ")),
                        );
                    }

                    if status.is_unborn || status.head.is_none() {
                        push_reason(
                            &mut reasons,
                            PruneReason::UnbornHead,
                            "worktree has an unborn HEAD with no commits".to_owned(),
                        );
                    } else {
                        match git.head_is_pushed(&identity.worktree_root) {
                            Ok(true) => {}
                            Ok(false) => {
                                push_reason(
                                    &mut reasons,
                                    PruneReason::UnpushedCommits,
                                    format!(
                                        "HEAD is not reachable from any local remote-tracking ref (checked offline; if squash-merged and remote branch deleted, remove manually with `git worktree remove {}`)",
                                        identity.worktree_root.to_string_lossy()
                                    ),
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

                    // Check ignored files against eligible artifacts inside this worktree (section 3.5.5).
                    let uncovered = find_uncovered_ignored_files(
                        fs,
                        &identity.worktree_root,
                        &status.ignored_paths,
                        evaluated_artifacts,
                        ctx.opts,
                    );
                    if !uncovered.is_empty() {
                        let shown: Vec<String> = uncovered
                            .iter()
                            .take(10)
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        let extra = if uncovered.len() > 10 {
                            format!(" (+{} more)", uncovered.len() - 10)
                        } else {
                            String::new()
                        };
                        push_reason(
                            &mut reasons,
                            PruneReason::IgnoredFiles,
                            format!(
                                "ignored files outside eligible artifacts: {}{extra}",
                                shown.join(", ")
                            ),
                        );
                    }
                }
                Err(err) => {
                    push_reason(
                        &mut reasons,
                        PruneReason::CheckFailed,
                        format!("failed to inspect worktree status: {err}"),
                    );
                }
            }

            let (root_str, root_b64) = encode_path_doc(&identity.worktree_root);
            repo_doc = Some(PruneRepoDoc {
                root: root_str,
                root_b64,
                branch: wt_branch,
                head: wt_head,
                rescue_refs: Vec::new(),
            });
        }
        Err(err_msg) => {
            push_reason(
                &mut reasons,
                PruneReason::CheckFailed,
                format!("repository check failed: {err_msg}"),
            );
        }
    }

    // 4. Age threshold (`RECENT`).
    let signals = Activity::capture(
        fs,
        ArtifactKind::Worktree,
        &dir_docs,
        Some(&resolved.path),
        git_dirs.iter().map(PathBuf::as_path),
    );
    let signals = check_activity(signals, &mut reasons);
    let newest_activity_ns = signals.newest();
    check_age_threshold(
        newest_activity_ns,
        ctx.options.now_utc_ns,
        ctx.options.older_than,
        &mut reasons,
    );

    // 5. Open handles & LiveRuns (NO caller-ancestor exemption for worktrees, section 3.5.3!).
    check_handles_and_live_runs(dir_slice, Some(&resolved), true, ctx, &mut reasons);

    // 6. External dependencies.
    for dep in
        ctx.resolved_graph
            .external_dependents(ArtifactKind::Worktree, dir_slice, None, ctx.opts)
    {
        push_reason(&mut reasons, PruneReason::ExternalDependency, dep);
    }

    let decision = if reasons.is_empty() {
        PruneDecision::Remove
    } else {
        PruneDecision::Keep
    };

    let (path_str, path_b64) = encode_path_doc(&resolved.path);
    let doc = PruneItemDoc {
        id: make_item_id(ArtifactKind::Worktree, &resolved.path),
        path: path_str,
        path_b64,
        kind: ArtifactKind::Worktree,
        decision,
        reasons,
        allocated_bytes: total_allocated_bytes,
        last_activity: newest_activity_ns.and_then(format_activity),
        directories: dir_docs,
        repository: repo_doc,
        rebuild: None,
        result: None,
    };

    if let Some(scan) = activity {
        scan.items.insert(doc.id.clone(), signals);
    }
    EvaluatedWorktree { doc, resolved }
}

/// Checks whether a symlink at `rel` beneath `worktree_root` lies inside an eligible artifact
/// using ONLY the symlink's own location (resolved parent + entry name), never following its target.
fn is_symlink_location_covered<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    rel: &Path,
    link_id: FileId,
    eligible_dirs: &[&ResolvedPath],
    opts: PathMatchOptions,
) -> bool {
    let Some(entry_name) = rel.file_name() else {
        return false;
    };
    let parent_full = match rel.parent() {
        Some(p) if !p.as_os_str().is_empty() => worktree_root.join(p),
        _ => worktree_root.to_path_buf(),
    };
    let Ok(resolved_parent) = fs.resolve(&parent_full) else {
        return false;
    };
    let mut ids = Vec::with_capacity(resolved_parent.ids.len() + 1);
    ids.push(link_id);
    ids.extend_from_slice(&resolved_parent.ids);
    let own_location = ResolvedPath {
        path: resolved_parent.path.join(entry_name),
        ids,
    };
    eligible_dirs
        .iter()
        .any(|art_dir| is_inside_for_protection(&own_location, art_dir, opts))
}

/// Checks whether every ignored path reported by `git status --ignored=matching` is covered
/// by an eligible artifact inside `worktree_root` (section 3.5.5).
fn find_uncovered_ignored_files<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    ignored_paths: &[PathBuf],
    evaluated_artifacts: &[EvaluatedArtifact],
    opts: PathMatchOptions,
) -> Vec<PathBuf> {
    if ignored_paths.is_empty() {
        return Vec::new();
    }

    let eligible_dirs: Vec<&ResolvedPath> = evaluated_artifacts
        .iter()
        .filter(|a| a.eligible)
        .flat_map(|a| a.dir_resolved.iter())
        .collect();

    let mut uncovered = Vec::new();
    let wt_dir = fs.open_root(worktree_root).ok();

    for raw_rel in ignored_paths {
        let rel_str = raw_rel.to_string_lossy();
        let trimmed = rel_str.trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let rel = PathBuf::from(trimmed);

        let Some(root_d) = wt_dir.as_ref() else {
            uncovered.push(rel);
            continue;
        };

        // Always inspect via `lstat` FIRST so symlinks are never followed into an eligible artifact.
        let Ok(st) = lstat_relative(fs, root_d, &rel) else {
            uncovered.push(rel);
            continue;
        };

        if st.kind == FileKind::Symlink {
            if !is_symlink_location_covered(fs, worktree_root, &rel, st.id, &eligible_dirs, opts) {
                uncovered.push(rel);
            }
            continue;
        }

        let full = worktree_root.join(&rel);
        let Ok(resolved_ign) = fs.resolve(&full) else {
            uncovered.push(rel);
            continue;
        };

        // If this ignored file or directory itself lies inside an eligible artifact, it is covered.
        if eligible_dirs
            .iter()
            .any(|art_dir| is_inside_for_protection(&resolved_ign, art_dir, opts))
        {
            continue;
        }

        // If it is a directory (e.g. an ignored parent dir containing only eligible artifacts),
        // walk it via SafeFs without following symlinks to check if any entry inside is uncovered.
        if st.kind == FileKind::Directory {
            if let Ok(sub_d) = fs.open_dir_beneath(root_d, &rel) {
                collect_uncovered_in_dir(
                    fs,
                    worktree_root,
                    &rel,
                    &sub_d,
                    &eligible_dirs,
                    opts,
                    &mut uncovered,
                );
                continue;
            }
        }

        uncovered.push(rel);
    }

    uncovered.sort();
    uncovered.dedup();
    uncovered
}

fn collect_uncovered_in_dir<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    rel_dir: &Path,
    dir: &F::Dir,
    eligible_dirs: &[&ResolvedPath],
    opts: PathMatchOptions,
    uncovered: &mut Vec<PathBuf>,
) {
    if uncovered.len() >= 16 {
        return;
    }
    let Ok(entries) = read_dir_sorted(fs, dir) else {
        uncovered.push(rel_dir.to_path_buf());
        return;
    };
    for name in entries {
        if uncovered.len() >= 16 {
            return;
        }
        let child_rel = rel_dir.join(&name);

        // Inspect with `lstat_at` FIRST so symlinks are checked by their own location.
        let Ok(st) = fs.lstat_at(dir, &name) else {
            uncovered.push(child_rel);
            continue;
        };

        if st.kind == FileKind::Symlink {
            if !is_symlink_location_covered(
                fs,
                worktree_root,
                &child_rel,
                st.id,
                eligible_dirs,
                opts,
            ) {
                uncovered.push(child_rel);
            }
            continue;
        }

        let child_full = worktree_root.join(&child_rel);
        if let Ok(child_res) = fs.resolve(&child_full) {
            if eligible_dirs
                .iter()
                .any(|art_dir| is_inside_for_protection(&child_res, art_dir, opts))
            {
                continue;
            }
        }

        if st.kind == FileKind::Directory {
            if let Ok(sub) = fs.open_dir_beneath(dir, Path::new(&name)) {
                collect_uncovered_in_dir(
                    fs,
                    worktree_root,
                    &child_rel,
                    &sub,
                    eligible_dirs,
                    opts,
                    uncovered,
                );
            } else {
                uncovered.push(child_rel);
            }
        } else {
            uncovered.push(child_rel);
        }
    }
}

pub(crate) fn check_keep_protection(
    item_dirs: &[ResolvedPath],
    keep_resolved: &[ResolvedPath],
    opts: PathMatchOptions,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    for keep in keep_resolved {
        let protected = item_dirs.iter().any(|dir| {
            is_inside_for_protection(dir, keep, opts) || is_inside_for_protection(keep, dir, opts)
        });
        if protected {
            push_reason(
                reasons,
                PruneReason::Kept,
                format!("protected by keep rule `{}`", keep.path.to_string_lossy()),
            );
            return;
        }
    }
}

fn check_age_threshold(
    last_activity_ns: Option<i128>,
    now_utc_ns: i128,
    older_than: Duration,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    if older_than.is_zero() {
        return;
    }
    let Some(last_ns) = last_activity_ns else {
        push_reason(
            reasons,
            PruneReason::CheckFailed,
            "could not determine last activity timestamp".to_owned(),
        );
        return;
    };
    let age_ns = now_utc_ns.saturating_sub(last_ns);
    let threshold_ns = i128::try_from(older_than.as_nanos()).unwrap_or(i128::MAX);
    if age_ns < threshold_ns {
        let age_secs = u64::try_from(age_ns.max(0) / 1_000_000_000).unwrap_or(0);
        push_reason(
            reasons,
            PruneReason::Recent,
            format!(
                "last activity was {} ago (threshold {})",
                runleash_core::units::format_duration(Duration::from_secs(age_secs)),
                runleash_core::units::format_duration(older_than)
            ),
        );
    }
}

fn check_handles_and_live_runs<D>(
    item_dirs: &[ResolvedPath],
    owning_project: Option<&ResolvedPath>,
    is_worktree: bool,
    ctx: &EvalContext<'_, D>,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    if let Some(err) = ctx.handle_error {
        push_reason(reasons, PruneReason::CheckFailed, err.to_owned());
    }
    if !ctx.critical_unreadable.is_empty() {
        push_reason(
            reasons,
            PruneReason::CheckFailed,
            format!(
                "could not inspect open handles of critical processes: {}",
                ctx.critical_unreadable.join(", ")
            ),
        );
    }
    if let Some(err) = ctx.live_runs_error {
        push_reason(reasons, PruneReason::CheckFailed, err.to_owned());
    }

    let mut in_use_msgs: Vec<String> = Vec::new();
    let mut project_in_use_msgs: Vec<String> = Vec::new();

    for use_entry in ctx.handle_uses {
        let proc_label = format!(
            "pid {} {}",
            use_entry.handle.proc.id.pid,
            display_proc_name(&use_entry.handle.proc, &ctx.options.unreadable_exe_names)
        );

        // 1. Direct `IN_USE` check: any handle kind inside any directory of the item.
        //    Caller-ancestor exemption NEVER applies to `IN_USE` or to worktrees (section 3.5.3).
        let hits_item = item_dirs
            .iter()
            .any(|dir| handle_matches_dir(use_entry, dir, ctx.opts));
        if hits_item {
            if !in_use_msgs.contains(&proc_label) {
                in_use_msgs.push(proc_label);
            }
            continue;
        }

        // 2. Project-level working directory check (`PROJECT_IN_USE`), with caller-ancestor
        //    exemption for non-worktree artifacts only (section 3.5.3).
        if !is_worktree && use_entry.handle.kind == HandleKind::Cwd {
            if ctx
                .options
                .caller_ancestors
                .contains(&use_entry.handle.proc.id.pid)
            {
                continue;
            }
            if let Some(owner) = owning_project {
                if handle_matches_dir(use_entry, owner, ctx.opts)
                    && !project_in_use_msgs.contains(&proc_label)
                {
                    project_in_use_msgs.push(proc_label);
                }
            }
        }
    }

    // 3. Live `runleash` runs and waiters using the owning project (`PROJECT_IN_USE`).
    if let Some(owner) = owning_project {
        for live_cwd in ctx.live_run_cwds {
            if is_inside_for_protection(live_cwd, owner, ctx.opts) {
                let msg = format!("live runleash run in `{}`", live_cwd.path.to_string_lossy());
                if !project_in_use_msgs.contains(&msg) {
                    project_in_use_msgs.push(msg);
                }
            }
        }
    }

    if !in_use_msgs.is_empty() {
        push_reason(reasons, PruneReason::InUse, in_use_msgs.join(", "));
    }
    if !project_in_use_msgs.is_empty() {
        push_reason(
            reasons,
            PruneReason::ProjectInUse,
            project_in_use_msgs.join(", "),
        );
    }
}

fn handle_matches_dir(
    use_entry: &ResolvedHandleUse,
    dir: &ResolvedPath,
    opts: PathMatchOptions,
) -> bool {
    if let Some(ref res) = use_entry.resolved {
        if is_inside_for_protection(res, dir, opts) {
            return true;
        }
    } else if path_components_inside(&use_entry.handle.path, &dir.path, opts) {
        return true;
    }
    if let Some(fid) = use_entry.handle.file_id {
        if dir.ids.first() == Some(&fid) {
            return true;
        }
        if let Some(ref res) = use_entry.resolved {
            if let Some(&dir_id) = dir.ids.first() {
                if chain_contains(res, dir_id) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks whether an unreadable process matches a configured agent or a known shell,
/// interpreter, compiler, build tool, test runner, or editor (section 5.8).
#[must_use]
pub fn is_critical_unreadable_proc(
    proc_info: &ProcInfo,
    agent_names: &[String],
    exe_names: &HashMap<i32, OsString>,
) -> bool {
    let raw_name = exe_names
        .get(&proc_info.id.pid)
        .map(OsString::as_os_str)
        .unwrap_or_else(|| proc_info.name.as_os_str());
    let base = Path::new(raw_name)
        .file_name()
        .unwrap_or(raw_name)
        .to_string_lossy();
    let lower = base.to_ascii_lowercase();
    let is_truncated = exe_names.get(&proc_info.id.pid).is_none()
        && (raw_name.as_bytes().len() == 15 || raw_name.as_bytes().len() == 16);

    for name in agent_names
        .iter()
        .map(String::as_str)
        .chain(CRITICAL_PROCESS_NAMES.iter().copied())
    {
        let pat = name.to_ascii_lowercase();
        if matches_proc_pattern(&lower, &pat, is_truncated) {
            return true;
        }
    }
    false
}

fn matches_proc_pattern(proc_lower: &str, pat_lower: &str, is_truncated: bool) -> bool {
    if proc_lower == pat_lower {
        return true;
    }
    // Truncated short comm name (15 bytes on Linux, 16 on macOS) compared as a prefix.
    if is_truncated && pat_lower.starts_with(proc_lower) {
        return true;
    }
    // Versioned or helper names such as `python3.12`, `gcc-13`, `Code Helper (Plugin)`.
    if let Some(rest) = proc_lower.strip_prefix(pat_lower) {
        if let Some(first) = rest.chars().next() {
            if first.is_ascii_digit() || matches!(first, '.' | '-' | '_' | ' ') {
                return true;
            }
        }
    }
    false
}

fn display_proc_name(proc_info: &ProcInfo, exe_names: &HashMap<i32, OsString>) -> String {
    let raw = exe_names
        .get(&proc_info.id.pid)
        .map(OsString::as_os_str)
        .unwrap_or_else(|| proc_info.name.as_os_str());
    Path::new(raw)
        .file_name()
        .unwrap_or(raw)
        .to_string_lossy()
        .into_owned()
}

pub(crate) struct SubtreeMetrics {
    pub(crate) allocated_bytes: u64,
    pub(crate) mount_boundary: Option<String>,
    pub(crate) not_owner: Option<String>,
    pub(crate) nested_repo: Option<String>,
    pub(crate) check_error: Option<String>,
}

/// Walks a directory subtree via `SafeFs` (never following symlinks) to compute allocated
/// bytes (counting hard-linked inodes once) and check mount boundaries, ownership, and `.git`.
pub(crate) fn walk_subtree_metrics<F: SafeFs>(
    fs: &F,
    root_dir: &F::Dir,
    root_device: u64,
    expected_uid: u32,
    check_top_level_git: bool,
    seen_inodes: &mut HashSet<FileId>,
) -> SubtreeMetrics {
    let mut metrics = SubtreeMetrics {
        allocated_bytes: 0,
        mount_boundary: None,
        not_owner: None,
        nested_repo: None,
        check_error: None,
    };
    walk_subtree_inner(
        fs,
        root_dir,
        root_device,
        expected_uid,
        0,
        check_top_level_git,
        seen_inodes,
        &mut metrics,
    );
    metrics
}

#[allow(clippy::too_many_arguments)]
fn walk_subtree_inner<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    root_device: u64,
    expected_uid: u32,
    depth: usize,
    check_top_level_git: bool,
    seen_inodes: &mut HashSet<FileId>,
    metrics: &mut SubtreeMetrics,
) {
    let entries = match read_dir_sorted(fs, dir) {
        Ok(e) => e,
        Err(err) => {
            if metrics.check_error.is_none() {
                metrics.check_error = Some(format!("failed to read directory during scan: {err}"));
            }
            return;
        }
    };

    for entry in entries {
        if entry == OsStr::new(".git")
            && (depth > 0 || check_top_level_git)
            && metrics.nested_repo.is_none()
        {
            metrics.nested_repo = Some("contains nested `.git` repository entry".to_owned());
        }

        let stat = match fs.lstat_at(dir, &entry) {
            Ok(st) => st,
            Err(err) => {
                if metrics.check_error.is_none() {
                    metrics.check_error = Some(format!(
                        "failed to stat `{}`: {err}",
                        entry.to_string_lossy()
                    ));
                }
                continue;
            }
        };

        if stat.kind == FileKind::Directory
            && stat.id.device != root_device
            && metrics.mount_boundary.is_none()
        {
            metrics.mount_boundary = Some(format!(
                "directory `{}` crosses a filesystem mount boundary",
                entry.to_string_lossy()
            ));
        }

        if stat.uid != expected_uid && metrics.not_owner.is_none() {
            metrics.not_owner = Some(format!(
                "entry `{}` is owned by uid {}, expected {expected_uid}",
                entry.to_string_lossy(),
                stat.uid
            ));
        }

        if stat.kind == FileKind::Directory {
            // Skip descending into the worktree's own top-level `.git` directory when checking
            // for nested repos, while still counting its allocated bytes.
            let is_own_dot_git = depth == 0 && !check_top_level_git && entry == OsStr::new(".git");
            match fs.open_dir_beneath(dir, Path::new(&entry)) {
                Ok(child_dir) => {
                    if is_own_dot_git {
                        let git_walk = walk_bytes_only(fs, &child_dir, root_device, seen_inodes);
                        metrics.allocated_bytes = metrics.allocated_bytes.saturating_add(git_walk);
                    } else {
                        walk_subtree_inner(
                            fs,
                            &child_dir,
                            root_device,
                            expected_uid,
                            depth + 1,
                            check_top_level_git,
                            seen_inodes,
                            metrics,
                        );
                    }
                }
                Err(err) => {
                    if metrics.check_error.is_none() {
                        metrics.check_error = Some(format!(
                            "failed to open subdirectory `{}`: {err}",
                            entry.to_string_lossy()
                        ));
                    }
                }
            }
        } else if seen_inodes.insert(stat.id) {
            metrics.allocated_bytes = metrics.allocated_bytes.saturating_add(stat.allocated_bytes);
        }
    }
}

fn walk_bytes_only<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    root_device: u64,
    seen_inodes: &mut HashSet<FileId>,
) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = read_dir_sorted(fs, dir) else {
        return 0;
    };
    for entry in entries {
        let Ok(st) = fs.lstat_at(dir, &entry) else {
            continue;
        };
        if st.kind == FileKind::Directory {
            if st.id.device != root_device {
                continue;
            }
            if let Ok(sub) = fs.open_dir_beneath(dir, Path::new(&entry)) {
                total = total.saturating_add(walk_bytes_only(fs, &sub, root_device, seen_inodes));
            }
        } else if seen_inodes.insert(st.id) {
            total = total.saturating_add(st.allocated_bytes);
        }
    }
    total
}

/// Match every enclosing filesystem identity to the Git inspector's verified
/// identity. A missing or changed repository is a refusal, never a skipped index.
pub(crate) fn checked_repositories<'a, F: SafeFs>(
    fs: &F,
    dirs: &'a [ResolvedPath],
    uid: u32,
    verify: impl Fn(&Path) -> Result<RepoIdentity, String>,
    reasons: &mut Vec<PruneReasonEntry>,
) -> Vec<(&'a ResolvedPath, RepoIdentity)> {
    let mut checked = Vec::new();
    for dir in dirs {
        let repos = match enclosing_repositories(fs, &dir.path, uid) {
            Ok(repos) => repos,
            Err(err) => {
                push_reason(reasons, PruneReason::CheckFailed, err.to_string());
                continue;
            }
        };
        for repo in repos {
            let root = &repo.worktree_root;
            let message = match verify(root) {
                Ok(id) if repo.clone().into_repo_identity(id.is_partial_clone) == id => {
                    checked.push((dir, id));
                    continue;
                }
                Ok(_) => "repository identity changed".to_owned(),
                Err(err) => err,
            };
            push_reason(
                reasons,
                PruneReason::CheckFailed,
                format!(
                    "enclosing repository `{}` failed check: {message}",
                    root.display()
                ),
            );
        }
    }
    checked
}

/// Removing a whole checkout must not remove files in a parent repository's index.
pub(crate) fn check_outer_worktree_indexes<F: SafeFs, G: GitInspector>(
    fs: &F,
    git: &G,
    worktree: &Path,
    uid: u32,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    let Some(parent) = worktree.parent() else {
        return;
    };
    match enclosing_repositories(fs, parent, uid) {
        Ok(repos) => {
            for repo in repos {
                let root = &repo.worktree_root;
                match git.verify_identity(root) {
                    Ok(id) if id.worktree_id == repo.worktree_id => {
                        check_tracked_files(git, root, worktree, reasons);
                    }
                    _ => push_reason(
                        reasons,
                        PruneReason::CheckFailed,
                        format!("could not verify enclosing repository {}", root.display()),
                    ),
                }
            }
        }
        Err(err) => push_reason(reasons, PruneReason::CheckFailed, err.to_string()),
    }
}

pub(crate) fn check_tracked_files<G: GitInspector>(
    git: &G,
    root: &Path,
    dir: &Path,
    reasons: &mut Vec<PruneReasonEntry>,
) {
    match git.tracks_files_in(root, dir) {
        Ok(true) => push_reason(
            reasons,
            PruneReason::TrackedFiles,
            format!(
                "repository `{}` tracks files inside this directory",
                root.display()
            ),
        ),
        Ok(false) => {}
        Err(err) => push_reason(
            reasons,
            PruneReason::CheckFailed,
            format!("failed to check tracked files: {err}"),
        ),
    }
}

fn lookup_worktree_branch_head<F: SafeFs, D>(
    fs: &F,
    ctx: &EvalContext<'_, D>,
    common_dir: &Path,
    worktree_root: &Path,
) -> (Option<String>, Option<String>) {
    let Some(Ok(wts)) = ctx.repo_worktrees.get(common_dir) else {
        return (None, None);
    };
    let Ok(target_res) = fs.resolve(worktree_root) else {
        return (None, None);
    };
    for wt in wts {
        let matched = fs.resolve(&wt.path).is_ok_and(|wt_res| {
            components_inside(&wt_res, &target_res, ctx.opts)
                && components_inside(&target_res, &wt_res, ctx.opts)
        });
        if matched {
            return (wt.branch.clone(), wt.head.as_ref().map(|h| h.0.clone()));
        }
    }
    (None, None)
}

pub(crate) fn check_activity(
    readings: io::Result<Activity>,
    reasons: &mut Vec<PruneReasonEntry>,
) -> Activity {
    match readings {
        Ok(activity) => activity,
        Err(err) => {
            push_reason(
                reasons,
                PruneReason::CheckFailed,
                format!("failed to inspect activity: {err}"),
            );
            Activity::default()
        }
    }
}

/// Borrowed or owned `SafeFs::Dir` handle returned when descending from a pinned root descriptor.
pub(crate) enum DirRef<'a, D> {
    Borrowed(&'a D),
    Owned(D),
}

impl<D> std::ops::Deref for DirRef<'_, D> {
    type Target = D;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(d) => d,
            Self::Owned(d) => d,
        }
    }
}

/// Classification of how a candidate directory relates to the pinned requested scan roots.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RootMatch {
    /// Strictly beneath the pinned root at `index` (safe to rename/delete within that root).
    Strict(usize),
    /// Equal to the pinned root at `index` itself (never safe to delete as a sibling trash dir
    /// would be created outside the requested root).
    EqualsRoot(usize),
    /// Outside all requested scan roots.
    Outside,
}

/// Finds the best pinned scan root containing `target` for deletion permission.
///
/// Prefers a root strictly above `target` (non-empty relative path) so passing both a parent
/// root and a child root still permits deletion beneath the parent root.
pub(crate) fn find_root_for_deletion<D>(
    target: &ResolvedPath,
    open_roots: &[(ResolvedPath, D)],
    opts: PathMatchOptions,
) -> RootMatch {
    let mut equal_idx: Option<usize> = None;
    for (idx, (root, _)) in open_roots.iter().enumerate() {
        if !is_inside_for_deletion(target, root, opts) {
            continue;
        }
        match relative_components(&target.path, &root.path, opts) {
            Some(rel) if !rel.as_os_str().is_empty() => return RootMatch::Strict(idx),
            Some(_) => {
                if equal_idx.is_none() {
                    equal_idx = Some(idx);
                }
            }
            None => {}
        }
    }
    match equal_idx {
        Some(idx) => RootMatch::EqualsRoot(idx),
        None => RootMatch::Outside,
    }
}

/// Opens `target` by walking down strictly from the pinned open `root_dir` descriptor with
/// `O_NOFOLLOW` (never re-opening `root.path` by path).
pub(crate) fn open_without_symlinks_from_root<'a, F: SafeFs>(
    fs: &F,
    root: &ResolvedPath,
    root_dir: &'a F::Dir,
    target: &Path,
    opts: PathMatchOptions,
) -> io::Result<DirRef<'a, F::Dir>> {
    let Some(rel) = relative_components(target, &root.path, opts) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not inside root",
        ));
    };
    if rel.as_os_str().is_empty() {
        Ok(DirRef::Borrowed(root_dir))
    } else {
        fs.open_dir_beneath(root_dir, &rel).map(DirRef::Owned)
    }
}

/// Opens the parent directory of `target` by walking down strictly from the pinned open
/// `root_dir` descriptor with `O_NOFOLLOW` and returns `(parent_dir, entry_name)`.
///
/// Refuses when `target` is equal to `root` itself because renaming or deleting a scan root
/// would write sibling trash outside the requested root and break crash recovery.
pub(crate) fn open_parent_without_symlinks_from_root<'a, F: SafeFs>(
    fs: &F,
    root: &ResolvedPath,
    root_dir: &'a F::Dir,
    target: &Path,
    opts: PathMatchOptions,
) -> io::Result<(DirRef<'a, F::Dir>, OsString)> {
    let Some(rel) = relative_components(target, &root.path, opts) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not inside root",
        ));
    };
    if rel.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to delete directory that is itself a requested scan root",
        ));
    }
    let Some(name) = rel.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target has no file name",
        ));
    };
    let parent_dir = match rel.parent() {
        Some(parent_rel) if !parent_rel.as_os_str().is_empty() => {
            DirRef::Owned(fs.open_dir_beneath(root_dir, parent_rel)?)
        }
        _ => DirRef::Borrowed(root_dir),
    };
    Ok((parent_dir, name.to_os_string()))
}

fn stat_from_parent<F: SafeFs>(
    fs: &F,
    path: &Path,
) -> io::Result<(runleash_core::traits::EntryStat, Option<u64>)> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path has no parent",
        ));
    };
    let Some(name) = path.file_name() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path has no file name",
        ));
    };
    let parent_dir = fs.open_root(parent)?;
    let parent_id = fs.identity(&parent_dir).ok().map(|id| id.device);
    let stat = fs.lstat_at(&parent_dir, name)?;
    Ok((stat, parent_id))
}

pub(crate) fn lstat_relative<F: SafeFs>(
    fs: &F,
    root_dir: &F::Dir,
    rel: &Path,
) -> io::Result<runleash_core::traits::EntryStat> {
    let comps: Vec<&OsStr> = rel
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let Some((last, parents)) = comps.split_last() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
    };
    if parents.is_empty() {
        return fs.lstat_at(root_dir, last);
    }
    let mut parent_rel = PathBuf::new();
    for p in parents {
        parent_rel.push(p);
    }
    let parent = fs.open_dir_beneath(root_dir, &parent_rel)?;
    fs.lstat_at(&parent, last)
}

pub(crate) fn push_reason(reasons: &mut Vec<PruneReasonEntry>, code: PruneReason, message: String) {
    if !reasons
        .iter()
        .any(|r| r.code == code && r.message == message)
    {
        reasons.push(PruneReasonEntry { code, message });
    }
}

fn make_item_id(kind: ArtifactKind, path: &Path) -> String {
    let hash = fnv1a_64(&[kind.as_str().as_bytes(), path.as_os_str().as_bytes()]);
    format!("{}-{hash:016x}", kind.as_str())
}

/// Runs one fresh `HandleProbe` + `LiveRuns` pass for `target_dirs` (and optional
/// `owning_project`), appending `IN_USE`, `PROJECT_IN_USE`, or `CHECK_FAILED` reasons.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_handles_and_live_runs_fresh<F, H, L>(
    fs: &F,
    handles: &H,
    live_runs: &L,
    target_dirs: &[ResolvedPath],
    owning_project: Option<&ResolvedPath>,
    is_worktree: bool,
    options: &ScanOptions,
    opts: PathMatchOptions,
    reasons: &mut Vec<PruneReasonEntry>,
) where
    F: SafeFs,
    H: HandleProbe,
    L: LiveRuns,
{
    let mut probe_roots: Vec<PathBuf> = target_dirs.iter().map(|d| d.path.clone()).collect();
    if let Some(owner) = owning_project {
        if !probe_roots.contains(&owner.path) {
            probe_roots.push(owner.path.clone());
        }
    }

    let mut global_check_errors = Vec::new();
    let (handle_uses, handle_error, critical_unreadable) = match handles.users_of(&probe_roots) {
        Ok(report) => {
            let mut critical = Vec::new();
            for proc_info in &report.unreadable {
                if is_critical_unreadable_proc(
                    proc_info,
                    &options.agent_names,
                    &options.unreadable_exe_names,
                ) {
                    critical.push(format!(
                        "pid {} {}",
                        proc_info.id.pid,
                        display_proc_name(proc_info, &options.unreadable_exe_names)
                    ));
                }
            }
            let mut resolved_uses = Vec::with_capacity(report.uses.len());
            for u in report.uses {
                let resolved = match fs.resolve(&u.path) {
                    Ok(r) => Some(r),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                    Err(err) => {
                        global_check_errors.push(format!(
                            "failed to resolve open handle path `{}`: {err}",
                            u.path.to_string_lossy()
                        ));
                        None
                    }
                };
                resolved_uses.push(ResolvedHandleUse {
                    handle: u,
                    resolved,
                });
            }
            (resolved_uses, None, critical)
        }
        Err(err) => (
            Vec::new(),
            Some(format!("open-handle probe failed: {err}")),
            Vec::new(),
        ),
    };

    let (live_run_cwds, live_runs_error) = match live_runs.working_directories() {
        Ok(cwds) => {
            let mut resolved_cwds = Vec::with_capacity(cwds.len());
            let mut resolve_err = None;
            for cwd in cwds {
                match fs.resolve(&cwd) {
                    Ok(r) => resolved_cwds.push(r),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        resolve_err = Some(format!(
                            "failed to resolve live run cwd `{}`: {err}",
                            cwd.to_string_lossy()
                        ));
                    }
                }
            }
            (resolved_cwds, resolve_err)
        }
        Err(err) => (
            Vec::new(),
            Some(format!("failed to read live run directories: {err}")),
        ),
    };

    for err in &global_check_errors {
        push_reason(reasons, PruneReason::CheckFailed, err.clone());
    }

    let empty_roots: Vec<(ResolvedPath, F::Dir)> = Vec::new();
    let empty_keep: Vec<ResolvedPath> = Vec::new();
    let empty_graph = ResolvedDependencyGraph::default();
    let empty_repos: HashMap<PathBuf, Result<RepoIdentity, String>> = HashMap::new();
    let empty_wts: HashMap<PathBuf, Result<Vec<WorktreeInfo>, String>> = HashMap::new();

    let eval_ctx = EvalContext {
        open_roots: &empty_roots,
        keep_resolved: &empty_keep,
        resolved_graph: &empty_graph,
        repo_identities: &empty_repos,
        repo_worktrees: &empty_wts,
        handle_uses: &handle_uses,
        handle_error: handle_error.as_deref(),
        critical_unreadable: &critical_unreadable,
        live_run_cwds: &live_run_cwds,
        live_runs_error: live_runs_error.as_deref(),
        global_check_errors: &global_check_errors,
        options,
        opts,
    };

    check_handles_and_live_runs(target_dirs, owning_project, is_worktree, &eval_ctx, reasons);
}

/// Re-verifies the signature of an artifact item on disk before deletion (section 3.5.7 step 1).
pub(crate) fn recheck_artifact_signature<F: SafeFs>(
    fs: &F,
    kind: ArtifactKind,
    primary_path: &Path,
    primary_parent_dir: &F::Dir,
    primary_dir: &F::Dir,
    expected_member_paths: &[PathBuf],
    reasons: &mut Vec<PruneReasonEntry>,
) -> Option<PathBuf> {
    let dir_name = primary_path.file_name();
    let parent_path = primary_path.parent().map(Path::to_path_buf);

    match kind {
        ArtifactKind::Venv => match inspect_venv(fs, primary_dir, dir_name) {
            Ok(SignatureOutcome::Match(_)) => parent_path,
            Ok(SignatureOutcome::Refused(msg)) => {
                push_reason(reasons, PruneReason::Signature, msg);
                parent_path
            }
            Ok(SignatureOutcome::NotCandidate) => {
                push_reason(
                    reasons,
                    PruneReason::Signature,
                    "directory no longer matches venv signature".to_owned(),
                );
                parent_path
            }
            Err(err) => {
                push_reason(
                    reasons,
                    PruneReason::CheckFailed,
                    format!("failed to recheck venv signature: {err}"),
                );
                parent_path
            }
        },
        ArtifactKind::NodeModules => match inspect_node_modules(fs, primary_path, primary_dir) {
            Ok(NodeModulesOutcome::Match(group)) => {
                let mut expected_sorted: Vec<PathBuf> = expected_member_paths.to_vec();
                let mut found_sorted: Vec<PathBuf> = group.member_dirs.clone();
                expected_sorted.sort();
                found_sorted.sort();
                if expected_sorted != found_sorted {
                    push_reason(
                        reasons,
                        PruneReason::ChangedSincePlan,
                        "node_modules workspace membership changed since scan".to_owned(),
                    );
                }
                Some(group.workspace_root)
            }
            Ok(NodeModulesOutcome::RefusedWorkspace {
                workspace_root,
                reason,
                ..
            }) => {
                push_reason(reasons, PruneReason::Signature, reason);
                Some(workspace_root)
            }
            Ok(NodeModulesOutcome::Refused(msg)) => {
                push_reason(reasons, PruneReason::Signature, msg);
                parent_path
            }
            Ok(NodeModulesOutcome::NotCandidate) => {
                push_reason(
                    reasons,
                    PruneReason::Signature,
                    "directory no longer matches node-modules signature".to_owned(),
                );
                parent_path
            }
            Err(err) => {
                push_reason(
                    reasons,
                    PruneReason::CheckFailed,
                    format!("failed to recheck node-modules signature: {err}"),
                );
                parent_path
            }
        },
        ArtifactKind::Cache => {
            let Some(name) = dir_name else {
                push_reason(
                    reasons,
                    PruneReason::Signature,
                    "cache directory has no name".to_owned(),
                );
                return parent_path;
            };
            match inspect_cache(fs, primary_dir, name) {
                Ok(SignatureOutcome::Match(_)) => parent_path,
                Ok(SignatureOutcome::Refused(msg)) => {
                    push_reason(reasons, PruneReason::Signature, msg);
                    parent_path
                }
                Ok(SignatureOutcome::NotCandidate) => {
                    push_reason(
                        reasons,
                        PruneReason::Signature,
                        "directory no longer matches cache signature".to_owned(),
                    );
                    parent_path
                }
                Err(err) => {
                    push_reason(
                        reasons,
                        PruneReason::CheckFailed,
                        format!("failed to recheck cache signature: {err}"),
                    );
                    parent_path
                }
            }
        }
        ArtifactKind::CargoTarget => {
            let has_cargo_toml = matches!(
                fs.lstat_at(primary_parent_dir, OsStr::new("Cargo.toml")),
                Ok(st) if st.kind == FileKind::Regular
            );
            let cargo_lock_path = parent_path.as_deref().and_then(|parent| {
                match fs.lstat_at(primary_parent_dir, OsStr::new("Cargo.lock")) {
                    Ok(st) if st.kind == FileKind::Regular => Some(parent.join("Cargo.lock")),
                    _ => None,
                }
            });
            let is_cargo_project_target = has_cargo_toml && dir_name == Some(OsStr::new("target"));
            match inspect_cargo_target(
                fs,
                primary_dir,
                dir_name,
                is_cargo_project_target,
                cargo_lock_path,
            ) {
                Ok(SignatureOutcome::Match(_)) => parent_path,
                Ok(SignatureOutcome::Refused(msg)) => {
                    push_reason(reasons, PruneReason::Signature, msg);
                    parent_path
                }
                Ok(SignatureOutcome::NotCandidate) => {
                    push_reason(
                        reasons,
                        PruneReason::Signature,
                        "directory no longer matches cargo-target signature".to_owned(),
                    );
                    parent_path
                }
                Err(err) => {
                    push_reason(
                        reasons,
                        PruneReason::CheckFailed,
                        format!("failed to recheck cargo-target signature: {err}"),
                    );
                    parent_path
                }
            }
        }
        ArtifactKind::Worktree => parent_path,
    }
}

/// Discovers and evaluates every eligible artifact inside `worktree_root` regardless of
/// `--kind` and `--min-size` (sections 3.5.5 and 3.5.8 step 3), and checks whether every
/// path in `ignored_paths` is covered by those eligible artifacts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_worktree_inner_artifacts<F, H, G, L>(
    fs: &F,
    handles: &H,
    git: &G,
    live_runs: &L,
    worktree_root: &Path,
    scan_roots: &[PathBuf],
    ignored_paths: &[PathBuf],
    options: &ScanOptions,
) -> io::Result<(Vec<PruneItemDoc>, Vec<PathBuf>)>
where
    F: SafeFs,
    H: HandleProbe,
    G: GitInspector,
    L: LiveRuns,
{
    let mut inner_opts = options.clone();
    inner_opts.kinds = DEFAULT_ARTIFACT_KINDS.to_vec();
    inner_opts.min_size_bytes = 0;
    for r in scan_roots {
        if !inner_opts.consumer_roots.contains(r) {
            inner_opts.consumer_roots.push(r.clone());
        }
    }

    let report = scan_roots_with_options(
        fs,
        handles,
        git,
        live_runs,
        &[worktree_root.to_path_buf()],
        &inner_opts,
    )?;

    let opts = PathMatchOptions::platform_default();
    let mut evaluated = Vec::new();
    let mut eligible_docs = Vec::new();
    for item in report.items {
        if item.decision != PruneDecision::Remove {
            continue;
        }
        let mut dir_resolved = Vec::with_capacity(item.directories.len());
        let mut all_ok = true;
        for d in &item.directories {
            if let Ok(p) = crate::decode_path_doc(&d.path, d.path_b64.as_deref()) {
                if let Ok(r) = fs.resolve(&p) {
                    dir_resolved.push(r);
                    continue;
                }
            }
            all_ok = false;
            break;
        }
        if all_ok {
            eligible_docs.push(item.clone());
            evaluated.push(EvaluatedArtifact {
                doc: item,
                dir_resolved,
                eligible: true,
            });
        }
    }

    let uncovered =
        find_uncovered_ignored_files(fs, worktree_root, ignored_paths, &evaluated, opts);
    Ok((eligible_docs, uncovered))
}

/// After worktree inner artifacts are removed (section 3.5.8 step 4), verifies that
/// every remaining ignored path is either gone or an empty directory tree.
/// Returns any ignored path that contains files, symlinks, or unreadable entries.
pub(crate) fn find_non_empty_ignored_paths<F: SafeFs>(
    fs: &F,
    worktree_root: &Path,
    ignored_paths: &[PathBuf],
) -> Vec<PathBuf> {
    if ignored_paths.is_empty() {
        return Vec::new();
    }
    let Ok(root_dir) = fs.open_root(worktree_root) else {
        return ignored_paths.to_vec();
    };
    let mut remaining = Vec::new();
    for raw_rel in ignored_paths {
        let trimmed = raw_rel.to_string_lossy();
        let trimmed = trimmed.trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let rel = PathBuf::from(trimmed);
        match lstat_relative(fs, &root_dir, &rel) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(_) => remaining.push(rel),
            Ok(st) if st.kind != FileKind::Directory => remaining.push(rel),
            Ok(_) => match fs.open_dir_beneath(&root_dir, &rel) {
                Ok(dir) => {
                    if !is_dir_only_empty_dirs(fs, &dir) {
                        remaining.push(rel);
                    }
                }
                Err(_) => remaining.push(rel),
            },
        }
    }
    remaining
}

fn is_dir_only_empty_dirs<F: SafeFs>(fs: &F, dir: &F::Dir) -> bool {
    let Ok(entries) = read_dir_sorted(fs, dir) else {
        return false;
    };
    for name in entries {
        let Ok(st) = fs.lstat_at(dir, &name) else {
            return false;
        };
        if st.kind != FileKind::Directory {
            return false;
        }
        let Ok(sub) = fs.open_dir_beneath(dir, Path::new(&name)) else {
            return false;
        };
        if !is_dir_only_empty_dirs(fs, &sub) {
            return false;
        }
    }
    true
}

/// Checks if a path matches any directory inside `keep_dirs` for tests or callers.
#[must_use]
pub fn format_worktree_artifact_summary(report: &PruneReport) -> BTreeMap<String, u64> {
    let mut map = BTreeMap::new();
    for item in &report.items {
        map.insert(item.path.clone(), item.allocated_bytes);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::traits::{HandleReport, ObjectId, ProcId, StatusReport};
    use runleash_testkit::fs::FakeSafeFs;
    use runleash_testkit::git::{FakeGitError, FakeGitInspector};
    use runleash_testkit::handles::FakeHandleProbe;

    #[derive(Default)]
    struct FakeLiveRuns {
        dirs: Vec<PathBuf>,
        fail: bool,
    }

    impl LiveRuns for FakeLiveRuns {
        fn working_directories(&self) -> io::Result<Vec<PathBuf>> {
            if self.fail {
                Err(io::Error::other("live runs unreadable"))
            } else {
                Ok(self.dirs.clone())
            }
        }
    }

    fn old_options(uid: u32) -> ScanOptions {
        ScanOptions {
            kinds: DEFAULT_ARTIFACT_KINDS.to_vec(),
            older_than: Duration::from_secs(7 * 86_400),
            min_size_bytes: 0,
            current_uid: uid,
            now_utc_ns: 20_i128 * 86_400 * 1_000_000_000,
            ..ScanOptions::default()
        }
    }

    fn make_old_venv(fs: &FakeSafeFs, dir: &Path, uid: u32, mtime_ns: i128) {
        fs.add_dir(dir, 1, uid, mtime_ns);
        fs.add_file(
            &dir.join("pyvenv.cfg"),
            1,
            uid,
            mtime_ns,
            b"home = /usr/bin\nversion_info = 3.12.0\n".to_vec(),
        );
        fs.add_dir(&dir.join("bin"), 1, uid, mtime_ns);
        fs.add_file(&dir.join("bin/python"), 1, uid, mtime_ns, vec![0u8; 64]);
    }

    #[test]
    fn refuses_root_system_dirs_and_home_dir_but_allows_home_subdir() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/home"), 1, 0, 0);
        fs.add_dir(Path::new("/home/dev"), 1, 1000, 0);
        fs.add_dir(Path::new("/home/dev/code"), 1, 1000, 0);
        fs.add_dir(Path::new("/etc"), 1, 0, 0);
        fs.add_dir(Path::new("/etc/nginx"), 1, 0, 0);
        fs.add_dir(Path::new("/usr"), 1, 0, 0);

        let home = Some(Path::new("/home/dev"));
        assert!(validate_scan_root(&fs, Path::new("/"), home).is_err());
        assert!(validate_scan_root(&fs, Path::new("/etc"), home).is_err());
        assert!(validate_scan_root(&fs, Path::new("/etc/nginx"), home).is_err());
        assert!(validate_scan_root(&fs, Path::new("/usr"), home).is_err());
        assert!(validate_scan_root(&fs, Path::new("/home/dev"), home).is_err());
        assert!(validate_scan_root(&fs, Path::new("/home/dev/code"), home).is_ok());
    }

    #[test]
    fn enforces_caller_ancestor_exemption_and_live_runs_and_keep_through_symlinks() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/app"), 1, 1000, 100);
        make_old_venv(&fs, Path::new("/code/app/.venv"), 1000, 100);

        // Symlink alias to `/code/app`
        fs.add_symlink(
            Path::new("/alias-app"),
            1,
            1000,
            100,
            PathBuf::from("/code/app"),
        );

        let git = FakeGitInspector::new();
        let live = FakeLiveRuns::default();

        // 1. Caller's ancestor shell has cwd in `/code/app` -> exempt from PROJECT_IN_USE!
        let caller_proc = ProcInfo {
            id: ProcId {
                pid: 42,
                start: Some(1),
            },
            ppid: 1,
            pgid: 42,
            sid: 42,
            uid: 1000,
            name: OsString::from("zsh"),
            zombie: false,
        };
        let handles = FakeHandleProbe::new(HandleReport {
            uses: vec![HandleUse {
                proc: caller_proc.clone(),
                path: PathBuf::from("/code/app"),
                kind: HandleKind::Cwd,
                file_id: None,
            }],
            unreadable: Vec::new(),
        });
        let mut opts = old_options(1000);
        opts.caller_ancestors.insert(42);

        let report =
            scan_roots_with_options(&fs, &handles, &git, &live, &[PathBuf::from("/code")], &opts)
                .unwrap();
        assert_eq!(report.totals.remove_count, 1);

        // 2. Same caller with CWD inside `.venv` itself -> NOT exempt (`IN_USE`)!
        let handles_inside = FakeHandleProbe::new(HandleReport {
            uses: vec![HandleUse {
                proc: caller_proc,
                path: PathBuf::from("/code/app/.venv"),
                kind: HandleKind::Cwd,
                file_id: None,
            }],
            unreadable: Vec::new(),
        });
        let report = scan_roots_with_options(
            &fs,
            &handles_inside,
            &git,
            &live,
            &[PathBuf::from("/code")],
            &opts,
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::InUse)
        );

        // 3. `--keep` through symlink `/alias-app` protects `/code/app/.venv` (`KEPT`)!
        let mut opts_keep = old_options(1000);
        opts_keep.keep.push(PathBuf::from("/alias-app"));
        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &live,
            &[PathBuf::from("/code")],
            &opts_keep,
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::Kept)
        );

        // 4. `LiveRuns` through symlink `/alias-app` refuses with `PROJECT_IN_USE`!
        let live_busy = FakeLiveRuns {
            dirs: vec![PathBuf::from("/alias-app")],
            fail: false,
        };
        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &live_busy,
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::ProjectInUse)
        );
    }

    #[test]
    fn p4_git_failures_and_old_git_and_partial_clone_refuse_with_check_failed() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let wt = Path::new("/code/repo");
        fs.add_dir(wt, 1, 1000, 100);
        fs.add_dir(&wt.join(".git"), 1, 1000, 100);
        make_old_venv(&fs, &wt.join(".venv"), 1000, 100);

        let handles = FakeHandleProbe::default();
        let live = FakeLiveRuns::default();

        // 1. Git < 2.36 -> CHECK_FAILED
        let mut git_old = FakeGitInspector::new();
        git_old.global_error = Some(FakeGitError::UnsupportedGitVersion {
            found: "2.34.1".to_owned(),
            required: "2.36",
        });
        let report = scan_roots_with_options(
            &fs,
            &handles,
            &git_old,
            &live,
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed && r.message.contains("2.36"))
        );

        // 2. Git timeout -> CHECK_FAILED (P4)
        let mut git_timeout = FakeGitInspector::new();
        git_timeout
            .identities
            .insert(wt.to_path_buf(), Err(FakeGitError::Timeout));
        let report = scan_roots_with_options(
            &fs,
            &handles,
            &git_timeout,
            &live,
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed)
        );

        // 3. Git 2.39 with normal repo + partial clone repo -> normal works, partial refused
        let wt2 = Path::new("/code/partial");
        fs.add_dir(wt2, 1, 1000, 100);
        fs.add_dir(&wt2.join(".git"), 1, 1000, 100);
        make_old_venv(&fs, &wt2.join(".venv"), 1000, 100);

        let mut git_mix = FakeGitInspector::new();
        let repo_id = fs.resolve(wt).unwrap().ids[0];
        let git_id = fs.resolve(&wt.join(".git")).unwrap().ids[0];
        git_mix.identities.insert(
            wt.to_path_buf(),
            Ok(RepoIdentity {
                worktree_root: wt.to_path_buf(),
                worktree_id: repo_id,
                git_dir: wt.join(".git"),
                git_dir_id: git_id,
                common_dir: wt.join(".git"),
                common_dir_id: git_id,
                is_linked_worktree: false,
                is_partial_clone: false,
            }),
        );
        git_mix.worktrees.insert(wt.to_path_buf(), Ok(Vec::new()));
        git_mix
            .tracked_dirs
            .insert((wt.to_path_buf(), wt.join(".venv")), Ok(false));
        git_mix.identities.insert(
            wt2.to_path_buf(),
            Err(FakeGitError::UnsupportedGitVersion {
                found: "2.39.0".to_owned(),
                required: "2.45",
            }),
        );

        let report = scan_roots_with_options(
            &fs,
            &handles,
            &git_mix,
            &live,
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.candidate_count, 2);
        assert_eq!(report.totals.remove_count, 1);
        assert_eq!(report.items[0].path, "/code/repo/.venv");
        assert_eq!(report.items[0].decision, PruneDecision::Remove);
        assert_eq!(report.items[1].path, "/code/partial/.venv");
        assert_eq!(report.items[1].decision, PruneDecision::Keep);
        assert!(
            report.items[1]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed && r.message.contains("2.45"))
        );
    }

    #[test]
    fn workspace_partial_root_refuses_with_unsafe_path_naming_workspace_root() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/mono"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/package.json"),
            1,
            1000,
            100,
            br#"{"name": "mono"}"#.to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-workspace.yaml"),
            1,
            1000,
            100,
            b"packages:\n  - 'packages/*'\n".to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-lock.yaml"),
            1,
            1000,
            100,
            b"lockfileVersion: '9.0'\n".to_vec(),
        );
        fs.add_dir(Path::new("/mono/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages/a"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/packages/a/package.json"),
            1,
            1000,
            100,
            br#"{"name": "@org/a"}"#.to_vec(),
        );
        fs.add_dir(Path::new("/mono/packages/a/node_modules"), 1, 1000, 100);

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/mono/packages/a")],
            &old_options(1000),
        )
        .unwrap();

        assert_eq!(report.totals.candidate_count, 1);
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath && r.message.contains("/mono"))
        );
    }

    #[test]
    fn worktree_with_small_pycache_and_min_size_is_selected_and_folds_artifacts() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let main_repo = Path::new("/main");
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

        let wt1 = Path::new("/code/wt1");
        let wt1_id = fs.add_dir(wt1, 1, 1000, 100);
        fs.add_file(
            &wt1.join(".git"),
            1,
            1000,
            100,
            b"gitdir: /main/.git/worktrees/wt1\n".to_vec(),
        );
        fs.add_dir(&wt1.join("__pycache__"), 1, 1000, 100);
        fs.add_file(
            &wt1.join("__pycache__/mod.cpython-312.pyc"),
            1,
            1000,
            100,
            vec![0u8; 32],
        );

        let mut git = FakeGitInspector::new();
        git.identities.insert(
            wt1.to_path_buf(),
            Ok(RepoIdentity {
                worktree_root: wt1.to_path_buf(),
                worktree_id: wt1_id,
                git_dir: main_repo.join(".git/worktrees/wt1"),
                git_dir_id: admin_id,
                common_dir: main_repo.join(".git"),
                common_dir_id: common_id,
                is_linked_worktree: true,
                is_partial_clone: false,
            }),
        );
        let oid = ObjectId("0123456789abcdef0123456789abcdef01234567".to_owned());
        git.worktrees.insert(
            wt1.to_path_buf(),
            Ok(vec![
                WorktreeInfo {
                    path: main_repo.to_path_buf(),
                    git_dir: Some(main_repo.join(".git")),
                    head: Some(oid.clone()),
                    branch: Some("main".to_owned()),
                    is_main: true,
                    is_bare: false,
                    is_detached: false,
                    is_locked: false,
                    lock_reason: None,
                    is_prunable: false,
                },
                WorktreeInfo {
                    path: wt1.to_path_buf(),
                    git_dir: Some(main_repo.join(".git/worktrees/wt1")),
                    head: Some(oid.clone()),
                    branch: Some("feat".to_owned()),
                    is_main: false,
                    is_bare: false,
                    is_detached: false,
                    is_locked: false,
                    lock_reason: None,
                    is_prunable: false,
                },
            ]),
        );
        git.tracked_dirs
            .insert((wt1.to_path_buf(), wt1.join("__pycache__")), Ok(false));
        git.statuses.insert(
            wt1.to_path_buf(),
            Ok(StatusReport {
                head: Some(oid),
                branch: Some("feat".to_owned()),
                ignored_paths: vec![PathBuf::from("__pycache__/")],
                ..StatusReport::default()
            }),
        );
        git.pushed.insert(wt1.to_path_buf(), Ok(true));

        let mut opts = old_options(1000);
        opts.kinds = vec![ArtifactKind::Worktree, ArtifactKind::Cache];
        opts.min_size_bytes = 1024 * 1024; // 1 MiB, larger than 32-byte __pycache__

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &FakeLiveRuns::default(),
            &[PathBuf::from("/code")],
            &opts,
        )
        .unwrap();

        assert_eq!(report.totals.candidate_count, 1);
        assert_eq!(report.totals.remove_count, 1);
        assert_eq!(report.items[0].kind, ArtifactKind::Worktree);
        assert_eq!(report.items[0].decision, PruneDecision::Remove);
    }

    #[test]
    fn unreadable_critical_process_matching_handles_truncation_and_versions() {
        let agents = vec!["claude".to_owned(), "codex".to_owned()];
        let empty = HashMap::new();

        let py = ProcInfo {
            id: ProcId {
                pid: 10,
                start: Some(1),
            },
            ppid: 1,
            pgid: 10,
            sid: 10,
            uid: 1000,
            name: OsString::from("python3.12"),
            zombie: false,
        };
        assert!(is_critical_unreadable_proc(&py, &agents, &empty));

        let vscode = ProcInfo {
            id: ProcId {
                pid: 11,
                start: Some(1),
            },
            ppid: 1,
            pgid: 11,
            sid: 11,
            uid: 1000,
            name: OsString::from("Code Helper (Plugin)"),
            zombie: false,
        };
        assert!(is_critical_unreadable_proc(&vscode, &agents, &empty));

        // 15-byte truncated Linux comm for `typescript-language-server`
        let ts_trunc = ProcInfo {
            id: ProcId {
                pid: 12,
                start: Some(1),
            },
            ppid: 1,
            pgid: 12,
            sid: 12,
            uid: 1000,
            name: OsString::from("typescript-lang"),
            zombie: false,
        };
        assert!(is_critical_unreadable_proc(&ts_trunc, &agents, &empty));

        let benign = ProcInfo {
            id: ProcId {
                pid: 13,
                start: Some(1),
            },
            ppid: 1,
            pgid: 13,
            sid: 13,
            uid: 1000,
            name: OsString::from("ssh-agent"),
            zombie: false,
        };
        assert!(!is_critical_unreadable_proc(&benign, &agents, &empty));
    }

    #[test]
    fn scanning_subdir_inside_submodule_or_forged_git_fails_closed() {
        // 1. Submodule layout: `/code/super/submod/.git` is a regular file pointing to
        //    `../.git/modules/submod`, and we scan the nested subdir `/code/super/submod/app`.
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/super"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/super/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/super/.git/modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/super/.git/modules/submod"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/super/submod"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/super/submod/.git"),
            1,
            1000,
            100,
            b"gitdir: ../.git/modules/submod\n".to_vec(),
        );
        fs.add_dir(Path::new("/code/super/submod/app"), 1, 1000, 100);
        make_old_venv(&fs, Path::new("/code/super/submod/app/.venv"), 1000, 100);

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/code/super/submod/app")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.candidate_count, 1);
        assert_eq!(report.totals.remove_count, 0);
        assert_eq!(report.items[0].decision, PruneDecision::Keep);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed),
            "expected CHECK_FAILED inside submodule subdir, got: {:?}",
            report.items[0].reasons
        );

        // 2. Forged `.git` file pointing to a nonexistent directory, scanning a subdir beneath it.
        let fs2 = FakeSafeFs::new();
        fs2.add_dir(Path::new("/code"), 1, 1000, 100);
        fs2.add_dir(Path::new("/code/forged"), 1, 1000, 100);
        fs2.add_file(
            Path::new("/code/forged/.git"),
            1,
            1000,
            100,
            b"gitdir: /nonexistent/evil\n".to_vec(),
        );
        fs2.add_dir(Path::new("/code/forged/nested"), 1, 1000, 100);
        make_old_venv(&fs2, Path::new("/code/forged/nested/.venv"), 1000, 100);

        let report2 = scan_roots_with_options(
            &fs2,
            &FakeHandleProbe::default(),
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/code/forged/nested")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report2.totals.candidate_count, 1);
        assert_eq!(report2.totals.remove_count, 0);
        assert_eq!(report2.items[0].decision, PruneDecision::Keep);
        assert!(
            report2.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed),
            "expected CHECK_FAILED inside forged-git subdir, got: {:?}",
            report2.items[0].reasons
        );
    }

    #[test]
    fn workspace_member_pnpm_patches_emits_single_keep_item_without_conflicting_remove() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/mono"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/package.json"),
            1,
            1000,
            100,
            br#"{"name": "mono"}"#.to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-workspace.yaml"),
            1,
            1000,
            100,
            b"packages:\n  - 'packages/*'\n".to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-lock.yaml"),
            1,
            1000,
            100,
            b"lockfileVersion: '9.0'\n".to_vec(),
        );
        fs.add_dir(Path::new("/mono/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages/a"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/packages/a/package.json"),
            1,
            1000,
            100,
            br#"{"name": "@org/a"}"#.to_vec(),
        );
        fs.add_dir(Path::new("/mono/packages/a/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages/b"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/packages/b/package.json"),
            1,
            1000,
            100,
            br#"{"name": "@org/b"}"#.to_vec(),
        );
        fs.add_dir(Path::new("/mono/packages/b/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages/b/.pnpm_patches"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/packages/b/.pnpm_patches/dep@1.0.0.patch"),
            1,
            1000,
            100,
            b"diff".to_vec(),
        );

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/mono")],
            &old_options(1000),
        )
        .unwrap();

        assert_eq!(
            report.items.len(),
            1,
            "expected exactly one workspace item without duplicates, got: {:?}",
            report.items
        );
        assert_eq!(report.totals.remove_count, 0);
        assert_eq!(report.items[0].decision, PruneDecision::Keep);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::Signature && r.message.contains(".pnpm_patches")),
            "expected SIGNATURE reason naming .pnpm_patches, got: {:?}",
            report.items[0].reasons
        );
    }

    #[test]
    fn multi_dir_workspace_checks_enclosing_repo_and_tracked_files_for_every_member() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/mono"), 1, 1000, 100);
        fs.add_file(
            Path::new("/mono/package.json"),
            1,
            1000,
            100,
            br#"{"name": "mono"}"#.to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-workspace.yaml"),
            1,
            1000,
            100,
            b"packages:\n  - 'packages/*'\n".to_vec(),
        );
        fs.add_file(
            Path::new("/mono/pnpm-lock.yaml"),
            1,
            1000,
            100,
            b"lockfileVersion: '9.0'\n".to_vec(),
        );
        // Primary `node_modules` at `/mono/node_modules` is NOT inside any git repository.
        fs.add_dir(Path::new("/mono/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/mono/packages"), 1, 1000, 100);

        // Member `packages/subrepo` IS its own git repository tracking files inside its `node_modules`.
        let subrepo = Path::new("/mono/packages/subrepo");
        let subrepo_id = fs.add_dir(subrepo, 1, 1000, 100);
        let sub_git_id = fs.add_dir(&subrepo.join(".git"), 1, 1000, 100);
        fs.add_file(
            &subrepo.join("package.json"),
            1,
            1000,
            100,
            br#"{"name": "@org/subrepo"}"#.to_vec(),
        );
        let sub_nm = subrepo.join("node_modules");
        fs.add_dir(&sub_nm, 1, 1000, 100);

        let mut git = FakeGitInspector::new();
        git.identities.insert(
            subrepo.to_path_buf(),
            Ok(RepoIdentity {
                worktree_root: subrepo.to_path_buf(),
                worktree_id: subrepo_id,
                git_dir: subrepo.join(".git"),
                git_dir_id: sub_git_id,
                common_dir: subrepo.join(".git"),
                common_dir_id: sub_git_id,
                is_linked_worktree: false,
                is_partial_clone: false,
            }),
        );
        git.worktrees.insert(subrepo.to_path_buf(), Ok(Vec::new()));
        git.tracked_dirs
            .insert((subrepo.to_path_buf(), sub_nm.clone()), Ok(true));

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &FakeLiveRuns::default(),
            &[PathBuf::from("/mono")],
            &old_options(1000),
        )
        .unwrap();

        assert_eq!(report.items.len(), 1);
        assert_eq!(report.totals.remove_count, 0);
        assert_eq!(report.items[0].decision, PruneDecision::Keep);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::TrackedFiles),
            "expected TRACKED_FILES from member enclosing repo, got: {:?}",
            report.items[0].reasons
        );

        // Now mark `sub_nm` untracked, but give `subrepo/.git/HEAD` a recent mtime -> RECENT.
        git.tracked_dirs
            .insert((subrepo.to_path_buf(), sub_nm), Ok(false));
        let now_ns = old_options(1000).now_utc_ns;
        fs.add_file(
            &subrepo.join(".git/HEAD"),
            1,
            1000,
            now_ns,
            b"ref: refs/heads/main\n".to_vec(),
        );
        let report_recent = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &FakeLiveRuns::default(),
            &[PathBuf::from("/mono")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report_recent.totals.remove_count, 0);
        assert!(
            report_recent.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::Recent),
            "expected RECENT from member enclosing repo git activity, got: {:?}",
            report_recent.items[0].reasons
        );

        // Even with a nested member repo (`subrepo`), a live run in `/mono` must still
        // protect the workspace item via `PROJECT_IN_USE` (never narrow scope to `subrepo`).
        fs.add_file(
            &subrepo.join(".git/HEAD"),
            1,
            1000,
            100,
            b"ref: refs/heads/main\n".to_vec(),
        );
        let live_mono = FakeLiveRuns {
            dirs: vec![PathBuf::from("/mono")],
            fail: false,
        };
        let report_in_use = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &live_mono,
            &[PathBuf::from("/mono")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report_in_use.totals.remove_count, 0);
        assert!(
            report_in_use.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::ProjectInUse),
            "expected PROJECT_IN_USE for live run in workspace root /mono, got: {:?}",
            report_in_use.items[0].reasons
        );
    }

    #[test]
    fn ignored_symlink_pointing_into_eligible_artifact_is_still_uncovered() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let main_repo = Path::new("/code/main");
        fs.add_dir(main_repo, 1, 1000, 100);
        let common_id = fs.add_dir(&main_repo.join(".git"), 1, 1000, 100);
        fs.add_dir(&main_repo.join(".git/worktrees"), 1, 1000, 100);
        let admin_id = fs.add_dir(&main_repo.join(".git/worktrees/wt1"), 1, 1000, 100);

        let wt1 = Path::new("/code/wt1");
        let wt1_id = fs.add_dir(wt1, 1, 1000, 100);
        fs.add_file(
            &wt1.join(".git"),
            1,
            1000,
            100,
            b"gitdir: /code/main/.git/worktrees/wt1\n".to_vec(),
        );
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
        // Eligible Cargo target artifact inside `wt1`.
        fs.add_file(
            &wt1.join("Cargo.toml"),
            1,
            1000,
            100,
            b"[package]\nname = \"demo\"\n".to_vec(),
        );
        fs.add_dir(&wt1.join("target"), 1, 1000, 100);
        fs.add_file(
            &wt1.join("target/.rustc_info.json"),
            1,
            1000,
            100,
            b"{}".to_vec(),
        );
        fs.add_file(
            &wt1.join("target/CACHEDIR.TAG"),
            1,
            1000,
            100,
            b"Signature: 8a477f597d28d172789f06886806bc55\n".to_vec(),
        );
        fs.add_dir(&wt1.join("target/debug"), 1, 1000, 100);
        fs.add_dir(&wt1.join("target/debug/.fingerprint"), 1, 1000, 100);
        fs.add_file(&wt1.join("target/debug/foo"), 1, 1000, 100, b"bin".to_vec());

        // Ignored symlink `.env` outside `target/` pointing INTO `target/debug/foo`.
        fs.add_symlink(
            &wt1.join(".env"),
            1,
            1000,
            100,
            PathBuf::from("target/debug/foo"),
        );
        // Ignored directory `scratch/` containing a symlink pointing INTO `target/debug/foo`.
        fs.add_dir(&wt1.join("scratch"), 1, 1000, 100);
        fs.add_symlink(
            &wt1.join("scratch/link"),
            1,
            1000,
            100,
            PathBuf::from("../target/debug/foo"),
        );
        // Symlink INSIDE eligible `target/debug/` pointing outside: must still be covered by `target/`.
        fs.add_symlink(
            &wt1.join("target/debug/inner_link"),
            1,
            1000,
            100,
            PathBuf::from("/code/outside"),
        );

        let mut git = FakeGitInspector::new();
        git.identities.insert(
            wt1.to_path_buf(),
            Ok(RepoIdentity {
                worktree_root: wt1.to_path_buf(),
                worktree_id: wt1_id,
                git_dir: main_repo.join(".git/worktrees/wt1"),
                git_dir_id: admin_id,
                common_dir: main_repo.join(".git"),
                common_dir_id: common_id,
                is_linked_worktree: true,
                is_partial_clone: false,
            }),
        );
        let oid = ObjectId("0123456789abcdef0123456789abcdef01234567".to_owned());
        git.worktrees.insert(
            wt1.to_path_buf(),
            Ok(vec![WorktreeInfo {
                path: wt1.to_path_buf(),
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
        git.tracked_dirs
            .insert((wt1.to_path_buf(), wt1.join("target")), Ok(false));
        git.statuses.insert(
            wt1.to_path_buf(),
            Ok(StatusReport {
                head: Some(oid),
                branch: Some("feat".to_owned()),
                ignored_paths: vec![
                    PathBuf::from(".env"),
                    PathBuf::from("scratch/"),
                    PathBuf::from("target/debug/inner_link"),
                ],
                ..StatusReport::default()
            }),
        );
        git.pushed.insert(wt1.to_path_buf(), Ok(true));

        let mut opts = old_options(1000);
        opts.kinds = vec![ArtifactKind::Worktree, ArtifactKind::CargoTarget];

        let report = scan_roots_with_options(
            &fs,
            &FakeHandleProbe::default(),
            &git,
            &FakeLiveRuns::default(),
            &[wt1.to_path_buf()],
            &opts,
        )
        .unwrap();

        let target_item = report
            .items
            .iter()
            .find(|i| i.kind == ArtifactKind::CargoTarget)
            .expect("cargo target item present");
        assert_eq!(
            target_item.decision,
            PruneDecision::Remove,
            "target/ must be eligible for this test: {:?}",
            target_item.reasons
        );

        let wt_item = report
            .items
            .iter()
            .find(|i| i.kind == ArtifactKind::Worktree)
            .expect("worktree item present");
        assert_eq!(wt_item.decision, PruneDecision::Keep);
        let ign_reason = wt_item
            .reasons
            .iter()
            .find(|r| r.code == PruneReason::IgnoredFiles)
            .expect("expected IGNORED_FILES reason");
        assert!(
            ign_reason.message.contains(".env"),
            "expected .env in ignored files message: {}",
            ign_reason.message
        );
        assert!(
            ign_reason.message.contains("scratch/link"),
            "expected scratch/link in ignored files message: {}",
            ign_reason.message
        );
        assert!(
            !ign_reason.message.contains("inner_link"),
            "symlink inside eligible target/debug/ should be covered: {}",
            ign_reason.message
        );
    }

    #[test]
    fn evaluate_worktree_without_cached_identity_still_enforces_worktree_rules() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        let wt = Path::new("/code/main");
        let wt_id = fs.add_dir(wt, 1, 1000, 100);
        let git_id = fs.add_dir(&wt.join(".git"), 1, 1000, 100);

        let mut git = FakeGitInspector::new();
        git.identities.insert(
            wt.to_path_buf(),
            Ok(RepoIdentity {
                worktree_root: wt.to_path_buf(),
                worktree_id: wt_id,
                git_dir: wt.join(".git"),
                git_dir_id: git_id,
                common_dir: wt.join(".git"),
                common_dir_id: git_id,
                is_linked_worktree: false,
                is_partial_clone: false,
            }),
        );
        git.statuses
            .insert(wt.to_path_buf(), Ok(StatusReport::default()));

        let root_res = fs.resolve(Path::new("/code")).unwrap();
        let root_dir = fs.open_root(&root_res.path).unwrap();
        let open_roots = vec![(root_res, root_dir)];
        let resolved_graph = ResolvedDependencyGraph::default();
        let empty_identities = HashMap::new();
        let empty_worktrees = HashMap::new();
        let options = old_options(1000);
        let ctx = EvalContext {
            open_roots: &open_roots,
            keep_resolved: &[],
            resolved_graph: &resolved_graph,
            repo_identities: &empty_identities,
            repo_worktrees: &empty_worktrees,
            handle_uses: &[],
            handle_error: None,
            critical_unreadable: &[],
            live_run_cwds: &[],
            live_runs_error: None,
            global_check_errors: &[],
            options: &options,
            opts: PathMatchOptions::platform_default(),
        };

        let eval = evaluate_worktree(&fs, &git, wt, &[], &ctx, None);
        assert_eq!(eval.doc.decision, PruneDecision::Keep);
        assert!(
            eval.doc
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::MainWorktree),
            "expected MAIN_WORKTREE even when repo_identities cache had no entry: {:?}",
            eval.doc.reasons
        );
    }

    #[test]
    fn handle_path_fallback_and_non_notfound_resolve_error_fail_closed() {
        use std::ops::ControlFlow;

        struct ResolveDeniedFs {
            inner: FakeSafeFs,
            deny_path: PathBuf,
        }

        impl SafeFs for ResolveDeniedFs {
            type Dir = <FakeSafeFs as SafeFs>::Dir;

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
            fn lstat_at(
                &self,
                dir: &Self::Dir,
                name: &OsStr,
            ) -> io::Result<runleash_core::traits::EntryStat> {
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
            ) -> Result<Vec<u8>, runleash_core::traits::ReadError> {
                self.inner.read_regular_file_capped(dir, name, max_bytes)
            }
            fn resolve(&self, path: &Path) -> io::Result<ResolvedPath> {
                if path == self.deny_path {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "permission denied",
                    ));
                }
                self.inner.resolve(path)
            }
            fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>> {
                self.inner.mounts_beneath(dir)
            }
            fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()> {
                self.inner.sync_dir(dir)
            }
            fn rename_exclusive(
                &self,
                parent: &Self::Dir,
                from: &OsStr,
                to: &OsStr,
            ) -> io::Result<()> {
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

        // 1. Unlinked handle (`NotFound` on resolve) inside `.venv` falls back to component match -> IN_USE.
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/app"), 1, 1000, 100);
        make_old_venv(&fs, Path::new("/code/app/.venv"), 1000, 100);

        let handles_unlinked = FakeHandleProbe::new(HandleReport {
            uses: vec![HandleUse {
                proc: ProcInfo {
                    id: ProcId {
                        pid: 42,
                        start: Some(1),
                    },
                    ppid: 1,
                    pgid: 42,
                    sid: 42,
                    uid: 1000,
                    name: OsString::from("python3"),
                    zombie: false,
                },
                kind: HandleKind::OpenFd,
                path: PathBuf::from("/code/app/.venv/lib/unlinked.so"),
                file_id: None,
            }],
            unreadable: Vec::new(),
        });

        let report = scan_roots_with_options(
            &fs,
            &handles_unlinked,
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report.totals.remove_count, 0);
        assert!(
            report.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::InUse),
            "expected IN_USE via path_components_inside fallback, got: {:?}",
            report.items[0].reasons
        );

        // 2. Non-NotFound resolve error on an open handle path -> CHECK_FAILED.
        let deny_fs = ResolveDeniedFs {
            inner: fs,
            deny_path: PathBuf::from("/other/unreadable/file"),
        };
        let handles_denied = FakeHandleProbe::new(HandleReport {
            uses: vec![HandleUse {
                proc: ProcInfo {
                    id: ProcId {
                        pid: 99,
                        start: Some(1),
                    },
                    ppid: 1,
                    pgid: 99,
                    sid: 99,
                    uid: 1000,
                    name: OsString::from("python3"),
                    zombie: false,
                },
                kind: HandleKind::OpenFd,
                path: PathBuf::from("/other/unreadable/file"),
                file_id: None,
            }],
            unreadable: Vec::new(),
        });
        let report_denied = scan_roots_with_options(
            &deny_fs,
            &handles_denied,
            &FakeGitInspector::new(),
            &FakeLiveRuns::default(),
            &[PathBuf::from("/code")],
            &old_options(1000),
        )
        .unwrap();
        assert_eq!(report_denied.totals.remove_count, 0);
        assert!(
            report_denied.items[0]
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::CheckFailed),
            "expected CHECK_FAILED on non-NotFound handle resolve error, got: {:?}",
            report_denied.items[0].reasons
        );
    }

    #[test]
    fn lookup_worktree_branch_head_matches_through_symlinks_and_case_folding() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/private"), 1, 1000, 100);
        fs.add_dir(Path::new("/private/var"), 1, 1000, 100);
        fs.add_dir(Path::new("/private/var/WorkTree"), 1, 1000, 100);
        fs.add_symlink(
            Path::new("/var"),
            1,
            1000,
            100,
            PathBuf::from("/private/var"),
        );

        let common_dir = PathBuf::from("/private/var/repo/.git");
        let oid = ObjectId("0123456789abcdef0123456789abcdef01234567".to_owned());
        let mut repo_worktrees = HashMap::new();
        repo_worktrees.insert(
            common_dir.clone(),
            Ok(vec![WorktreeInfo {
                path: PathBuf::from("/var/WorkTree"),
                git_dir: None,
                head: Some(oid.clone()),
                branch: Some("feat-branch".to_owned()),
                is_main: false,
                is_bare: false,
                is_detached: false,
                is_locked: false,
                lock_reason: None,
                is_prunable: false,
            }]),
        );

        let empty_identities = HashMap::new();
        let resolved_graph = ResolvedDependencyGraph::default();
        let options = old_options(1000);
        let empty_open_roots: Vec<(ResolvedPath, <FakeSafeFs as SafeFs>::Dir)> = Vec::new();
        let ctx = EvalContext {
            open_roots: &empty_open_roots,
            keep_resolved: &[],
            resolved_graph: &resolved_graph,
            repo_identities: &empty_identities,
            repo_worktrees: &repo_worktrees,
            handle_uses: &[],
            handle_error: None,
            critical_unreadable: &[],
            live_run_cwds: &[],
            live_runs_error: None,
            global_check_errors: &[],
            options: &options,
            opts: PathMatchOptions {
                case_insensitive: true,
            },
        };

        let (branch, head) =
            lookup_worktree_branch_head(&fs, &ctx, &common_dir, Path::new("/private/var/WorkTree"));
        assert_eq!(branch.as_deref(), Some("feat-branch"));
        assert_eq!(head.as_deref(), Some(oid.as_str()));
    }
}
