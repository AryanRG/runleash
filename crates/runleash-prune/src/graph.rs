//! Consumer-to-target dependency graph for external dependency detection (section 3.5.4).
//!
//! Covers all 7 edge sources:
//! 1. Linked worktree to its administrative directory (`.git`, `worktrees/*/gitdir`, `commondir`)
//! 2. Repository to borrowed objects (`objects/info/alternates`, recursively)
//! 3. Environment to base interpreter (`pyvenv.cfg` keys + `bin/python*` symlinks)
//! 4. Environment to source trees (absolute lines in `*.pth` + `file:` URLs in `direct_url.json`)
//! 5. Project to shared dependencies (symlinks named `.venv`, `venv`, `node_modules`, `target`)
//! 6. `node_modules` item to linked packages (top-level and `@scope/*` symlinks)
//! 7. Cargo project to shared target (`build.target-dir` in `.cargo/config.toml`)

use std::collections::{BTreeSet, HashSet};
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use runleash_core::paths::{PathMatchOptions, is_inside_for_protection};
use runleash_core::reason::ArtifactKind;
use runleash_core::traits::{
    FileId, FileKind, GitInspector, ReadError, RepoIdentity, ResolvedPath, SafeFs, WorktreeInfo,
};

use crate::repo::{
    enclosing_repositories, find_and_verify_fs_identity, parse_gitdir_pointer, resolved_paths_equal,
};
use crate::signatures::venv::{PyvenvCfg, parse_direct_url};
use crate::{MAX_READ_BYTES, read_dir_sorted};

/// Directed edge from a consumer path to a depended-upon target path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DependencyEdge {
    pub consumer: PathBuf,
    pub target: PathBuf,
    pub reason: String,
    /// True when the consumer is a project directory pointing to a dependency that may
    /// be its own artifact (Cargo `build.target-dir` or project symlink).
    pub is_project_own_artifact: bool,
}

/// Dependency graph built across scanned roots, registered worktrees, and consumer roots.
#[derive(Clone, Debug, Default)]
pub struct DependencyGraph {
    pub edges: Vec<DependencyEdge>,
    /// Cargo `build.target-dir` mappings `(project_root, resolved_target_dir)` discovered
    /// during the graph walk so custom-named Cargo targets can be recognized.
    pub cargo_target_dirs: Vec<(PathBuf, PathBuf)>,
}

/// Pre-resolved edge for fast, symlink- and case-safe containment checks.
#[derive(Clone, Debug)]
struct ResolvedEdge {
    consumer_display: PathBuf,
    consumer: ResolvedPath,
    target: ResolvedPath,
    reason: String,
    is_project_own_artifact: bool,
}

/// Indexed dependency graph with all consumer and target paths resolved via `SafeFs`.
#[derive(Clone, Debug, Default)]
pub struct ResolvedDependencyGraph {
    edges: Vec<ResolvedEdge>,
    pub cargo_target_dirs: Vec<(PathBuf, PathBuf)>,
}

#[derive(Debug, Default)]
struct DependencyWalk {
    visited: HashSet<FileId>,
    repositories: BTreeSet<PathBuf>,
}

/// Registrations read during one item's recheck. A single verified Git common
/// directory covers its main checkout and every linked worktree.
#[derive(Debug, Default)]
pub(crate) struct WorktreeConsumers {
    common_dirs: HashSet<FileId>,
    paths: BTreeSet<PathBuf>,
}

impl WorktreeConsumers {
    pub(crate) fn include(&mut self, repo: &RepoIdentity, worktrees: &[WorktreeInfo]) {
        self.common_dirs.insert(repo.common_dir_id);
        for wt in worktrees {
            if !wt.is_bare && !wt.is_prunable {
                self.paths.insert(wt.path.clone());
            }
        }
    }

    /// Rediscover the repositories under and above the requested roots. Resolve
    /// their current registrations before scanning the additional consumers.
    pub(crate) fn recheck<F: SafeFs, G: GitInspector>(
        mut self,
        fs: &F,
        git: &G,
        roots: &[(ResolvedPath, F::Dir)],
        uid: u32,
        configured: &[PathBuf],
    ) -> io::Result<ResolvedDependencyGraph> {
        let mut graph = DependencyGraph::default();
        let mut walk = DependencyWalk::default();
        for (root, dir) in roots {
            let id = fs.identity(dir)?;
            if !resolved_paths_equal(root, &fs.resolve(&root.path)?, id) {
                return Err(io::Error::other("dependency root changed since scan"));
            }
            walk_for_dependencies(fs, &root.path, dir, id, &mut walk, &mut graph)?;
            let enclosing =
                enclosing_repositories(fs, &root.path, uid).map_err(io::Error::other)?;
            walk.repositories
                .extend(enclosing.into_iter().map(|repo| repo.worktree_root));
        }

        for root in &walk.repositories {
            let repo = find_and_verify_fs_identity(fs, root, uid)
                .map_err(io::Error::other)?
                .filter(|repo| repo.worktree_root == *root)
                .ok_or_else(|| io::Error::other("consumer repository disappeared"))?;
            if self.common_dirs.contains(&repo.common_dir_id) {
                continue;
            }
            let id = git.verify_identity(root).map_err(io::Error::other)?;
            if repo.into_repo_identity(id.is_partial_clone) != id {
                return Err(io::Error::other("consumer repository identity changed"));
            }
            let worktrees = git.worktrees(root).map_err(io::Error::other)?;
            self.include(&id, &worktrees);
        }

        self.paths.extend(configured.iter().cloned());
        for path in self.paths {
            graph.add_root(fs, &path, &mut walk)?;
        }
        graph.resolve(fs)
    }
}

impl DependencyGraph {
    /// Builds the dependency graph across `roots` (requested scan roots, registered
    /// worktrees, and configured `prune.consumer_roots`) strictly via `SafeFs`.
    pub fn build<F: SafeFs>(fs: &F, roots: &[PathBuf]) -> io::Result<Self> {
        let mut graph = Self::default();
        let mut walk = DependencyWalk::default();
        for root in roots {
            graph.add_root(fs, root, &mut walk)?;
        }
        Ok(graph)
    }

    fn add_root<F: SafeFs>(
        &mut self,
        fs: &F,
        root: &Path,
        walk: &mut DependencyWalk,
    ) -> io::Result<()> {
        let resolved = fs.resolve(root)?;
        let dir = fs.open_root(&resolved.path)?;
        let id = fs.identity(&dir)?;
        if resolved.ids.first() != Some(&id) {
            return Err(io::Error::other("dependency root changed during scan"));
        }
        walk_for_dependencies(fs, &resolved.path, &dir, id, walk, self)
            .map_err(|err| io::Error::other(format!("scanning {}: {err}", root.display())))
    }

    /// Resolves all consumer and target paths in the graph through `SafeFs::resolve`
    /// for safe component and `FileId` matching (section 3.5.3).
    pub fn resolve<F: SafeFs>(&self, fs: &F) -> io::Result<ResolvedDependencyGraph> {
        let mut resolved_edges = Vec::with_capacity(self.edges.len());
        for edge in &self.edges {
            let consumer = fs.resolve(&edge.consumer)?;
            let target = fs.resolve(&edge.target)?;
            resolved_edges.push(ResolvedEdge {
                consumer_display: edge.consumer.clone(),
                consumer,
                target,
                reason: edge.reason.clone(),
                is_project_own_artifact: edge.is_project_own_artifact,
            });
        }
        Ok(ResolvedDependencyGraph {
            edges: resolved_edges,
            cargo_target_dirs: self.cargo_target_dirs.clone(),
        })
    }
}

impl ResolvedDependencyGraph {
    /// Returns external dependency descriptions for a candidate whose directories are
    /// `item_dirs` and whose owning project (for non-worktree artifacts) is `owning_project`.
    #[must_use]
    pub fn external_dependents(
        &self,
        kind: ArtifactKind,
        item_dirs: &[ResolvedPath],
        owning_project: Option<&ResolvedPath>,
        opts: PathMatchOptions,
    ) -> Vec<String> {
        let mut reasons = Vec::new();
        let mut seen = HashSet::new();

        for edge in &self.edges {
            // Target must lie inside at least one directory of this candidate.
            let target_inside = item_dirs
                .iter()
                .any(|dir| is_inside_for_protection(&edge.target, dir, opts));
            if !target_inside {
                continue;
            }

            // An edge within one item is not external (section 3.5.4).
            let consumer_inside_item = item_dirs
                .iter()
                .any(|dir| is_inside_for_protection(&edge.consumer, dir, opts));
            if consumer_inside_item {
                continue;
            }

            // An edge from a project to its own artifact is not external (section 3.5.4).
            if edge.is_project_own_artifact && kind != ArtifactKind::Worktree {
                if let Some(owner) = owning_project {
                    let consumer_is_owner = is_inside_for_protection(&edge.consumer, owner, opts)
                        && is_inside_for_protection(owner, &edge.consumer, opts);
                    let target_inside_owner = is_inside_for_protection(&edge.target, owner, opts);
                    if consumer_is_owner && target_inside_owner {
                        continue;
                    }
                }
            }

            let msg = format!(
                "{} depends on this via {}",
                edge.consumer_display.to_string_lossy(),
                edge.reason
            );
            if seen.insert(msg.clone()) {
                reasons.push(msg);
            }
        }

        reasons
    }
}

/// Only genuine absence is optional. In particular, a symlink, a denied read or
/// a file above the read cap is not evidence that there is no dependency.
fn optional<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn read_text<F: SafeFs>(fs: &F, dir: &F::Dir, name: &OsStr) -> io::Result<String> {
    let bytes = fs
        .read_regular_file_capped(dir, name, MAX_READ_BYTES)
        .map_err(|err| match err {
            ReadError::NotFound => io::Error::from(io::ErrorKind::NotFound),
            _ => io::Error::other(format!("failed to read {name:?}: {err}")),
        })?;
    String::from_utf8(bytes).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn read_pointer<F: SafeFs>(fs: &F, dir: &F::Dir, name: &str) -> io::Result<PathBuf> {
    let text = read_text(fs, dir, OsStr::new(name))?;
    let raw = text.trim_end_matches(['\r', '\n']);
    if raw.is_empty() {
        return Err(io::Error::other(format!("empty {name} pointer")));
    }
    Ok(PathBuf::from(raw))
}

/// Depth-first walk collecting dependency edges without following symlinks.
fn walk_for_dependencies<F: SafeFs>(
    fs: &F,
    dir_path: &Path,
    dir: &F::Dir,
    dir_id: FileId,
    walk: &mut DependencyWalk,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    if !walk.visited.insert(dir_id) {
        return Ok(());
    }

    let entries = read_dir_sorted(fs, dir)?;
    let has = |name: &str| entries.iter().any(|e| e == OsStr::new(name));
    if has(".git") {
        walk.repositories.insert(dir_path.to_path_buf());
        collect_git_edges(fs, dir_path, dir, graph)?;
    }
    if has("pyvenv.cfg") {
        return collect_venv_edges(fs, dir_path, dir, graph);
    }
    if has(".cargo") {
        collect_cargo_config_edges(fs, dir_path, dir, graph)?;
    }
    if dir_path.file_name() == Some(OsStr::new("node_modules")) {
        return collect_node_modules_edges(fs, dir_path, dir, &entries, graph);
    }

    for entry in entries {
        let stat = fs.lstat_at(dir, &entry)?;
        if stat.kind == FileKind::Symlink
            && matches!(
                entry.to_str(),
                Some(".venv" | "venv" | "node_modules" | "target")
            )
        {
            graph.edges.push(DependencyEdge {
                consumer: dir_path.to_path_buf(),
                target: dir_path.join(fs.read_link_at(dir, &entry)?),
                reason: format!("symlink `{}`", entry.to_string_lossy()),
                is_project_own_artifact: true,
            });
        }

        if stat.kind != FileKind::Directory
            || entry == OsStr::new(".git")
            || entry.as_bytes().starts_with(b".runleash-trash-")
        {
            continue;
        }

        let child_path = dir_path.join(&entry);
        let child_dir = fs.open_dir_beneath(dir, Path::new(&entry))?;
        let child_id = fs.identity(&child_dir)?;
        if child_id != stat.id {
            return Err(io::Error::other(
                "dependency directory changed while opening",
            ));
        }

        // Cargo output is not a consumer project.
        // Preserve repositories at the output root, as discovery does.
        if optional(fs.lstat_at(&child_dir, OsStr::new(".rustc_info.json")))?.is_some()
            && optional(fs.lstat_at(&child_dir, OsStr::new("CACHEDIR.TAG")))?.is_some()
            && optional(fs.lstat_at(&child_dir, OsStr::new(".git")))?.is_none()
        {
            walk.visited.insert(child_id);
            continue;
        }

        walk_for_dependencies(fs, &child_path, &child_dir, child_id, walk, graph)?;
    }
    Ok(())
}

/// Edge types 1 & 2: linked worktree admin dirs and recursive `objects/info/alternates`.
fn collect_git_edges<F: SafeFs>(
    fs: &F,
    repo_root: &Path,
    repo_dir: &F::Dir,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    let (common_path, common_dir) = match fs.lstat_at(repo_dir, OsStr::new(".git"))?.kind {
        FileKind::Directory => {
            let git_path = repo_root.join(".git");
            let git_dir = fs.open_dir_beneath(repo_dir, Path::new(".git"))?;
            let worktrees = optional(fs.open_dir_beneath(&git_dir, Path::new("worktrees")))?;
            if let Some(wt_root) = worktrees {
                for wt_name in read_dir_sorted(fs, &wt_root)? {
                    let admin = fs.open_dir_beneath(&wt_root, Path::new(&wt_name))?;
                    let admin_path = git_path.join("worktrees").join(&wt_name);
                    let dot_git = admin_path.join(read_pointer(fs, &admin, "gitdir")?);
                    let consumer = dot_git
                        .parent()
                        .ok_or_else(|| io::Error::other("invalid gitdir pointer"))?;
                    graph.edges.push(DependencyEdge {
                        consumer: consumer.to_path_buf(),
                        target: admin_path.clone(),
                        reason: "linked worktree admin directory".to_owned(),
                        is_project_own_artifact: false,
                    });
                    graph.edges.push(DependencyEdge {
                        consumer: consumer.to_path_buf(),
                        target: git_path.clone(),
                        reason: "linked worktree common git directory".to_owned(),
                        is_project_own_artifact: false,
                    });
                }
            }
            (git_path, git_dir)
        }
        FileKind::Regular => {
            let text = read_text(fs, repo_dir, OsStr::new(".git"))?;
            let raw = parse_gitdir_pointer(&text)
                .ok_or_else(|| io::Error::other("invalid .git pointer"))?;
            let admin_path = fs.resolve(&repo_root.join(raw))?.path;
            graph.edges.push(DependencyEdge {
                consumer: repo_root.to_path_buf(),
                target: admin_path.clone(),
                reason: "linked worktree `.git` pointer".to_owned(),
                is_project_own_artifact: false,
            });

            let admin = fs.open_root(&admin_path)?;
            let parent = admin_path.parent().and_then(Path::file_name);
            match optional(read_pointer(fs, &admin, "commondir"))? {
                Some(raw) => {
                    let common = fs.resolve(&admin_path.join(raw))?.path;
                    graph.edges.push(DependencyEdge {
                        consumer: repo_root.to_path_buf(),
                        target: common.clone(),
                        reason: "linked worktree `commondir`".to_owned(),
                        is_project_own_artifact: false,
                    });
                    let common_dir = fs.open_root(&common)?;
                    (common, common_dir)
                }
                None if parent == Some(OsStr::new("worktrees")) => {
                    return Err(io::Error::other("linked worktree has no commondir"));
                }
                None => (admin_path, admin),
            }
        }
        FileKind::Symlink | FileKind::Other => {
            return Err(io::Error::other("cannot inspect non-regular .git entry"));
        }
    };

    if let Some(objects) = optional(fs.open_dir_beneath(&common_dir, Path::new("objects")))? {
        let mut visited = HashSet::from([fs.identity(&objects)?]);
        collect_alternates_recursive(
            fs,
            repo_root,
            &common_path.join("objects"),
            &objects,
            &mut visited,
            graph,
        )?;
    }
    Ok(())
}

fn collect_alternates_recursive<F: SafeFs>(
    fs: &F,
    consumer_repo: &Path,
    objects_path: &Path,
    objects_dir: &F::Dir,
    visited_alternates: &mut HashSet<FileId>,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    let Some(info_dir) = optional(fs.open_dir_beneath(objects_dir, Path::new("info")))? else {
        return Ok(());
    };
    let Some(text) = optional(read_text(fs, &info_dir, OsStr::new("alternates")))? else {
        return Ok(());
    };

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let unquoted = unquote_alternates_line(trimmed);
        if unquoted.is_empty() {
            continue;
        }
        let alt_objects_path = objects_path.join(unquoted);
        graph.edges.push(DependencyEdge {
            consumer: consumer_repo.to_path_buf(),
            target: alt_objects_path.clone(),
            reason: "git `objects/info/alternates`".to_owned(),
            is_project_own_artifact: false,
        });

        let resolved_alt = fs.resolve(&alt_objects_path)?;
        let alt_dir = fs.open_root(&resolved_alt.path)?;
        if !visited_alternates.insert(fs.identity(&alt_dir)?) {
            continue;
        }
        collect_alternates_recursive(
            fs,
            consumer_repo,
            &resolved_alt.path,
            &alt_dir,
            visited_alternates,
            graph,
        )?;
    }
    Ok(())
}

fn unquote_alternates_line(line: &str) -> String {
    if line.len() >= 2 && line.starts_with('"') && line.ends_with('"') {
        let mut out = String::with_capacity(line.len() - 2);
        let mut chars = line[1..line.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        out
    } else {
        line.to_owned()
    }
}

/// Edge types 3 & 4: `pyvenv.cfg` interpreter paths, `bin/python*` symlinks,
/// absolute `*.pth` entries, and `file:` URLs in `direct_url.json`.
fn collect_venv_edges<F: SafeFs>(
    fs: &F,
    venv_path: &Path,
    venv_dir: &F::Dir,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    let text = read_text(fs, venv_dir, OsStr::new("pyvenv.cfg"))?;
    for target in PyvenvCfg::parse(&text).interpreter_dependency_paths() {
        graph.edges.push(DependencyEdge {
            consumer: venv_path.to_path_buf(),
            target,
            reason: "`pyvenv.cfg` base interpreter".to_owned(),
            is_project_own_artifact: false,
        });
    }

    if let Some(bin_dir) = optional(fs.open_dir_beneath(venv_dir, Path::new("bin")))? {
        let bin_path = venv_path.join("bin");
        for name in read_dir_sorted(fs, &bin_dir)? {
            if name.as_bytes().starts_with(b"python")
                && fs.lstat_at(&bin_dir, &name)?.kind == FileKind::Symlink
            {
                graph.edges.push(DependencyEdge {
                    consumer: venv_path.to_path_buf(),
                    target: bin_path.join(fs.read_link_at(&bin_dir, &name)?),
                    reason: format!("`bin/{}` symlink", name.to_string_lossy()),
                    is_project_own_artifact: false,
                });
            }
        }
    }

    for lib_rel in ["lib", "lib64", "local/lib"] {
        // Standard Linux venv layouts use a duplicate `lib64 -> lib` alias.
        if lib_rel == "lib64"
            && optional(fs.lstat_at(venv_dir, OsStr::new("lib64")))?
                .is_some_and(|st| st.kind == FileKind::Symlink)
            && fs.read_link_at(venv_dir, OsStr::new("lib64"))? == Path::new("lib")
        {
            continue;
        }
        let Some(lib_dir) = optional(fs.open_dir_beneath(venv_dir, Path::new(lib_rel)))? else {
            continue;
        };
        for py_name in read_dir_sorted(fs, &lib_dir)? {
            if !py_name.as_bytes().starts_with(b"python") {
                continue;
            }
            let py_dir = fs.open_dir_beneath(&lib_dir, Path::new(&py_name))?;
            for pkg_sub in ["site-packages", "dist-packages"] {
                if let Some(sp_dir) = optional(fs.open_dir_beneath(&py_dir, Path::new(pkg_sub)))? {
                    collect_site_packages_edges(fs, venv_path, &sp_dir, graph)?;
                }
            }
        }
    }
    Ok(())
}

fn collect_site_packages_edges<F: SafeFs>(
    fs: &F,
    venv_path: &Path,
    sp_dir: &F::Dir,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    for name in read_dir_sorted(fs, sp_dir)? {
        if name.as_bytes().ends_with(b".pth") {
            let text = read_text(fs, sp_dir, &name)?;
            for line in text.lines() {
                let trimmed = line.trim();
                let path = Path::new(trimmed);
                if path.is_absolute() {
                    graph.edges.push(DependencyEdge {
                        consumer: venv_path.to_path_buf(),
                        target: path.to_path_buf(),
                        reason: format!("`{}` path entry", name.to_string_lossy()),
                        is_project_own_artifact: false,
                    });
                }
            }
        } else if name.as_bytes().ends_with(b".dist-info") {
            let dist_dir = fs.open_dir_beneath(sp_dir, Path::new(&name))?;
            let file = OsStr::new("direct_url.json");
            let Some(text) = optional(read_text(fs, &dist_dir, file))? else {
                continue;
            };
            let url = parse_direct_url(text.as_bytes())
                .ok_or_else(|| io::Error::other("invalid direct_url.json"))?;
            if url.starts_with("file:") {
                let target = parse_file_url(&url)
                    .ok_or_else(|| io::Error::other("invalid file URL in direct_url.json"))?;
                graph.edges.push(DependencyEdge {
                    consumer: venv_path.to_path_buf(),
                    target,
                    reason: format!("`{}/direct_url.json`", name.to_string_lossy()),
                    is_project_own_artifact: false,
                });
            }
        }
    }
    Ok(())
}

/// Edge type 6: symlinks at top level of `node_modules` and one level down in `@scope` dirs.
fn collect_node_modules_edges<F: SafeFs>(
    fs: &F,
    nm_path: &Path,
    nm_dir: &F::Dir,
    entries: &[std::ffi::OsString],
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    for entry in entries {
        let st = fs.lstat_at(nm_dir, entry)?;
        if st.kind == FileKind::Symlink {
            graph.edges.push(DependencyEdge {
                consumer: nm_path.to_path_buf(),
                target: nm_path.join(fs.read_link_at(nm_dir, entry)?),
                reason: format!("node_modules symlink `{}`", entry.to_string_lossy()),
                is_project_own_artifact: false,
            });
        } else if st.kind == FileKind::Directory && entry.as_bytes().starts_with(b"@") {
            let scope_dir = fs.open_dir_beneath(nm_dir, Path::new(entry))?;
            let scope_path = nm_path.join(entry);
            for pkg in read_dir_sorted(fs, &scope_dir)? {
                if fs.lstat_at(&scope_dir, &pkg)?.kind == FileKind::Symlink {
                    graph.edges.push(DependencyEdge {
                        consumer: nm_path.to_path_buf(),
                        target: scope_path.join(fs.read_link_at(&scope_dir, &pkg)?),
                        reason: format!(
                            "node_modules symlink `{}/{}`",
                            entry.to_string_lossy(),
                            pkg.to_string_lossy()
                        ),
                        is_project_own_artifact: false,
                    });
                }
            }
        }
    }
    Ok(())
}

/// Edge type 7: `build.target-dir` in `.cargo/config.toml` or legacy `.cargo/config`.
fn collect_cargo_config_edges<F: SafeFs>(
    fs: &F,
    project_path: &Path,
    project_dir: &F::Dir,
    graph: &mut DependencyGraph,
) -> io::Result<()> {
    let cargo_dir = fs.open_dir_beneath(project_dir, Path::new(".cargo"))?;
    for cfg_name in ["config", "config.toml"] {
        let Some(text) = optional(read_text(fs, &cargo_dir, OsStr::new(cfg_name)))? else {
            continue;
        };
        let config: CargoConfig = toml::from_str(&text)
            .map_err(|_| io::Error::other(format!("invalid .cargo/{cfg_name}")))?;
        if let Some(raw) = config.build.and_then(|build| build.target_dir) {
            if raw.as_os_str().is_empty() {
                return Err(io::Error::other("empty Cargo build.target-dir"));
            }
            // Let the filesystem resolve symlinks *before* evaluating any parent components.
            let target = fs.resolve(&project_path.join(raw))?.path;
            graph
                .cargo_target_dirs
                .push((project_path.to_path_buf(), target.clone()));
            graph.edges.push(DependencyEdge {
                consumer: project_path.to_path_buf(),
                target,
                reason: format!("`.cargo/{cfg_name}` `build.target-dir`"),
                is_project_own_artifact: true,
            });
        }
        // Cargo prefers the extensionless file if both exist.
        break;
    }
    Ok(())
}

#[derive(serde::Deserialize)]
struct CargoConfig {
    build: Option<CargoBuild>,
}

#[derive(serde::Deserialize)]
struct CargoBuild {
    #[serde(rename = "target-dir")]
    target_dir: Option<PathBuf>,
}

/// Decodes a `file://` URL (e.g. `file:///code/my%20repo` or `file://localhost/code/repo`)
/// into a local absolute `PathBuf`.
#[must_use]
pub(crate) fn parse_file_url(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("file://")?;
    let path_part = if let Some(after_localhost) = rest.strip_prefix("localhost/") {
        format!("/{after_localhost}")
    } else if rest.starts_with('/') {
        rest.to_owned()
    } else {
        return None;
    };
    let decoded = percent_decode(&path_part)?;
    let path = PathBuf::from(decoded);
    path.is_absolute().then_some(path)
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;

    #[test]
    fn symlink_then_parent_and_inline_cargo_config_retain_external_consumers() {
        let fs = FakeSafeFs::new();
        for path in ["/a", "/a/src", "/a/env", "/b", "/b/.cargo"] {
            fs.add_dir(Path::new(path), 1, 1000, 100);
        }
        fs.add_symlink(Path::new("/b/sdk"), 1, 1000, 100, PathBuf::from("/a/src"));
        fs.add_symlink(
            Path::new("/b/.venv"),
            1,
            1000,
            100,
            PathBuf::from("sdk/../env"),
        );
        fs.add_file(
            Path::new("/b/.cargo/config.toml"),
            1,
            1000,
            100,
            br#"build = { target-dir = "sdk/../env" }"#.to_vec(),
        );
        let graph = DependencyGraph::build(&fs, &[PathBuf::from("/b")]).unwrap();
        let resolved = graph.resolve(&fs).unwrap();
        let deps = resolved.external_dependents(
            ArtifactKind::Venv,
            &[fs.resolve(Path::new("/a/env")).unwrap()],
            None,
            PathMatchOptions::platform_default(),
        );
        assert_eq!(deps.len(), 2);
        assert!(deps.iter().any(|d| d.contains("build.target-dir")));
        assert!(deps.iter().any(|d| d.contains(".venv")));
    }

    #[test]
    fn optional_cargo_config_may_be_absent_but_failed_reads_and_resolution_propagate() {
        let fs = FakeSafeFs::new();
        let roots = [PathBuf::from("/project")];
        fs.add_dir(&roots[0], 1, 1000, 100);
        fs.add_dir(Path::new("/project/.cargo"), 1, 1000, 100);
        assert!(DependencyGraph::build(&fs, &roots).is_ok());
        fs.add_symlink(
            Path::new("/project/target"),
            1,
            1000,
            100,
            PathBuf::from("target"),
        );
        let graph = DependencyGraph::build(&fs, &roots).unwrap();
        assert!(graph.resolve(&fs).is_err());
        fs.add_file(
            Path::new("/project/.cargo/config"),
            1,
            1000,
            100,
            vec![b'x'; MAX_READ_BYTES + 1],
        );
        assert!(DependencyGraph::build(&fs, &roots).is_err());
    }

    #[test]
    fn detects_all_external_dependency_edges_and_mutual_dependencies() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);

        // 1. Repo A with objects; Repo B borrows from Repo A via objects/info/alternates.
        fs.add_dir(Path::new("/code/repo-a"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-a/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-a/.git/objects"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-b"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-b/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-b/.git/objects"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/repo-b/.git/objects/info"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/repo-b/.git/objects/info/alternates"),
            1,
            1000,
            100,
            b"/code/repo-a/.git/objects\n".to_vec(),
        );

        // 2. Venv A and Venv B: Venv B uses Venv A as base interpreter and edits repo-a via direct_url.json.
        fs.add_dir(Path::new("/code/venv-a"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/venv-a/pyvenv.cfg"),
            1,
            1000,
            100,
            b"home = /usr/bin\n".to_vec(),
        );
        fs.add_dir(Path::new("/code/venv-a/bin"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/venv-a/bin/python"),
            1,
            1000,
            100,
            b"".to_vec(),
        );

        fs.add_dir(Path::new("/code/venv-b"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/venv-b/pyvenv.cfg"),
            1,
            1000,
            100,
            b"home = /code/venv-a/bin\n".to_vec(),
        );
        fs.add_dir(Path::new("/code/venv-b/lib"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/venv-b/lib/python3.12"), 1, 1000, 100);
        fs.add_dir(
            Path::new("/code/venv-b/lib/python3.12/site-packages"),
            1,
            1000,
            100,
        );
        fs.add_dir(
            Path::new("/code/venv-b/lib/python3.12/site-packages/pkg-0.1.dist-info"),
            1,
            1000,
            100,
        );
        fs.add_file(
            Path::new(
                "/code/venv-b/lib/python3.12/site-packages/pkg-0.1.dist-info/direct_url.json",
            ),
            1,
            1000,
            100,
            br#"{"url": "file:///code/repo-a"}"#.to_vec(),
        );

        // 3. Cargo project naming its own target-dir (internal, not external!)
        fs.add_dir(Path::new("/code/rust-app"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/rust-app/.cargo"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/rust-app/.cargo/config.toml"),
            1,
            1000,
            100,
            b"[build]\ntarget-dir = \"my-target\"\n".to_vec(),
        );
        fs.add_dir(Path::new("/code/rust-app/my-target"), 1, 1000, 100);

        // 4. Mutual dependency between two node_modules items
        fs.add_dir(Path::new("/code/nm-a"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/nm-a/node_modules"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/nm-b"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/nm-b/node_modules"), 1, 1000, 100);
        fs.add_symlink(
            Path::new("/code/nm-a/node_modules/from-b"),
            1,
            1000,
            100,
            PathBuf::from("../../nm-b/node_modules/pkg"),
        );
        fs.add_symlink(
            Path::new("/code/nm-b/node_modules/from-a"),
            1,
            1000,
            100,
            PathBuf::from("../../nm-a/node_modules/pkg"),
        );

        let graph = DependencyGraph::build(&fs, &[PathBuf::from("/code")]).unwrap();
        let resolved = graph.resolve(&fs).unwrap();
        let opts = PathMatchOptions::platform_default();

        // repo-a is depended on by repo-b (alternates) AND venv-b (direct_url)
        let repo_a_res = fs.resolve(Path::new("/code/repo-a")).unwrap();
        let repo_a_deps =
            resolved.external_dependents(ArtifactKind::Worktree, &[repo_a_res], None, opts);
        assert!(repo_a_deps.iter().any(|r| r.contains("alternates")));
        assert!(repo_a_deps.iter().any(|r| r.contains("direct_url.json")));

        // venv-a is depended on by venv-b
        let venv_a_res = fs.resolve(Path::new("/code/venv-a")).unwrap();
        let venv_a_deps =
            resolved.external_dependents(ArtifactKind::Venv, &[venv_a_res], None, opts);
        assert!(venv_a_deps.iter().any(|r| r.contains("pyvenv.cfg")));

        // rust-app's own `my-target` is NOT an external dependency
        let rust_owner = fs.resolve(Path::new("/code/rust-app")).unwrap();
        let rust_target = fs.resolve(Path::new("/code/rust-app/my-target")).unwrap();
        let rust_deps = resolved.external_dependents(
            ArtifactKind::CargoTarget,
            &[rust_target],
            Some(&rust_owner),
            opts,
        );
        assert!(
            rust_deps.is_empty(),
            "own target-dir should not be external: {rust_deps:?}"
        );

        // Mutual node_modules dependencies refuse BOTH
        let nm_a_res = fs.resolve(Path::new("/code/nm-a/node_modules")).unwrap();
        let nm_b_res = fs.resolve(Path::new("/code/nm-b/node_modules")).unwrap();
        assert!(
            !resolved
                .external_dependents(ArtifactKind::NodeModules, &[nm_a_res], None, opts)
                .is_empty()
        );
        assert!(
            !resolved
                .external_dependents(ArtifactKind::NodeModules, &[nm_b_res], None, opts)
                .is_empty()
        );
    }

    #[test]
    fn shared_intermediate_alternate_preserves_transitive_edges_for_all_consumers() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);

        // Base object store depended on transitively through `/code/mid`.
        fs.add_dir(Path::new("/code/base"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/base/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/base/.git/objects"), 1, 1000, 100);

        // Intermediate alternate repo pointing to `/code/base/.git/objects`.
        fs.add_dir(Path::new("/code/mid"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/mid/.git"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/mid/.git/objects"), 1, 1000, 100);
        fs.add_dir(Path::new("/code/mid/.git/objects/info"), 1, 1000, 100);
        fs.add_file(
            Path::new("/code/mid/.git/objects/info/alternates"),
            1,
            1000,
            100,
            b"/code/base/.git/objects\n".to_vec(),
        );

        // Two distinct consumer repos both pointing to `/code/mid/.git/objects`.
        for name in ["consumer-a", "consumer-b"] {
            let repo = PathBuf::from("/code").join(name);
            fs.add_dir(&repo, 1, 1000, 100);
            fs.add_dir(&repo.join(".git"), 1, 1000, 100);
            fs.add_dir(&repo.join(".git/objects"), 1, 1000, 100);
            fs.add_dir(&repo.join(".git/objects/info"), 1, 1000, 100);
            fs.add_file(
                &repo.join(".git/objects/info/alternates"),
                1,
                1000,
                100,
                b"/code/mid/.git/objects\n".to_vec(),
            );
        }

        // Also add a cycle between cyc-a and cyc-b to verify termination.
        for (name, target) in [
            ("cyc-a", "/code/cyc-b/.git/objects\n"),
            ("cyc-b", "/code/cyc-a/.git/objects\n"),
        ] {
            let repo = PathBuf::from("/code").join(name);
            fs.add_dir(&repo, 1, 1000, 100);
            fs.add_dir(&repo.join(".git"), 1, 1000, 100);
            fs.add_dir(&repo.join(".git/objects"), 1, 1000, 100);
            fs.add_dir(&repo.join(".git/objects/info"), 1, 1000, 100);
            fs.add_file(
                &repo.join(".git/objects/info/alternates"),
                1,
                1000,
                100,
                target.as_bytes().to_vec(),
            );
        }

        let graph = DependencyGraph::build(&fs, &[PathBuf::from("/code")]).unwrap();
        let resolved = graph.resolve(&fs).unwrap();
        let opts = PathMatchOptions::platform_default();
        let base_res = fs.resolve(Path::new("/code/base")).unwrap();
        let deps = resolved.external_dependents(ArtifactKind::Worktree, &[base_res], None, opts);

        assert!(
            deps.iter().any(|d| d.contains("/code/consumer-a")),
            "consumer-a should have transitive edge to base: {deps:?}"
        );
        assert!(
            deps.iter().any(|d| d.contains("/code/consumer-b")),
            "consumer-b should have transitive edge to base: {deps:?}"
        );
    }
}
