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

use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf};

use runleash_core::paths::{PathMatchOptions, is_inside_for_protection};
use runleash_core::reason::ArtifactKind;
use runleash_core::traits::{FileId, FileKind, ResolvedPath, SafeFs};

use crate::repo::parse_gitdir_pointer;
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

impl DependencyGraph {
    /// Builds the dependency graph across `roots` (requested scan roots, registered
    /// worktrees, and configured `prune.consumer_roots`) strictly via `SafeFs`.
    pub fn build<F: SafeFs>(fs: &F, roots: &[PathBuf]) -> io::Result<Self> {
        let mut graph = Self::default();
        let mut visited_dirs: HashSet<FileId> = HashSet::new();

        for root in roots {
            let Ok(resolved_root) = fs.resolve(root) else {
                continue;
            };
            let Ok(root_dir) = fs.open_root(&resolved_root.path) else {
                continue;
            };
            let Ok(root_id) = fs.identity(&root_dir) else {
                continue;
            };
            walk_for_dependencies(
                fs,
                &resolved_root.path,
                &root_dir,
                root_id,
                &mut visited_dirs,
                &mut graph,
            );
        }

        Ok(graph)
    }

    /// Resolves all consumer and target paths in the graph through `SafeFs::resolve`
    /// for safe component and `FileId` matching (section 3.5.3).
    #[must_use]
    pub fn resolve<F: SafeFs>(&self, fs: &F) -> ResolvedDependencyGraph {
        let mut resolved_edges = Vec::with_capacity(self.edges.len());
        for edge in &self.edges {
            let Ok(consumer) = fs.resolve(&edge.consumer) else {
                continue;
            };
            let Ok(target) = fs.resolve(&edge.target) else {
                continue;
            };
            resolved_edges.push(ResolvedEdge {
                consumer_display: edge.consumer.clone(),
                consumer,
                target,
                reason: edge.reason.clone(),
                is_project_own_artifact: edge.is_project_own_artifact,
            });
        }
        ResolvedDependencyGraph {
            edges: resolved_edges,
            cargo_target_dirs: self.cargo_target_dirs.clone(),
        }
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

/// Depth-first walk collecting dependency edges without following symlinks.
fn walk_for_dependencies<F: SafeFs>(
    fs: &F,
    dir_path: &Path,
    dir: &F::Dir,
    dir_id: FileId,
    visited_dirs: &mut HashSet<FileId>,
    graph: &mut DependencyGraph,
) {
    if !visited_dirs.insert(dir_id) {
        return;
    }

    let Ok(entries) = read_dir_sorted(fs, dir) else {
        return;
    };

    // 1. Check `.git` (linked worktree, main repo worktrees, and `objects/info/alternates`).
    if entries.iter().any(|e| e.as_os_str() == OsStr::new(".git")) {
        collect_git_edges(fs, dir_path, dir, graph);
    }

    // 2. Check `pyvenv.cfg` (interpreter deps, `bin/python` symlinks, `*.pth`, `direct_url.json`).
    if entries
        .iter()
        .any(|e| e.as_os_str() == OsStr::new("pyvenv.cfg"))
    {
        collect_venv_edges(fs, dir_path, dir, graph);
        // No need to descend further into a venv looking for nested projects.
        return;
    }

    // 3. Check `.cargo/config.toml` or `.cargo/config` for `build.target-dir`.
    if entries
        .iter()
        .any(|e| e.as_os_str() == OsStr::new(".cargo"))
    {
        collect_cargo_config_edges(fs, dir_path, dir, graph);
    }

    // 4. Check `node_modules` symlinks when `dir_path` itself is `node_modules`.
    if dir_path.file_name() == Some(OsStr::new("node_modules")) {
        collect_node_modules_edges(fs, dir_path, dir, &entries, graph);
        // Do not descend recursively into `node_modules` (only top-level & `@scope/*` checked above).
        return;
    }

    // 5. Inspect immediate entries for project dependency symlinks and recurse into real subdirs.
    for entry in entries {
        let Ok(stat) = fs.lstat_at(dir, &entry) else {
            continue;
        };

        // Edge type 5: symlinks named `.venv`, `venv`, `node_modules`, or `target`.
        if stat.kind == FileKind::Symlink {
            if matches!(
                entry.to_str(),
                Some(".venv" | "venv" | "node_modules" | "target")
            ) {
                if let Ok(raw_target) = fs.read_link_at(dir, &entry) {
                    let target = resolve_relative(dir_path, &raw_target);
                    graph.edges.push(DependencyEdge {
                        consumer: dir_path.to_path_buf(),
                        target,
                        reason: format!("symlink `{}`", entry.to_string_lossy()),
                        is_project_own_artifact: true,
                    });
                }
            }
            continue;
        }

        if stat.kind != FileKind::Directory {
            continue;
        }

        // Skip `.git` and `.runleash-trash-*` during general recursion (`.git` was handled above).
        if entry == OsStr::new(".git")
            || entry
                .to_str()
                .is_some_and(|s| s.starts_with(".runleash-trash-"))
        {
            continue;
        }

        let child_path = dir_path.join(&entry);
        let Ok(child_dir) = fs.open_dir_beneath(dir, Path::new(&entry)) else {
            continue;
        };
        let Ok(child_id) = fs.identity(&child_dir) else {
            continue;
        };

        // Skip descending into Cargo target dirs (recognized by `.rustc_info.json` + `CACHEDIR.TAG`)
        // because they don't contain consumer projects.
        if fs
            .lstat_at(&child_dir, OsStr::new(".rustc_info.json"))
            .is_ok()
            && fs.lstat_at(&child_dir, OsStr::new("CACHEDIR.TAG")).is_ok()
        {
            visited_dirs.insert(child_id);
            continue;
        }

        walk_for_dependencies(fs, &child_path, &child_dir, child_id, visited_dirs, graph);
    }
}

/// Edge types 1 & 2: linked worktree admin dirs and recursive `objects/info/alternates`.
fn collect_git_edges<F: SafeFs>(
    fs: &F,
    repo_root: &Path,
    repo_dir: &F::Dir,
    graph: &mut DependencyGraph,
) {
    let Ok(git_stat) = fs.lstat_at(repo_dir, OsStr::new(".git")) else {
        return;
    };

    match git_stat.kind {
        FileKind::Directory => {
            let git_dir_path = repo_root.join(".git");
            let Ok(git_dir) = fs.open_dir_beneath(repo_dir, Path::new(".git")) else {
                return;
            };

            // Inspect registered linked worktrees under `.git/worktrees/*`.
            if let Ok(wt_root) = fs.open_dir_beneath(&git_dir, Path::new("worktrees")) {
                if let Ok(wt_names) = read_dir_sorted(fs, &wt_root) {
                    for wt_name in wt_names {
                        let Ok(admin_dir) = fs.open_dir_beneath(&wt_root, Path::new(&wt_name))
                        else {
                            continue;
                        };
                        let admin_path = git_dir_path.join("worktrees").join(&wt_name);
                        if let Ok(bytes) = fs.read_regular_file_capped(
                            &admin_dir,
                            OsStr::new("gitdir"),
                            MAX_READ_BYTES,
                        ) {
                            if let Ok(text) = std::str::from_utf8(&bytes) {
                                let raw = text.trim_end_matches(['\r', '\n']);
                                if !raw.is_empty() {
                                    let wt_dot_git = resolve_relative(&admin_path, Path::new(raw));
                                    let consumer = wt_dot_git
                                        .parent()
                                        .map(Path::to_path_buf)
                                        .unwrap_or(wt_dot_git);
                                    graph.edges.push(DependencyEdge {
                                        consumer: consumer.clone(),
                                        target: admin_path.clone(),
                                        reason: "linked worktree admin directory".to_owned(),
                                        is_project_own_artifact: false,
                                    });
                                    graph.edges.push(DependencyEdge {
                                        consumer,
                                        target: git_dir_path.clone(),
                                        reason: "linked worktree common git directory".to_owned(),
                                        is_project_own_artifact: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            // Follow `objects/info/alternates` recursively with a per-consumer cycle set.
            let objects_path = git_dir_path.join("objects");
            if let Ok(objects_dir) = fs.open_dir_beneath(&git_dir, Path::new("objects")) {
                let mut visited_alternates: HashSet<FileId> = HashSet::new();
                if let Ok(obj_id) = fs.identity(&objects_dir) {
                    visited_alternates.insert(obj_id);
                }
                collect_alternates_recursive(
                    fs,
                    repo_root,
                    &objects_path,
                    &objects_dir,
                    &mut visited_alternates,
                    graph,
                );
            }
        }
        FileKind::Regular => {
            let Ok(bytes) =
                fs.read_regular_file_capped(repo_dir, OsStr::new(".git"), MAX_READ_BYTES)
            else {
                return;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return;
            };
            let Some(raw_gitdir) = parse_gitdir_pointer(text) else {
                return;
            };
            let admin_path = resolve_relative(repo_root, Path::new(raw_gitdir));
            graph.edges.push(DependencyEdge {
                consumer: repo_root.to_path_buf(),
                target: admin_path.clone(),
                reason: "linked worktree `.git` pointer".to_owned(),
                is_project_own_artifact: false,
            });

            // Follow `commondir` if readable.
            if let Ok(resolved_admin) = fs.resolve(&admin_path) {
                if let Ok(admin_dir) = fs.open_root(&resolved_admin.path) {
                    if let Ok(cd_bytes) = fs.read_regular_file_capped(
                        &admin_dir,
                        OsStr::new("commondir"),
                        MAX_READ_BYTES,
                    ) {
                        if let Ok(cd_text) = std::str::from_utf8(&cd_bytes) {
                            let raw_cd = cd_text.trim_end_matches(['\r', '\n']);
                            if !raw_cd.is_empty() {
                                let common =
                                    resolve_relative(&resolved_admin.path, Path::new(raw_cd));
                                graph.edges.push(DependencyEdge {
                                    consumer: repo_root.to_path_buf(),
                                    target: common.clone(),
                                    reason: "linked worktree `commondir`".to_owned(),
                                    is_project_own_artifact: false,
                                });
                                if let Ok(resolved_common) = fs.resolve(&common) {
                                    let objects_path = resolved_common.path.join("objects");
                                    if let Ok(objects_dir) = fs.open_root(&objects_path) {
                                        let mut visited_alternates: HashSet<FileId> =
                                            HashSet::new();
                                        if let Ok(obj_id) = fs.identity(&objects_dir) {
                                            visited_alternates.insert(obj_id);
                                        }
                                        collect_alternates_recursive(
                                            fs,
                                            repo_root,
                                            &objects_path,
                                            &objects_dir,
                                            &mut visited_alternates,
                                            graph,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        FileKind::Symlink | FileKind::Other => {}
    }
}

fn collect_alternates_recursive<F: SafeFs>(
    fs: &F,
    consumer_repo: &Path,
    objects_path: &Path,
    objects_dir: &F::Dir,
    visited_alternates: &mut HashSet<FileId>,
    graph: &mut DependencyGraph,
) {
    let Ok(info_dir) = fs.open_dir_beneath(objects_dir, Path::new("info")) else {
        return;
    };
    let Ok(bytes) =
        fs.read_regular_file_capped(&info_dir, OsStr::new("alternates"), MAX_READ_BYTES)
    else {
        return;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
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
        let alt_objects_path = resolve_relative(objects_path, Path::new(&unquoted));
        graph.edges.push(DependencyEdge {
            consumer: consumer_repo.to_path_buf(),
            target: alt_objects_path.clone(),
            reason: "git `objects/info/alternates`".to_owned(),
            is_project_own_artifact: false,
        });

        let Ok(resolved_alt) = fs.resolve(&alt_objects_path) else {
            continue;
        };
        let Ok(alt_dir) = fs.open_root(&resolved_alt.path) else {
            continue;
        };
        let Ok(alt_id) = fs.identity(&alt_dir) else {
            continue;
        };
        if !visited_alternates.insert(alt_id) {
            continue;
        }
        collect_alternates_recursive(
            fs,
            consumer_repo,
            &resolved_alt.path,
            &alt_dir,
            visited_alternates,
            graph,
        );
    }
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
) {
    if let Ok(bytes) =
        fs.read_regular_file_capped(venv_dir, OsStr::new("pyvenv.cfg"), MAX_READ_BYTES)
    {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let cfg = PyvenvCfg::parse(text);
            for target in cfg.interpreter_dependency_paths() {
                graph.edges.push(DependencyEdge {
                    consumer: venv_path.to_path_buf(),
                    target,
                    reason: "`pyvenv.cfg` base interpreter".to_owned(),
                    is_project_own_artifact: false,
                });
            }
        }
    }

    // `bin/python*` symlinks.
    if let Ok(bin_dir) = fs.open_dir_beneath(venv_dir, Path::new("bin")) {
        let bin_path = venv_path.join("bin");
        if let Ok(bin_entries) = read_dir_sorted(fs, &bin_dir) {
            for name in bin_entries {
                if !name.to_str().is_some_and(|s| s.starts_with("python")) {
                    continue;
                }
                if let Ok(st) = fs.lstat_at(&bin_dir, &name) {
                    if st.kind == FileKind::Symlink {
                        if let Ok(raw_target) = fs.read_link_at(&bin_dir, &name) {
                            let target = resolve_relative(&bin_path, &raw_target);
                            graph.edges.push(DependencyEdge {
                                consumer: venv_path.to_path_buf(),
                                target,
                                reason: format!("`bin/{}` symlink", name.to_string_lossy()),
                                is_project_own_artifact: false,
                            });
                        }
                    }
                }
            }
        }
    }

    // `*.pth` and `*.dist-info/direct_url.json` inside site-packages / dist-packages.
    for lib_rel in ["lib", "lib64", "local/lib"] {
        let Ok(lib_dir) = fs.open_dir_beneath(venv_dir, Path::new(lib_rel)) else {
            continue;
        };
        let Ok(py_dirs) = read_dir_sorted(fs, &lib_dir) else {
            continue;
        };
        for py_name in py_dirs {
            if !py_name.to_str().is_some_and(|s| s.starts_with("python")) {
                continue;
            }
            let Ok(py_dir) = fs.open_dir_beneath(&lib_dir, Path::new(&py_name)) else {
                continue;
            };
            for pkg_sub in ["site-packages", "dist-packages"] {
                let Ok(sp_dir) = fs.open_dir_beneath(&py_dir, Path::new(pkg_sub)) else {
                    continue;
                };
                collect_site_packages_edges(fs, venv_path, &sp_dir, graph);
            }
        }
    }
}

fn collect_site_packages_edges<F: SafeFs>(
    fs: &F,
    venv_path: &Path,
    sp_dir: &F::Dir,
    graph: &mut DependencyGraph,
) {
    let Ok(entries) = read_dir_sorted(fs, sp_dir) else {
        return;
    };
    for name in entries {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(".pth") {
            if let Ok(bytes) = fs.read_regular_file_capped(sp_dir, &name, MAX_READ_BYTES) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty()
                            || trimmed.starts_with('#')
                            || trimmed.starts_with("import ")
                            || trimmed.starts_with("import\t")
                        {
                            continue;
                        }
                        let path = PathBuf::from(trimmed);
                        if path.is_absolute() {
                            graph.edges.push(DependencyEdge {
                                consumer: venv_path.to_path_buf(),
                                target: path,
                                reason: format!("`{name_str}` path entry"),
                                is_project_own_artifact: false,
                            });
                        }
                    }
                }
            }
        } else if name_str.ends_with(".dist-info") {
            if let Ok(dist_dir) = fs.open_dir_beneath(sp_dir, Path::new(&name)) {
                if let Ok(bytes) = fs.read_regular_file_capped(
                    &dist_dir,
                    OsStr::new("direct_url.json"),
                    MAX_READ_BYTES,
                ) {
                    if let Some(url) = parse_direct_url(&bytes) {
                        if let Some(path) = parse_file_url(&url) {
                            graph.edges.push(DependencyEdge {
                                consumer: venv_path.to_path_buf(),
                                target: path,
                                reason: format!("`{name_str}/direct_url.json`"),
                                is_project_own_artifact: false,
                            });
                        }
                    }
                }
            }
        }
    }
}

/// Edge type 6: symlinks at top level of `node_modules` and one level down in `@scope` dirs.
fn collect_node_modules_edges<F: SafeFs>(
    fs: &F,
    nm_path: &Path,
    nm_dir: &F::Dir,
    entries: &[std::ffi::OsString],
    graph: &mut DependencyGraph,
) {
    for entry in entries {
        let Ok(st) = fs.lstat_at(nm_dir, entry) else {
            continue;
        };
        if st.kind == FileKind::Symlink {
            if let Ok(raw_target) = fs.read_link_at(nm_dir, entry) {
                let target = resolve_relative(nm_path, &raw_target);
                graph.edges.push(DependencyEdge {
                    consumer: nm_path.to_path_buf(),
                    target,
                    reason: format!("node_modules symlink `{}`", entry.to_string_lossy()),
                    is_project_own_artifact: false,
                });
            }
        } else if st.kind == FileKind::Directory
            && entry.to_str().is_some_and(|s| s.starts_with('@'))
        {
            let Ok(scope_dir) = fs.open_dir_beneath(nm_dir, Path::new(entry)) else {
                continue;
            };
            let scope_path = nm_path.join(entry);
            let Ok(scoped_entries) = read_dir_sorted(fs, &scope_dir) else {
                continue;
            };
            for pkg in scoped_entries {
                let Ok(pkg_st) = fs.lstat_at(&scope_dir, &pkg) else {
                    continue;
                };
                if pkg_st.kind == FileKind::Symlink {
                    if let Ok(raw_target) = fs.read_link_at(&scope_dir, &pkg) {
                        let target = resolve_relative(&scope_path, &raw_target);
                        graph.edges.push(DependencyEdge {
                            consumer: nm_path.to_path_buf(),
                            target,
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
    }
}

/// Edge type 7: `build.target-dir` in `.cargo/config.toml` (or legacy `.cargo/config`).
fn collect_cargo_config_edges<F: SafeFs>(
    fs: &F,
    project_path: &Path,
    project_dir: &F::Dir,
    graph: &mut DependencyGraph,
) {
    let Ok(cargo_dir) = fs.open_dir_beneath(project_dir, Path::new(".cargo")) else {
        return;
    };
    for cfg_name in ["config.toml", "config"] {
        let Ok(bytes) =
            fs.read_regular_file_capped(&cargo_dir, OsStr::new(cfg_name), MAX_READ_BYTES)
        else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        if let Some(raw_target_dir) = parse_cargo_build_target_dir(text) {
            let resolved_target = resolve_relative(project_path, Path::new(&raw_target_dir));
            let canonical_target = fs
                .resolve(&resolved_target)
                .map(|r| r.path)
                .unwrap_or(resolved_target);
            graph
                .cargo_target_dirs
                .push((project_path.to_path_buf(), canonical_target.clone()));
            graph.edges.push(DependencyEdge {
                consumer: project_path.to_path_buf(),
                target: canonical_target,
                reason: format!("`.cargo/{cfg_name}` `build.target-dir`"),
                is_project_own_artifact: true,
            });
            break;
        }
    }
}

/// Extracts `build.target-dir` from a Cargo `.cargo/config.toml` file.
#[must_use]
pub(crate) fn parse_cargo_build_target_dir(text: &str) -> Option<String> {
    let mut section = String::new();
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line.trim_start_matches('[').trim_end_matches(']').trim();
            section = inner.to_owned();
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let is_target_dir = (section == "build"
            && (key == "target-dir" || key == "\"target-dir\""))
            || (section.is_empty() && (key == "build.target-dir" || key == "build.\"target-dir\""));
        if is_target_dir {
            if let Some(val) = parse_toml_string(rhs.trim()) {
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return Some(raw[1..raw.len() - 1].to_owned());
    }
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let mut out = String::with_capacity(raw.len() - 2);
        let mut chars = raw[1..raw.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    None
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

fn resolve_relative(base: &Path, target: &Path) -> PathBuf {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(p) => out.push(p),
            Component::Prefix(p) => out.push(p.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;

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
        let resolved = graph.resolve(&fs);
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
        let resolved = graph.resolve(&fs);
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
