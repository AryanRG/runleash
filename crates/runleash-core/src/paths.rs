//! Path containment checks by resolved path components and `FileId` (section 3.5.3).
//!
//! Never compare paths by string prefix. Protection rules (`KEPT`, `IN_USE`,
//! `PROJECT_IN_USE`, `EXTERNAL_DEPENDENCY`) refuse when either component or `FileId`
//! containment matches. Deletion permission requires both to agree.
//!
//! Component comparisons only accept absolute, normalized paths: a path with a `.` or
//! `..` component (after the root) is never considered inside anything, because its
//! meaning depends on symlinks that this crate cannot resolve.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use crate::traits::{FileId, ResolvedPath};

/// Comparison options controlling case folding for case-insensitive filesystems (e.g. APFS).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PathMatchOptions {
    pub case_insensitive: bool,
}

impl PathMatchOptions {
    #[must_use]
    pub const fn platform_default() -> Self {
        Self {
            case_insensitive: cfg!(target_os = "macos"),
        }
    }
}

/// True if `path` is absolute and contains no `.` or `..` component.
#[must_use]
pub fn is_normalized_absolute(path: &Path) -> bool {
    let mut comps = path.components();
    if comps.next() != Some(Component::RootDir) {
        return false;
    }
    comps.all(|c| matches!(c, Component::Normal(_)))
}

/// Returns true if the components of `candidate` start with all components of `dir`.
///
/// Both paths must be absolute and normalized (see [`is_normalized_absolute`]),
/// otherwise the result is `false`. A path is inside itself.
#[must_use]
pub fn path_components_inside(candidate: &Path, dir: &Path, opts: PathMatchOptions) -> bool {
    relative_components(candidate, dir, opts).is_some()
}

/// Returns the part of `candidate` below `dir`, compared by component.
///
/// Returns an empty path when both are the same directory, and `None` when
/// `candidate` is not inside `dir` or either path is not absolute and normalized.
#[must_use]
pub fn relative_components(
    candidate: &Path,
    dir: &Path,
    opts: PathMatchOptions,
) -> Option<PathBuf> {
    if !is_normalized_absolute(candidate) || !is_normalized_absolute(dir) {
        return None;
    }
    let mut cand = candidate.components();
    for d in dir.components() {
        let c = cand.next()?;
        if !component_eq(d, c, opts.case_insensitive) {
            return None;
        }
    }
    Some(cand.as_path().to_path_buf())
}

/// Returns true if `candidate`'s resolved path components start with `dir`'s components.
#[must_use]
pub fn components_inside(
    candidate: &ResolvedPath,
    dir: &ResolvedPath,
    opts: PathMatchOptions,
) -> bool {
    path_components_inside(&candidate.path, &dir.path, opts)
}

/// Returns true if `dir`'s own `FileId` (first entry in `dir.ids`) appears in
/// `candidate.ids` (which contains `candidate` and all of its existing ancestors).
///
/// `dir.path` must be normalized and absolute and `dir.ids` must hold the full
/// ancestor chain through `/` (one entry per path component), confirming that
/// `dir` itself exists. Otherwise this returns `false` so a nonexistent `dir`'s
/// nearest-existing ancestor `FileId` cannot match sibling paths.
#[must_use]
pub fn file_id_inside(candidate: &ResolvedPath, dir: &ResolvedPath) -> bool {
    if !is_normalized_absolute(&dir.path) || dir.ids.len() != dir.path.components().count() {
        return false;
    }
    let Some(dir_id) = dir.ids.first() else {
        return false;
    };
    candidate.ids.contains(dir_id)
}

/// Returns true if `id` is the `FileId` of `candidate` itself or of one of its ancestors.
#[must_use]
pub fn chain_contains(candidate: &ResolvedPath, id: FileId) -> bool {
    candidate.ids.contains(&id)
}

/// Containment check for protection rules (`KEPT`, `IN_USE`, `PROJECT_IN_USE`,
/// `EXTERNAL_DEPENDENCY`): either component match or `FileId` match is sufficient.
#[must_use]
pub fn is_inside_for_protection(
    candidate: &ResolvedPath,
    protected: &ResolvedPath,
    opts: PathMatchOptions,
) -> bool {
    components_inside(candidate, protected, opts) || file_id_inside(candidate, protected)
}

/// Containment check for deletion permission (being inside a requested root):
/// both component containment and `FileId` containment must agree.
#[must_use]
pub fn is_inside_for_deletion(
    candidate: &ResolvedPath,
    root: &ResolvedPath,
    opts: PathMatchOptions,
) -> bool {
    components_inside(candidate, root, opts) && file_id_inside(candidate, root)
}

fn component_eq(a: Component<'_>, b: Component<'_>, case_insensitive: bool) -> bool {
    match (a, b) {
        (Component::Normal(sa), Component::Normal(sb)) if case_insensitive => {
            name_eq_ignore_case(sa, sb)
        }
        _ => a == b,
    }
}

fn name_eq_ignore_case(a: &OsStr, b: &OsStr) -> bool {
    if a == b {
        return true;
    }
    match (a.to_str(), b.to_str()) {
        (Some(ua), Some(ub)) => ua
            .chars()
            .flat_map(char::to_lowercase)
            .eq(ub.chars().flat_map(char::to_lowercase)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::FileId;
    use proptest::prelude::*;
    use std::path::PathBuf;

    fn make_resolved(path: &str, ids: &[(u64, u64)]) -> ResolvedPath {
        ResolvedPath {
            path: PathBuf::from(path),
            ids: ids
                .iter()
                .map(|&(device, inode)| FileId { device, inode })
                .collect(),
        }
    }

    const CS: PathMatchOptions = PathMatchOptions {
        case_insensitive: false,
    };
    const CI: PathMatchOptions = PathMatchOptions {
        case_insensitive: true,
    };

    #[test]
    fn prefix_trap_does_not_match() {
        let root = make_resolved("/code/app", &[(1, 10), (1, 2), (1, 1)]);
        let sibling = make_resolved("/code/app-two/target", &[(1, 30), (1, 20), (1, 2), (1, 1)]);
        assert!(!is_inside_for_protection(&sibling, &root, CS));
        assert!(!is_inside_for_deletion(&sibling, &root, CS));
    }

    #[test]
    fn protection_matches_on_file_id_even_if_path_differs() {
        let protected = make_resolved("/Volumes/Work/shared", &[(1, 99), (1, 20), (1, 2), (1, 1)]);
        let candidate = make_resolved(
            "/mnt/work/shared/venv",
            &[(1, 100), (1, 99), (1, 30), (1, 3), (1, 1)],
        );
        assert!(is_inside_for_protection(&candidate, &protected, CS));
        assert!(!is_inside_for_deletion(&candidate, &protected, CS));
    }

    #[test]
    fn deletion_requires_both_components_and_file_id() {
        let root = make_resolved("/code/repo", &[(1, 10), (1, 2), (1, 1)]);
        let child = make_resolved("/code/repo/target", &[(1, 20), (1, 10), (1, 2), (1, 1)]);
        let swapped = make_resolved("/code/repo/target", &[(1, 20), (1, 999), (1, 2), (1, 1)]);
        assert!(is_inside_for_deletion(&child, &root, CS));
        assert!(!is_inside_for_deletion(&swapped, &root, CS));
    }

    #[test]
    fn case_insensitive_match_works_when_enabled() {
        let root = make_resolved("/Users/Dev/Code", &[(1, 10), (1, 3), (1, 2), (1, 1)]);
        let child = make_resolved(
            "/users/dev/code/Project",
            &[(1, 20), (1, 10), (1, 3), (1, 2), (1, 1)],
        );
        assert!(components_inside(&child, &root, CI));
        assert!(!components_inside(&child, &root, CS));
        assert!(is_inside_for_deletion(&child, &root, CI));
    }

    #[test]
    fn nonexistent_dir_does_not_match_sibling_by_file_id() {
        let missing = make_resolved("/code/missing", &[(1, 2), (1, 1)]);
        let sibling = make_resolved("/code/other", &[(1, 3), (1, 2), (1, 1)]);
        let under_missing = make_resolved("/code/missing/sub", &[(1, 2), (1, 1)]);
        let unnormalized = make_resolved(
            "/code/../code/app",
            &[(1, 3), (1, 2), (1, 1), (1, 1), (1, 1)],
        );
        assert!(!file_id_inside(&sibling, &missing));
        assert!(!is_inside_for_protection(&sibling, &missing, CS));
        assert!(!is_inside_for_deletion(&sibling, &missing, CS));
        assert!(is_inside_for_protection(&under_missing, &missing, CS));
        assert!(!is_inside_for_deletion(&under_missing, &missing, CS));
        assert!(!file_id_inside(&sibling, &unnormalized));
    }

    #[test]
    fn case_insensitive_match_handles_non_ascii() {
        assert!(path_components_inside(
            Path::new("/Ärger/Œuvre/x"),
            Path::new("/ärger/œuvre"),
            CI
        ));
        assert!(!path_components_inside(
            Path::new("/Ärger/Œuvre/x"),
            Path::new("/ärger/œuvre"),
            CS
        ));
    }

    #[test]
    fn unnormalized_paths_never_match() {
        assert!(!path_components_inside(
            Path::new("/code/repo/../other"),
            Path::new("/code/repo"),
            CS
        ));
        // `Path::components` drops interior `.` components, which is lexically safe.
        assert!(path_components_inside(
            Path::new("/code/repo/./x"),
            Path::new("/code/repo"),
            CS
        ));
        assert!(!path_components_inside(
            Path::new("code/repo/x"),
            Path::new("code/repo"),
            CS
        ));
        assert!(!path_components_inside(
            Path::new("/code/repo"),
            Path::new("/code/../code/repo"),
            CS
        ));
    }

    #[test]
    fn root_contains_everything_absolute() {
        assert!(path_components_inside(
            Path::new("/a/b"),
            Path::new("/"),
            CS
        ));
        assert!(path_components_inside(Path::new("/"), Path::new("/"), CS));
        assert!(!path_components_inside(Path::new("/"), Path::new("/a"), CS));
    }

    #[test]
    fn relative_components_returns_suffix() {
        assert_eq!(
            relative_components(Path::new("/a/b/c/d"), Path::new("/a/b"), CS),
            Some(PathBuf::from("c/d"))
        );
        assert_eq!(
            relative_components(Path::new("/a/b"), Path::new("/a/b"), CS),
            Some(PathBuf::new())
        );
        assert_eq!(
            relative_components(Path::new("/a/bc"), Path::new("/a/b"), CS),
            None
        );
    }

    #[test]
    fn chain_contains_checks_every_ancestor() {
        let b = make_resolved("/z/y", &[(1, 5), (1, 3), (1, 2)]);
        assert!(chain_contains(
            &b,
            FileId {
                device: 1,
                inode: 3
            }
        ));
        assert!(!chain_contains(
            &b,
            FileId {
                device: 2,
                inode: 3
            }
        ));
    }

    fn name_strategy() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9_.-]{1,8}".prop_filter("not dot names", |s| s != "." && s != "..")
    }

    fn abs_path(parts: &[String]) -> PathBuf {
        let mut p = PathBuf::from("/");
        for part in parts {
            p.push(part);
        }
        p
    }

    proptest! {
        #[test]
        fn prop_path_inside_itself(parts in proptest::collection::vec(name_strategy(), 0..6)) {
            let p = abs_path(&parts);
            prop_assert!(path_components_inside(&p, &p, CS));
            prop_assert_eq!(relative_components(&p, &p, CS), Some(PathBuf::new()));
        }

        #[test]
        fn prop_join_is_inside(
            base in proptest::collection::vec(name_strategy(), 0..5),
            tail in proptest::collection::vec(name_strategy(), 0..5),
        ) {
            let dir = abs_path(&base);
            let mut cand = dir.clone();
            for t in &tail {
                cand.push(t);
            }
            prop_assert!(path_components_inside(&cand, &dir, CS));
            let rel = relative_components(&cand, &dir, CS);
            prop_assert!(rel.is_some());
            if let Some(rel) = rel {
                prop_assert_eq!(dir.join(rel), cand.clone());
            }
            // A strict descendant never contains its ancestor.
            if !tail.is_empty() {
                prop_assert!(!path_components_inside(&dir, &cand, CS));
            }
        }

        #[test]
        fn prop_string_prefix_sibling_is_not_inside(
            base in proptest::collection::vec(name_strategy(), 0..4),
            last in name_strategy(),
            suffix in "[a-zA-Z0-9_-]{1,6}",
            tail in proptest::collection::vec(name_strategy(), 0..3),
        ) {
            let mut dir_parts = base.clone();
            dir_parts.push(last.clone());
            let dir = abs_path(&dir_parts);
            let mut sib_parts = base;
            sib_parts.push(format!("{last}{suffix}"));
            sib_parts.extend(tail);
            let sibling = abs_path(&sib_parts);
            prop_assert!(!path_components_inside(&sibling, &dir, CS));
            prop_assert!(!path_components_inside(&sibling, &dir, CI));
        }

        #[test]
        fn prop_parent_dir_component_never_inside(
            base in proptest::collection::vec(name_strategy(), 1..4),
            tail in proptest::collection::vec(name_strategy(), 0..3),
        ) {
            let dir = abs_path(&base);
            let mut cand = dir.join("..");
            for t in &tail {
                cand.push(t);
            }
            prop_assert!(!path_components_inside(&cand, &dir, CS));
        }

        #[test]
        fn prop_case_sensitive_implies_case_insensitive(
            a in proptest::collection::vec(name_strategy(), 0..5),
            b in proptest::collection::vec(name_strategy(), 0..5),
        ) {
            let pa = abs_path(&a);
            let pb = abs_path(&b);
            if path_components_inside(&pa, &pb, CS) {
                prop_assert!(path_components_inside(&pa, &pb, CI));
            }
        }

        #[test]
        fn prop_deletion_implies_protection(
            base in proptest::collection::vec(name_strategy(), 0..4),
            tail in proptest::collection::vec(name_strategy(), 0..4),
            ids in proptest::collection::vec((0u64..3, 0u64..20), 1..6),
            root_ids in proptest::collection::vec((0u64..3, 0u64..20), 1..4),
        ) {
            let root_path = abs_path(&base);
            let mut cand_path = root_path.clone();
            for t in &tail {
                cand_path.push(t);
            }
            let cand = ResolvedPath {
                path: cand_path,
                ids: ids.iter().map(|&(device, inode)| FileId { device, inode }).collect(),
            };
            let root = ResolvedPath {
                path: root_path,
                ids: root_ids.iter().map(|&(device, inode)| FileId { device, inode }).collect(),
            };
            if is_inside_for_deletion(&cand, &root, CS) {
                prop_assert!(is_inside_for_protection(&cand, &root, CS));
                prop_assert!(components_inside(&cand, &root, CS));
                prop_assert!(file_id_inside(&cand, &root));
            }
        }

        #[test]
        fn prop_transitive(
            a in proptest::collection::vec(name_strategy(), 0..3),
            b in proptest::collection::vec(name_strategy(), 0..3),
            c in proptest::collection::vec(name_strategy(), 0..3),
        ) {
            let p1 = abs_path(&a);
            let mut p2 = p1.clone();
            for x in &b { p2.push(x); }
            let mut p3 = p2.clone();
            for x in &c { p3.push(x); }
            prop_assert!(path_components_inside(&p2, &p1, CS));
            prop_assert!(path_components_inside(&p3, &p2, CS));
            prop_assert!(path_components_inside(&p3, &p1, CS));
        }

        #[test]
        fn prop_arbitrary_utf8_paths_respect_normalization_invariants(
            a in "\\PC{0,100}",
            b in "\\PC{0,100}",
        ) {
            let pa = Path::new(&a);
            let pb = Path::new(&b);
            let a_norm = is_normalized_absolute(pa);
            let b_norm = is_normalized_absolute(pb);

            if !a_norm {
                prop_assert!(!path_components_inside(pa, Path::new("/"), CS));
                prop_assert!(!path_components_inside(Path::new("/"), pa, CS));
                prop_assert_eq!(relative_components(pa, pb, CS), None);
            } else {
                prop_assert!(path_components_inside(pa, Path::new("/"), CS));
                prop_assert!(path_components_inside(pa, pa, CS));
                prop_assert!(path_components_inside(pa, pa, CI));
            }

            if let Some(rel) = relative_components(pa, pb, CS) {
                prop_assert!(a_norm && b_norm);
                prop_assert!(path_components_inside(pa, pb, CS));
                prop_assert!(path_components_inside(pa, pb, CI));
                prop_assert_eq!(pb.join(rel), pa);
            }
        }
    }
}
