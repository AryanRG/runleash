//! Path containment checks by resolved path components and `FileId` (section 3.5.3).
//!
//! Never compare paths by string prefix. Protection rules (`KEPT`, `IN_USE`,
//! `PROJECT_IN_USE`, `EXTERNAL_DEPENDENCY`) refuse when either component or `FileId`
//! containment matches. Deletion permission requires both to agree.

use std::path::Component;

use crate::traits::ResolvedPath;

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

/// Returns true if `candidate`'s resolved path components start with `dir`'s components.
#[must_use]
pub fn components_inside(
    candidate: &ResolvedPath,
    dir: &ResolvedPath,
    opts: PathMatchOptions,
) -> bool {
    let dir_comps: Vec<Component<'_>> = dir.path.components().collect();
    let cand_comps: Vec<Component<'_>> = candidate.path.components().collect();

    if dir_comps.is_empty() || cand_comps.len() < dir_comps.len() {
        return false;
    }

    dir_comps
        .iter()
        .zip(cand_comps.iter())
        .all(|(a, b)| component_eq(*a, *b, opts.case_insensitive))
}

/// Returns true if `dir`'s own `FileId` (first entry in `dir.ids`) appears in
/// `candidate.ids` (which contains `candidate` and all of its existing ancestors).
#[must_use]
pub fn file_id_inside(candidate: &ResolvedPath, dir: &ResolvedPath) -> bool {
    let Some(dir_id) = dir.ids.first() else {
        return false;
    };
    candidate.ids.contains(dir_id)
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
            match (sa.to_str(), sb.to_str()) {
                (Some(ua), Some(ub)) => ua.eq_ignore_ascii_case(ub),
                _ => sa == sb,
            }
        }
        _ => a == b,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::FileId;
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

    #[test]
    fn prefix_trap_does_not_match() {
        let root = make_resolved("/code/app", &[(1, 10), (1, 2), (1, 1)]);
        let sibling = make_resolved("/code/app-two/target", &[(1, 30), (1, 20), (1, 2), (1, 1)]);
        let opts = PathMatchOptions {
            case_insensitive: false,
        };
        assert!(!is_inside_for_protection(&sibling, &root, opts));
        assert!(!is_inside_for_deletion(&sibling, &root, opts));
    }

    #[test]
    fn protection_matches_on_file_id_even_if_path_differs() {
        let protected = make_resolved("/Volumes/Work/shared", &[(1, 99), (1, 2)]);
        let candidate = make_resolved("/mnt/work/shared/venv", &[(1, 100), (1, 99), (1, 2)]);
        let opts = PathMatchOptions {
            case_insensitive: false,
        };
        assert!(is_inside_for_protection(&candidate, &protected, opts));
        assert!(!is_inside_for_deletion(&candidate, &protected, opts));
    }

    #[test]
    fn deletion_requires_both_components_and_file_id() {
        let root = make_resolved("/code/repo", &[(1, 10), (1, 2)]);
        let child = make_resolved("/code/repo/target", &[(1, 20), (1, 10), (1, 2)]);
        let swapped = make_resolved("/code/repo/target", &[(1, 20), (1, 999), (1, 2)]);
        let opts = PathMatchOptions {
            case_insensitive: false,
        };
        assert!(is_inside_for_deletion(&child, &root, opts));
        assert!(!is_inside_for_deletion(&swapped, &root, opts));
    }

    #[test]
    fn case_insensitive_match_works_when_enabled() {
        let root = make_resolved("/Users/Dev/Code", &[(1, 10), (1, 2)]);
        let child = make_resolved("/users/dev/code/Project", &[(1, 20), (1, 10), (1, 2)]);
        let ci = PathMatchOptions {
            case_insensitive: true,
        };
        let cs = PathMatchOptions {
            case_insensitive: false,
        };
        assert!(components_inside(&child, &root, ci));
        assert!(!components_inside(&child, &root, cs));
        assert!(is_inside_for_deletion(&child, &root, ci));
    }
}
