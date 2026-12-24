//! Consumer-to-target dependency graph for external dependency detection (section 3.5.4).

use std::path::PathBuf;

/// Directed edge from a consumer path to a depended-upon target path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DependencyEdge {
    pub consumer: PathBuf,
    pub target: PathBuf,
    pub reason: String,
}

/// Dependency graph built across scanned roots, registered worktrees, and consumer roots.
#[derive(Clone, Debug, Default)]
pub struct DependencyGraph {
    pub edges: Vec<DependencyEdge>,
}
