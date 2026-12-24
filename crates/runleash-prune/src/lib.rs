#![forbid(unsafe_code)]

//! Safe workspace artifact and worktree scanner, dependency graph builder,
//! planner, and journaled reaper (section 3.5).
//!
//! All filesystem access inside scanned trees goes exclusively through `SafeFs`.

pub mod apply;
pub mod git;
pub mod graph;
pub mod journal;
pub mod plan;
pub mod repo;
pub mod scan;
pub mod signatures;
