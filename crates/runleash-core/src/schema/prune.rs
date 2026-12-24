//! `runleash.prune/v1` document schema (section 3.5.9).

use serde::{Deserialize, Serialize};

use crate::reason::{ArtifactKind, PruneApplyResult, PruneDecision, PruneReason};

/// Mode of a `runleash prune` invocation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneModeDoc {
    DryRun,
    Apply,
}

/// One refusal reason attached to a prune candidate.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneReasonEntry {
    pub code: PruneReason,
    pub message: String,
}

/// Directory entry belonging to a prune item.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneDirDoc {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_b64: Option<String>,
    pub device: u64,
    pub inode: u64,
    pub mtime_ns: i128,
}

/// Enclosing Git repository metadata for a prune item.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneRepoDoc {
    pub root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_b64: Option<String>,
    pub branch: Option<String>,
    pub head: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rescue_refs: Vec<String>,
}

/// Installed Python distribution record for rebuilding a `venv` (section 3.5.2).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct VenvDistributionDoc {
    pub name: String,
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_url: Option<String>,
}

/// Rebuild metadata recorded for a prune item (section 3.5.2).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RebuildInfoDoc {
    Venv {
        interpreter_version: Option<String>,
        distributions: Vec<VenvDistributionDoc>,
    },
    Tool {
        tool: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lockfile: Option<String>,
    },
}

/// One candidate item in a `runleash.prune/v1` plan or apply receipt.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneItemDoc {
    pub id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_b64: Option<String>,
    pub kind: ArtifactKind,
    pub decision: PruneDecision,
    pub reasons: Vec<PruneReasonEntry>,
    pub allocated_bytes: u64,
    pub last_activity: Option<String>,
    pub directories: Vec<PruneDirDoc>,
    pub repository: Option<PruneRepoDoc>,
    pub rebuild: Option<RebuildInfoDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<PruneApplyResult>,
}

/// Aggregate counters for a prune report.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneTotalsDoc {
    pub candidate_count: usize,
    pub remove_count: usize,
    pub keep_count: usize,
    pub remove_allocated_bytes: u64,
    pub keep_allocated_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measured_freed_bytes: Option<i64>,
}

/// Top-level `runleash.prune/v1` document.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneReport {
    pub schema: String,
    pub mode: PruneModeDoc,
    pub roots: Vec<String>,
    pub items: Vec<PruneItemDoc>,
    pub totals: PruneTotalsDoc,
    pub limitations: Vec<String>,
    pub warnings: Vec<String>,
}
