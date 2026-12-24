//! `runleash.status/v1` document schema (section 3.6).

use serde::{Deserialize, Serialize};

use crate::reason::{RunOutcome, RunReason};
use crate::schema::check::SystemReadingsDoc;
use crate::schema::run::ReapProcessEntry;

/// An active run holding a slot.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ActiveRunDoc {
    pub slot: usize,
    pub run_id: String,
    pub label: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_b64: Option<String>,
    pub elapsed_ms: u64,
    pub timeout_ms: Option<u64>,
    pub memory_now_bytes: Option<u64>,
    pub memory_cap_bytes: u64,
}

/// A waiter queued for a slot.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WaitingRunDoc {
    pub position: usize,
    pub ticket: u64,
    pub run_id: String,
    pub label: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_b64: Option<String>,
    pub waited_ms: u64,
}

/// A recently finished run entry.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RecentRunDoc {
    pub run_id: String,
    pub label: String,
    pub outcome: Option<RunOutcome>,
    pub reason: Option<RunReason>,
    pub receipt_missing: bool,
    pub elapsed_ms: Option<u64>,
    pub peak_memory_bytes: Option<u64>,
    pub finished_at: Option<String>,
}

/// A stale or orphaned run record whose `run.lock` is free before `finished`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OrphanedRunDoc {
    pub run_id: String,
    pub label: String,
    pub phase: String,
    pub survivors: Vec<ReapProcessEntry>,
}

/// Top-level `runleash.status/v1` document.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct StatusReportDoc {
    pub schema: String,
    pub system: SystemReadingsDoc,
    pub active: Vec<ActiveRunDoc>,
    pub waiting: Vec<WaitingRunDoc>,
    pub recent: Vec<RecentRunDoc>,
    pub orphaned: Vec<OrphanedRunDoc>,
    pub degraded: Vec<String>,
}
