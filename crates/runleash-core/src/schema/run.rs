//! `runleash.run/v1` receipt schema (section 3.3.9).

use serde::{Deserialize, Serialize};

use crate::reason::{RunOutcome, RunReason, RunWarning};
use crate::traits::Signal;

/// Exit status of the workload leader process.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct WorkloadExit {
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
}

/// Configured resource limits applied to a run.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RunLimitsDoc {
    pub memory_bytes: u64,
    pub timeout_ms: Option<u64>,
    pub disk_floor_bytes: u64,
    pub log_cap_bytes: u64,
}

/// Top memory-consuming process recorded at the tree peak.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ProcessMemoryEntry {
    pub pid: i32,
    pub name: String,
    pub bytes: u64,
}

/// Memory sampling summary recorded in a run receipt.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MemoryReceipt {
    pub peak_enforced_bytes: Option<u64>,
    pub peak_sum_bytes: Option<u64>,
    pub peak_process_bytes: Option<u64>,
    pub samples: u64,
    pub probe: String,
    pub degraded: bool,
    pub top_at_peak: Vec<ProcessMemoryEntry>,
}

/// Minimum observed free disk space during a run.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DiskReceipt {
    pub min_free_bytes: u64,
}

/// Output log metadata for a run.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LogReceipt {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_b64: Option<String>,
    pub bytes: u64,
    pub truncated: bool,
}

/// Lingering or surviving process summary recorded in `reap`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReapProcessEntry {
    pub pid: i32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

/// Process cleanup summary recorded in a run receipt.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReapReceipt {
    pub signals: Vec<Signal>,
    pub lingering: Vec<ReapProcessEntry>,
    pub survivors: Vec<ReapProcessEntry>,
    pub tmp_removed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmp_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmp_path_b64: Option<String>,
}

/// Top-level `runleash.run/v1` receipt document.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RunReceipt {
    pub schema: String,
    pub run_id: String,
    pub runleash_version: String,
    pub label: String,
    pub command: Vec<String>,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_b64: Option<String>,
    pub outcome: RunOutcome,
    pub reason: Option<RunReason>,
    pub exit_code: Option<i32>,
    pub workload: Option<WorkloadExit>,
    pub queued_at: String,
    pub started_at: Option<String>,
    pub finished_at: String,
    pub queue_ms: u64,
    pub elapsed_ms: u64,
    pub slot: Option<usize>,
    pub limits: RunLimitsDoc,
    pub memory: Option<MemoryReceipt>,
    pub disk: Option<DiskReceipt>,
    pub log: Option<LogReceipt>,
    pub reap: Option<ReapReceipt>,
    pub warnings: Vec<RunWarning>,
}
