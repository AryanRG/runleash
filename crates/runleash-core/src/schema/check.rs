//! `runleash.check/v1` document schema (section 3.4).

use serde::{Deserialize, Serialize};

use crate::reason::{CheckReason, CheckVerdict};
use crate::traits::PressureLevel;

/// Target audience of a `check` invocation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckTargetDoc {
    Agent,
    Run,
}

/// Scope kind reported in `readings.memory_scope`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryScopeDoc {
    Host,
    Cgroup,
}

/// One reason entry in `check` output.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CheckReasonEntry {
    pub code: CheckReason,
    pub message: String,
}

/// Slot summary inside `readings` and `status.system`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SlotReadingsDoc {
    pub active: usize,
    pub total: usize,
    pub waiting: usize,
}

/// Agent count summary inside `readings` and `status.system`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct AgentReadingsDoc {
    pub active: usize,
    pub max: usize,
}

/// System resource readings shared by `runleash.check/v1` and `runleash.status/v1`.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct SystemReadingsDoc {
    pub pressure: Option<PressureLevel>,
    pub psi_some_avg10: Option<f32>,
    pub psi_full_avg10: Option<f32>,
    pub memory_scope: MemoryScopeDoc,
    pub memory_total_bytes: Option<u64>,
    pub memory_available_bytes: Option<u64>,
    pub swap_used_bytes: Option<u64>,
    pub swap_limit_bytes: Option<u64>,
    pub disk_free_bytes: Option<u64>,
    pub slots: SlotReadingsDoc,
    pub agents: AgentReadingsDoc,
}

/// Top-level `runleash.check/v1` document.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct CheckReport {
    pub schema: String,
    pub verdict: CheckVerdict,
    #[serde(rename = "for")]
    pub target: CheckTargetDoc,
    pub reasons: Vec<CheckReasonEntry>,
    pub readings: SystemReadingsDoc,
    pub degraded: Vec<String>,
}
