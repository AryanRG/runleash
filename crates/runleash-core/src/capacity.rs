//! Pure capacity policy for `runleash check` (sections 3.4 and 4.2; implemented in Milestone 2).

use crate::config::MaxSwap;
use crate::reason::{CheckReason, CheckVerdict};
use crate::traits::{MemoryScope, SlotCounts};

/// Target mode for `runleash check --for`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum CheckFor {
    #[default]
    Agent,
    Run,
}

/// Snapshot of system readings fed into `decide_capacity`.
#[derive(Clone, Debug)]
pub struct Readings {
    pub scopes: Vec<MemoryScope>,
    pub disk_free_bytes: u64,
    pub slots: SlotCounts,
    pub active_agents: usize,
}

/// Policy thresholds governing GO vs HOLD.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckPolicy {
    pub target: CheckFor,
    pub disk_floor_bytes: u64,
    pub max_agents: usize,
    pub max_swap: MaxSwap,
}

/// Explanation entry for a HOLD decision.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerdictReason {
    pub code: CheckReason,
    pub message: String,
}

/// Pure output of `decide_capacity`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub verdict: CheckVerdict,
    pub reasons: Vec<VerdictReason>,
}

/// Evaluates system readings against capacity policy without performing I/O.
#[must_use]
pub fn decide_capacity(_readings: &Readings, _policy: &CheckPolicy) -> Verdict {
    Verdict {
        verdict: CheckVerdict::Hold,
        reasons: vec![VerdictReason {
            code: CheckReason::SensorUnavailable,
            message: "capacity policy not yet implemented".to_owned(),
        }],
    }
}
