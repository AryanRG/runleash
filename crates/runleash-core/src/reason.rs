//! Stable machine-readable reason codes, refusal codes, outcomes, warnings,
//! and exit codes for `runleash`.
//!
//! Adding a new code here requires updating the JSON Schemas under `schemas/`
//! and documentation in the same change.

use core::fmt;
use serde::{Deserialize, Serialize};

/// Process exit codes defined in section 3.2 of `docs/design.md`.
pub mod exit_code {
    pub const OK: i32 = 0;
    pub const HOLD_OR_PARTIAL: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NOT_STARTED: i32 = 75;
    pub const MEMORY_CAP: i32 = 121;
    pub const DISK_FLOOR: i32 = 122;
    pub const LOG_CAP: i32 = 123;
    pub const TIMEOUT: i32 = 124;
    pub const INTERNAL: i32 = 125;
    pub const NOT_EXECUTABLE: i32 = 126;
    pub const NOT_FOUND: i32 = 127;

    /// Exit code when terminated by signal `sig`.
    #[must_use]
    pub const fn from_signal(sig: i32) -> i32 {
        128 + sig
    }
}

/// Authoritative outcome of a `runleash run` invocation (section 3.3.9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Success,
    Failed,
    Signaled,
    Limit,
    Cancelled,
    NotStarted,
    InternalError,
    SupervisorLost,
}

impl RunOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failed => "failed",
            Self::Signaled => "signaled",
            Self::Limit => "limit",
            Self::Cancelled => "cancelled",
            Self::NotStarted => "not_started",
            Self::InternalError => "internal_error",
            Self::SupervisorLost => "supervisor_lost",
        }
    }
}

impl fmt::Display for RunOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Machine-readable reason code when `runleash` caused the run outcome (section 3.3.9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunReason {
    MemoryCap,
    Timeout,
    DiskFloor,
    LogCap,
    MemoryProbe,
    QueueTimeout,
    CapacityHold,
    Cancelled,
    ReapIncomplete,
    SpawnFailed,
    Internal,
    SupervisorLost,
}

impl RunReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryCap => "MEMORY_CAP",
            Self::Timeout => "TIMEOUT",
            Self::DiskFloor => "DISK_FLOOR",
            Self::LogCap => "LOG_CAP",
            Self::MemoryProbe => "MEMORY_PROBE",
            Self::QueueTimeout => "QUEUE_TIMEOUT",
            Self::CapacityHold => "CAPACITY_HOLD",
            Self::Cancelled => "CANCELLED",
            Self::ReapIncomplete => "REAP_INCOMPLETE",
            Self::SpawnFailed => "SPAWN_FAILED",
            Self::Internal => "INTERNAL",
            Self::SupervisorLost => "SUPERVISOR_LOST",
        }
    }
}

impl fmt::Display for RunReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Secondary warning codes recorded in a run receipt's `warnings` array.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunWarning {
    ReapIncomplete,
    CleanupFailed,
    TmpInMemory,
    GuardianStalled,
    GuardianLost,
    SessionUnconfirmed,
    ReceiptCopyFailed,
}

impl RunWarning {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReapIncomplete => "REAP_INCOMPLETE",
            Self::CleanupFailed => "CLEANUP_FAILED",
            Self::TmpInMemory => "TMP_IN_MEMORY",
            Self::GuardianStalled => "GUARDIAN_STALLED",
            Self::GuardianLost => "GUARDIAN_LOST",
            Self::SessionUnconfirmed => "SESSION_UNCONFIRMED",
            Self::ReceiptCopyFailed => "RECEIPT_COPY_FAILED",
        }
    }
}

impl fmt::Display for RunWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Verdict returned by `runleash check` (section 3.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckVerdict {
    Go,
    Hold,
}

impl CheckVerdict {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Go => "GO",
            Self::Hold => "HOLD",
        }
    }
}

impl fmt::Display for CheckVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason codes explaining a `HOLD` verdict from `runleash check` (section 3.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckReason {
    MemoryPressure,
    DiskFloor,
    AgentLimit,
    NoFreeSlot,
    SensorUnavailable,
}

impl CheckReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemoryPressure => "MEMORY_PRESSURE",
            Self::DiskFloor => "DISK_FLOOR",
            Self::AgentLimit => "AGENT_LIMIT",
            Self::NoFreeSlot => "NO_FREE_SLOT",
            Self::SensorUnavailable => "SENSOR_UNAVAILABLE",
        }
    }
}

impl fmt::Display for CheckReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Refusal codes emitted by `runleash prune` (sections 3.5.3, 3.5.5, 3.5.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PruneReason {
    UnsafePath,
    MountBoundary,
    NotOwner,
    Signature,
    Kept,
    Recent,
    NestedRepo,
    TrackedFiles,
    InUse,
    ProjectInUse,
    ExternalDependency,
    CheckFailed,
    MainWorktree,
    WorktreeLocked,
    OperationInProgress,
    Dirty,
    HiddenChanges,
    IgnoredFiles,
    Submodules,
    UnpushedCommits,
    UnbornHead,
    ChangedSincePlan,
}

impl PruneReason {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafePath => "UNSAFE_PATH",
            Self::MountBoundary => "MOUNT_BOUNDARY",
            Self::NotOwner => "NOT_OWNER",
            Self::Signature => "SIGNATURE",
            Self::Kept => "KEPT",
            Self::Recent => "RECENT",
            Self::NestedRepo => "NESTED_REPO",
            Self::TrackedFiles => "TRACKED_FILES",
            Self::InUse => "IN_USE",
            Self::ProjectInUse => "PROJECT_IN_USE",
            Self::ExternalDependency => "EXTERNAL_DEPENDENCY",
            Self::CheckFailed => "CHECK_FAILED",
            Self::MainWorktree => "MAIN_WORKTREE",
            Self::WorktreeLocked => "WORKTREE_LOCKED",
            Self::OperationInProgress => "OPERATION_IN_PROGRESS",
            Self::Dirty => "DIRTY",
            Self::HiddenChanges => "HIDDEN_CHANGES",
            Self::IgnoredFiles => "IGNORED_FILES",
            Self::Submodules => "SUBMODULES",
            Self::UnpushedCommits => "UNPUSHED_COMMITS",
            Self::UnbornHead => "UNBORN_HEAD",
            Self::ChangedSincePlan => "CHANGED_SINCE_PLAN",
        }
    }
}

impl fmt::Display for PruneReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Artifact and worktree kinds recognized by `runleash prune` (section 3.5.1).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Venv,
    NodeModules,
    CargoTarget,
    Cache,
    Worktree,
}

impl ArtifactKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Venv => "venv",
            Self::NodeModules => "node-modules",
            Self::CargoTarget => "cargo-target",
            Self::Cache => "cache",
            Self::Worktree => "worktree",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Plan decision for a prune candidate (section 3.5.9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PruneDecision {
    Remove,
    Keep,
}

impl PruneDecision {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Remove => "REMOVE",
            Self::Keep => "KEEP",
        }
    }
}

impl fmt::Display for PruneDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-item execution outcome after `runleash prune --apply` (section 3.5.7, 3.5.9).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneApplyResult {
    Removed,
    Refused,
    Restored,
    Failed,
}

impl PruneApplyResult {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Removed => "removed",
            Self::Refused => "refused",
            Self::Restored => "restored",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for PruneApplyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reason_codes_serialize_as_expected() {
        assert_eq!(
            serde_json::to_string(&RunReason::MemoryCap).unwrap(),
            "\"MEMORY_CAP\""
        );
        assert_eq!(
            serde_json::to_string(&RunOutcome::SupervisorLost).unwrap(),
            "\"supervisor_lost\""
        );
        assert_eq!(
            serde_json::to_string(&CheckVerdict::Hold).unwrap(),
            "\"HOLD\""
        );
        assert_eq!(
            serde_json::to_string(&CheckReason::SensorUnavailable).unwrap(),
            "\"SENSOR_UNAVAILABLE\""
        );
        assert_eq!(
            serde_json::to_string(&PruneReason::ChangedSincePlan).unwrap(),
            "\"CHANGED_SINCE_PLAN\""
        );
        assert_eq!(
            serde_json::to_string(&ArtifactKind::NodeModules).unwrap(),
            "\"node-modules\""
        );
        assert_eq!(
            serde_json::to_string(&PruneApplyResult::Restored).unwrap(),
            "\"restored\""
        );
    }

    #[test]
    fn exit_codes_match_spec() {
        assert_eq!(exit_code::OK, 0);
        assert_eq!(exit_code::HOLD_OR_PARTIAL, 1);
        assert_eq!(exit_code::USAGE, 2);
        assert_eq!(exit_code::NOT_STARTED, 75);
        assert_eq!(exit_code::MEMORY_CAP, 121);
        assert_eq!(exit_code::DISK_FLOOR, 122);
        assert_eq!(exit_code::LOG_CAP, 123);
        assert_eq!(exit_code::TIMEOUT, 124);
        assert_eq!(exit_code::INTERNAL, 125);
        assert_eq!(exit_code::NOT_EXECUTABLE, 126);
        assert_eq!(exit_code::NOT_FOUND, 127);
        assert_eq!(exit_code::from_signal(15), 143);
    }
}
