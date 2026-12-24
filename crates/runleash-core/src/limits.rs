//! Pure limit enforcement decisions for `runleash run` (sections 3.3.7 and 4.2).

use std::time::Duration;

use crate::config::OnLogCap;
use crate::reason::RunReason;

/// Limit violation identified by `decide_limits`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LimitReason {
    pub code: RunReason,
    /// True when the breach should skip graceful steps and proceed straight to `SIGKILL`.
    pub immediate_kill: bool,
}

/// Mutable state tracked across samples by the supervisor main loop.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RunState {
    pub elapsed: Duration,
    pub consecutive_probe_failures: u32,
    pub log_bytes: u64,
}

/// One aggregated tree sample passed into `decide_limits`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TreeSample {
    pub sum_now_bytes: u64,
    pub peak_one_bytes: Option<u64>,
    pub process_count: usize,
    pub min_disk_free_bytes: u64,
    pub probe_failed: bool,
    pub critical_system_pressure: bool,
}

impl TreeSample {
    /// Enforced memory value per section 3.3.7: `max(sum_now, peak_one)`.
    #[must_use]
    pub fn enforced_bytes(self) -> u64 {
        self.sum_now_bytes.max(self.peak_one_bytes.unwrap_or(0))
    }
}

/// Configured run limits passed into `decide_limits`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RunPolicy {
    pub memory_cap_bytes: u64,
    pub timeout: Option<Duration>,
    pub disk_floor_bytes: u64,
    pub log_cap_bytes: u64,
    pub on_log_cap: OnLogCap,
}

/// Pure decision function for limit enforcement (section 4.2).
#[must_use]
pub fn decide_limits(
    _state: &RunState,
    _sample: &TreeSample,
    _policy: &RunPolicy,
) -> Option<LimitReason> {
    None
}
