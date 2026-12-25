//! Pure limit enforcement decisions and adaptive sampling policy for `runleash run`
//! (sections 3.3.7, 4.2, 4.4, and 5.2).

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use crate::config::OnLogCap;
use crate::reason::RunReason;
use crate::traits::ProcId;
use crate::tree::FORK_BOMB_THRESHOLD;

/// Fast sampling interval used during the initial window, above 70% cap, or on rapid growth
/// (section 3.3.7).
pub const FAST_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// Initial period after workload start during which fast sampling is always active
/// (section 3.3.7).
pub const INITIAL_FAST_WINDOW: Duration = Duration::from_secs(1);

/// Memory usage percentage above which fast sampling activates (section 3.3.7: > 70%).
pub const FAST_SAMPLE_CAP_PERCENT: u64 = 70;

/// Memory usage percentage above which a breach skips graceful reap and goes straight to
/// `SIGKILL` (section 3.3.8: > 125%).
pub const IMMEDIATE_KILL_CAP_PERCENT: u64 = 125;

/// Consecutive failed memory probes on a live non-zombie process before stopping with
/// `MEMORY_PROBE` (section 3.3.7: 3 consecutive samples).
pub const PROBE_FAILURE_THRESHOLD: u32 = 3;

/// Minimum full-tree read duration on Linux before the cheap-estimate skip heuristic may
/// apply (section 4.4: > 25 ms).
pub const FAST_ESTIMATE_MIN_FULL_DURATION: Duration = Duration::from_millis(25);

/// Maximum age of the last full reading on Linux when skipping a full read (section 4.4: < 2.5 s).
pub const FAST_ESTIMATE_MAX_FULL_AGE: Duration = Duration::from_millis(2_500);

/// Cheap-estimate cap percentage ceiling for skipping a full reading on Linux
/// (section 4.4: < 60% of cap).
pub const FAST_ESTIMATE_MAX_CAP_PERCENT: u64 = 60;

/// Maximum cheap-estimate drift relative to cap for skipping a full reading on Linux
/// (section 4.4: < 5% of cap).
pub const FAST_ESTIMATE_MAX_DELTA_PERCENT: u64 = 5;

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
    /// Number of consecutive failed memory probes BEFORE the current `TreeSample`.
    pub consecutive_probe_failures: u32,
    pub log_bytes: u64,
}

impl RunState {
    /// Advances a single probe's streak. For trees, use [`ProbeFailures`] instead.
    pub fn advance_probe(&mut self, probe_failed: bool) {
        if probe_failed {
            self.consecutive_probe_failures = self.consecutive_probe_failures.saturating_add(1);
        } else {
            self.consecutive_probe_failures = 0;
        }
    }
}

/// Tracks consecutive failed reads independently for each process and for the
/// process table itself. A successful read, zombie or vanished identity breaks a streak.
#[derive(Debug, Default)]
pub struct ProbeFailures {
    processes: HashMap<ProcId, u32>,
    snapshots: u32,
}

impl ProbeFailures {
    /// Record the failed identities from one full sample and return the longest
    /// *prior* streak among them, as required by [`decide_limits`].
    pub fn record(&mut self, failed: &HashSet<ProcId>) -> u32 {
        self.snapshots = 0;
        self.processes.retain(|id, _| failed.contains(id));
        let mut prior = 0;
        for &id in failed {
            let count = self.processes.entry(id).or_default();
            prior = prior.max(*count);
            *count = count.saturating_add(1);
        }
        prior
    }

    /// Table failures cannot be attributed to any one process.
    pub fn snapshot_failed(&mut self) -> u32 {
        self.processes.clear();
        let prior = self.snapshots;
        self.snapshots = prior.saturating_add(1);
        prior
    }

    /// A pending failed read requires a full probe on the next sample.
    #[must_use]
    pub fn needs_full_sample(&self) -> bool {
        self.snapshots > 0 || !self.processes.is_empty()
    }
}

/// One aggregated tree sample passed into `decide_limits`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct TreeSample {
    pub sum_now_bytes: u64,
    pub peak_one_bytes: Option<u64>,
    pub process_count: usize,
    pub min_disk_free_bytes: u64,
    /// True when at least one live, unchanged, non-zombie process could not be sampled.
    /// Zombies and `ProbeError::Gone` must NOT set this flag (section 3.3.7).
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

/// A full `sum_now` memory reading taken at monotonic `elapsed` time.
///
/// Only full readings (never Linux cheap `VmRSS + VmSwap` estimates) may be stored here
/// and used for growth-rate projection (section 3.3.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FullMemoryReading {
    pub elapsed: Duration,
    pub sum_now_bytes: u64,
}

/// Adaptive sampling decision computed after a sample (section 3.3.7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SamplingDecision {
    pub next_interval: Duration,
    pub fast_mode: bool,
    /// Projected growth rate in bytes per second when two full `sum_now` readings showed growth.
    pub growth_bytes_per_sec: Option<u64>,
}

/// Inputs to the Linux cheap-estimate skip heuristic (section 4.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FastEstimateContext {
    pub last_full_duration: Duration,
    pub elapsed: Duration,
    pub since_last_full: Duration,
    pub estimate_bytes: u64,
    pub last_full_estimate_bytes: u64,
    pub cap_bytes: u64,
    pub same_process_set: bool,
}

/// Returns true when `value` is strictly greater than `percent`% of `cap` using overflow-free
/// `u128` arithmetic.
#[must_use]
fn exceeds_percent(value: u64, cap: u64, percent: u64) -> bool {
    if cap == 0 {
        return value > 0;
    }
    u128::from(value) * 100 > u128::from(cap) * u128::from(percent)
}

/// Returns true when `value` is strictly less than `percent`% of `cap` using overflow-free
/// `u128` arithmetic.
#[must_use]
fn below_percent(value: u64, cap: u64, percent: u64) -> bool {
    if cap == 0 {
        return false;
    }
    u128::from(value) * 100 < u128::from(cap) * u128::from(percent)
}

/// Pure decision function for limit enforcement (sections 3.3.7, 3.3.8, 4.2, and 5.2).
///
/// `state` carries the run state immediately prior to `sample`, so `sample.probe_failed`
/// increments `state.consecutive_probe_failures` by 1 for this evaluation (and resets it
/// to 0 when `sample.probe_failed` is false). For tree samples, use the prior streak
/// returned by [`ProbeFailures::record`] or [`ProbeFailures::snapshot_failed`].
#[must_use]
pub fn decide_limits(
    state: &RunState,
    sample: &TreeSample,
    policy: &RunPolicy,
) -> Option<LimitReason> {
    // 1. Fork bomb: strictly more than 4,096 tracked processes stops immediately with
    //    MEMORY_PROBE and SIGSTOP -> SIGKILL (sections 3.3.8 and 5.2).
    if sample.process_count > FORK_BOMB_THRESHOLD {
        return Some(LimitReason {
            code: RunReason::MemoryProbe,
            immediate_kill: true,
        });
    }

    // 2. Memory cap: enforced = max(sum_now, peak_one) > cap.
    //    Exceeding 125% of cap or critical system pressure skips graceful reap (section 3.3.8).
    let enforced = sample.enforced_bytes();
    if enforced > policy.memory_cap_bytes {
        let immediate_kill = sample.critical_system_pressure
            || exceeds_percent(
                enforced,
                policy.memory_cap_bytes,
                IMMEDIATE_KILL_CAP_PERCENT,
            );
        return Some(LimitReason {
            code: RunReason::MemoryCap,
            immediate_kill,
        });
    }

    // 3. Monotonic timeout: elapsed >= timeout when timeout is enabled (section 3.3.7).
    if let Some(timeout) = policy.timeout {
        if !timeout.is_zero() && state.elapsed >= timeout {
            return Some(LimitReason {
                code: RunReason::Timeout,
                immediate_kill: false,
            });
        }
    }

    // 4. Disk floor: min_disk_free_bytes < disk_floor_bytes when floor > 0 (section 3.3.7).
    if policy.disk_floor_bytes > 0 && sample.min_disk_free_bytes < policy.disk_floor_bytes {
        return Some(LimitReason {
            code: RunReason::DiskFloor,
            immediate_kill: false,
        });
    }

    // 5. Log cap in kill mode: log_bytes >= log_cap_bytes (section 3.3.7).
    if policy.on_log_cap == OnLogCap::Kill
        && policy.log_cap_bytes > 0
        && state.log_bytes >= policy.log_cap_bytes
    {
        return Some(LimitReason {
            code: RunReason::LogCap,
            immediate_kill: false,
        });
    }

    // 6. Memory probe failure: 3 consecutive samples with an unreadable live non-zombie
    //    process (section 3.3.7).
    if sample.probe_failed {
        let consecutive = state.consecutive_probe_failures.saturating_add(1);
        if consecutive >= PROBE_FAILURE_THRESHOLD {
            return Some(LimitReason {
                code: RunReason::MemoryProbe,
                immediate_kill: false,
            });
        }
    }

    None
}

/// Computes the next sampling interval according to section 3.3.7:
///
/// - Fast sampling (100 ms, capped at `default_interval`) during the first 1 second.
/// - Fast sampling when `enforced_bytes` exceeds 70% of `memory_cap_bytes`.
/// - Fast sampling when the growth rate between two full `sum_now` readings would reach
///   `memory_cap_bytes` within 1 second.
/// - Otherwise `default_interval`.
#[must_use]
pub fn next_sample_interval(
    elapsed: Duration,
    memory_cap_bytes: u64,
    default_interval: Duration,
    prev_full: Option<FullMemoryReading>,
    curr_full: Option<FullMemoryReading>,
    enforced_bytes: u64,
) -> SamplingDecision {
    let mut growth_bytes_per_sec: Option<u64> = None;
    let mut rapid_growth = false;

    if let (Some(prev), Some(curr)) = (prev_full, curr_full) {
        if let Some(dt) = curr.elapsed.checked_sub(prev.elapsed) {
            let dt_ns = dt.as_nanos();
            if dt_ns > 0 && curr.sum_now_bytes > prev.sum_now_bytes {
                let delta = u128::from(curr.sum_now_bytes - prev.sum_now_bytes);
                let rate_u128 = delta.saturating_mul(1_000_000_000) / dt_ns;
                let rate = u64::try_from(rate_u128).unwrap_or(u64::MAX);
                growth_bytes_per_sec = Some(rate);

                if memory_cap_bytes > 0 {
                    let projected = u128::from(curr.sum_now_bytes).saturating_add(rate_u128);
                    if projected >= u128::from(memory_cap_bytes) {
                        rapid_growth = true;
                    }
                }
            }
        }
    }

    let in_initial_window = elapsed < INITIAL_FAST_WINDOW;
    let above_high_water = memory_cap_bytes > 0
        && exceeds_percent(enforced_bytes, memory_cap_bytes, FAST_SAMPLE_CAP_PERCENT);

    let fast_mode = in_initial_window || above_high_water || rapid_growth;
    let next_interval = if fast_mode {
        default_interval.min(FAST_SAMPLE_INTERVAL)
    } else {
        default_interval
    };

    SamplingDecision {
        next_interval,
        fast_mode,
        growth_bytes_per_sec,
    }
}

/// Evaluates whether the Linux sampler may skip a full `smaps_rollup` reading for this tick
/// and use the cheap `VmRSS + VmSwap` estimate instead (section 4.4).
///
/// All four conditions must hold simultaneously.
#[must_use]
pub fn may_skip_full_reading(ctx: &FastEstimateContext) -> bool {
    ctx.last_full_duration > FAST_ESTIMATE_MIN_FULL_DURATION
        && ctx.elapsed > INITIAL_FAST_WINDOW
        && ctx.since_last_full < FAST_ESTIMATE_MAX_FULL_AGE
        && below_percent(
            ctx.estimate_bytes,
            ctx.cap_bytes,
            FAST_ESTIMATE_MAX_CAP_PERCENT,
        )
        && ctx.same_process_set
        && below_percent(
            ctx.estimate_bytes.abs_diff(ctx.last_full_estimate_bytes),
            ctx.cap_bytes,
            FAST_ESTIMATE_MAX_DELTA_PERCENT,
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    fn default_policy() -> RunPolicy {
        RunPolicy {
            memory_cap_bytes: 200 * MIB,
            timeout: Some(Duration::from_secs(60)),
            disk_floor_bytes: 10 * GIB,
            log_cap_bytes: 64 * MIB,
            on_log_cap: OnLogCap::Truncate,
        }
    }

    fn healthy_sample() -> TreeSample {
        TreeSample {
            sum_now_bytes: 50 * MIB,
            peak_one_bytes: Some(50 * MIB),
            process_count: 2,
            min_disk_free_bytes: 50 * GIB,
            probe_failed: false,
            critical_system_pressure: false,
        }
    }

    #[test]
    fn memory_enforced_uses_max_of_sum_now_and_peak_one() {
        let policy = default_policy();
        let state = RunState::default();

        // sum_now below cap, but peak_one exceeds cap -> MEMORY_CAP (graceful).
        let mut sample = healthy_sample();
        sample.sum_now_bytes = 80 * MIB;
        sample.peak_one_bytes = Some(210 * MIB);
        assert_eq!(sample.enforced_bytes(), 210 * MIB);
        assert_eq!(
            decide_limits(&state, &sample, &policy),
            Some(LimitReason {
                code: RunReason::MemoryCap,
                immediate_kill: false,
            })
        );

        // peak_one absent (Linux), sum_now exceeds cap -> MEMORY_CAP.
        sample.sum_now_bytes = 205 * MIB;
        sample.peak_one_bytes = None;
        assert_eq!(
            decide_limits(&state, &sample, &policy),
            Some(LimitReason {
                code: RunReason::MemoryCap,
                immediate_kill: false,
            })
        );

        // Exactly at cap is NOT a violation ("above memory").
        sample.sum_now_bytes = 200 * MIB;
        assert_eq!(decide_limits(&state, &sample, &policy), None);
    }

    #[test]
    fn memory_breach_above_125_percent_or_critical_pressure_skips_grace() {
        let policy = default_policy(); // 200 MiB -> 125% = 250 MiB
        let state = RunState::default();

        // Exactly 125% is still graceful.
        let mut at_125 = healthy_sample();
        at_125.sum_now_bytes = 250 * MIB;
        at_125.peak_one_bytes = None;
        assert_eq!(
            decide_limits(&state, &at_125, &policy),
            Some(LimitReason {
                code: RunReason::MemoryCap,
                immediate_kill: false,
            })
        );

        // Above 125% triggers immediate SIGKILL.
        let mut over_125 = at_125;
        over_125.sum_now_bytes = 250 * MIB + 1;
        assert_eq!(
            decide_limits(&state, &over_125, &policy),
            Some(LimitReason {
                code: RunReason::MemoryCap,
                immediate_kill: true,
            })
        );

        // Just over 100% with critical system pressure triggers immediate SIGKILL.
        let mut critical = healthy_sample();
        critical.sum_now_bytes = 201 * MIB;
        critical.critical_system_pressure = true;
        assert_eq!(
            decide_limits(&state, &critical, &policy),
            Some(LimitReason {
                code: RunReason::MemoryCap,
                immediate_kill: true,
            })
        );
    }

    #[test]
    fn timeout_disk_floor_and_log_cap_enforcement() {
        let mut policy = default_policy();
        let sample = healthy_sample();

        // Timeout triggers at >= timeout.
        let mut state = RunState {
            elapsed: Duration::from_secs(60),
            ..RunState::default()
        };
        assert_eq!(
            decide_limits(&state, &sample, &policy),
            Some(LimitReason {
                code: RunReason::Timeout,
                immediate_kill: false,
            })
        );

        // Timeout disabled (None or zero) does not fire.
        policy.timeout = None;
        assert_eq!(decide_limits(&state, &sample, &policy), None);
        policy.timeout = Some(Duration::ZERO);
        assert_eq!(decide_limits(&state, &sample, &policy), None);

        // Disk floor triggers strictly below floor.
        let mut low_disk = sample;
        low_disk.min_disk_free_bytes = policy.disk_floor_bytes - 1;
        assert_eq!(
            decide_limits(&state, &low_disk, &policy),
            Some(LimitReason {
                code: RunReason::DiskFloor,
                immediate_kill: false,
            })
        );
        low_disk.min_disk_free_bytes = policy.disk_floor_bytes;
        assert_eq!(decide_limits(&state, &low_disk, &policy), None);

        // Log cap in truncate mode does NOT stop the run; kill mode does at >= cap.
        state.log_bytes = policy.log_cap_bytes;
        assert_eq!(decide_limits(&state, &sample, &policy), None);

        policy.on_log_cap = OnLogCap::Kill;
        assert_eq!(
            decide_limits(&state, &sample, &policy),
            Some(LimitReason {
                code: RunReason::LogCap,
                immediate_kill: false,
            })
        );
    }

    #[test]
    fn probe_streaks_follow_unchanged_identities_and_reset_on_disappearance() {
        let id = |start| ProcId {
            pid: 42,
            start: Some(start),
        };
        let mut failures = ProbeFailures::default();
        let a = id(1);
        let b = id(2);
        let c = ProcId { pid: 43, ..b };
        for proc in [a, b, c] {
            assert_eq!(failures.record(&HashSet::from([proc])), 0);
        }
        assert_eq!(failures.record(&HashSet::from([b, c])), 1);
        assert_eq!(failures.record(&HashSet::from([b])), 1);
        assert_eq!(failures.record(&HashSet::from([b])), 2);
        assert_eq!(failures.record(&HashSet::new()), 0);
        assert_eq!(failures.record(&HashSet::from([b])), 0);
        assert_eq!(failures.snapshot_failed(), 0);
        assert_eq!(failures.snapshot_failed(), 1);
        assert_eq!(failures.record(&HashSet::from([b])), 0);
    }

    #[test]
    fn three_consecutive_probe_failures_trigger_memory_probe_and_success_resets() {
        let policy = default_policy();
        let mut state = RunState::default();
        let mut failing = healthy_sample();
        failing.probe_failed = true;

        // Sample 1 fails -> continue.
        assert_eq!(decide_limits(&state, &failing, &policy), None);
        state.advance_probe(true);
        assert_eq!(state.consecutive_probe_failures, 1);

        // Sample 2 fails -> continue.
        assert_eq!(decide_limits(&state, &failing, &policy), None);
        state.advance_probe(true);
        assert_eq!(state.consecutive_probe_failures, 2);

        // Sample 3 succeeds -> resets streak!
        let ok = healthy_sample();
        assert_eq!(decide_limits(&state, &ok, &policy), None);
        state.advance_probe(false);
        assert_eq!(state.consecutive_probe_failures, 0);

        // Three failures in a row -> MEMORY_PROBE on the 3rd.
        for _ in 0..2 {
            assert_eq!(decide_limits(&state, &failing, &policy), None);
            state.advance_probe(true);
        }
        assert_eq!(
            decide_limits(&state, &failing, &policy),
            Some(LimitReason {
                code: RunReason::MemoryProbe,
                immediate_kill: false,
            })
        );
    }

    #[test]
    fn fork_bomb_exceeding_4096_processes_stops_immediately() {
        let policy = default_policy();
        let state = RunState::default();
        let mut sample = healthy_sample();
        sample.process_count = FORK_BOMB_THRESHOLD;
        assert_eq!(decide_limits(&state, &sample, &policy), None);

        sample.process_count = FORK_BOMB_THRESHOLD + 1;
        assert_eq!(
            decide_limits(&state, &sample, &policy),
            Some(LimitReason {
                code: RunReason::MemoryProbe,
                immediate_kill: true,
            })
        );
    }

    #[test]
    fn adaptive_sampling_fast_in_first_second_above_70_percent_or_rapid_growth() {
        let cap = 200 * MIB;
        let default = Duration::from_millis(500);

        // First second -> fast 100ms.
        let d0 = next_sample_interval(
            Duration::from_millis(200),
            cap,
            default,
            None,
            None,
            10 * MIB,
        );
        assert!(d0.fast_mode);
        assert_eq!(d0.next_interval, FAST_SAMPLE_INTERVAL);

        // After 1s, steady low memory -> default 500ms.
        let r1 = FullMemoryReading {
            elapsed: Duration::from_millis(1_000),
            sum_now_bytes: 40 * MIB,
        };
        let r2 = FullMemoryReading {
            elapsed: Duration::from_millis(1_500),
            sum_now_bytes: 42 * MIB,
        };
        let d1 = next_sample_interval(
            Duration::from_millis(1_500),
            cap,
            default,
            Some(r1),
            Some(r2),
            42 * MIB,
        );
        assert!(!d1.fast_mode);
        assert_eq!(d1.next_interval, default);

        // Above 70% of 200 MiB (141 MiB) -> fast 100ms.
        let d2 = next_sample_interval(
            Duration::from_millis(2_000),
            cap,
            default,
            None,
            None,
            141 * MIB,
        );
        assert!(d2.fast_mode);
        assert_eq!(d2.next_interval, FAST_SAMPLE_INTERVAL);

        // Section 7.2 case: growth from 20% (40 MiB) to 55% (110 MiB) in 0.5 s ->
        // rate = 140 MiB/s -> projected 250 MiB >= 200 MiB within 1s -> fast mode!
        let g1 = FullMemoryReading {
            elapsed: Duration::from_millis(1_000),
            sum_now_bytes: 40 * MIB,
        };
        let g2 = FullMemoryReading {
            elapsed: Duration::from_millis(1_500),
            sum_now_bytes: 110 * MIB,
        };
        let d3 = next_sample_interval(
            Duration::from_millis(1_500),
            cap,
            default,
            Some(g1),
            Some(g2),
            110 * MIB,
        );
        assert!(d3.fast_mode);
        assert_eq!(d3.next_interval, FAST_SAMPLE_INTERVAL);
        assert_eq!(d3.growth_bytes_per_sec, Some(140 * MIB));
    }

    #[test]
    fn fast_estimate_skip_requires_all_four_conditions() {
        let base = FastEstimateContext {
            last_full_duration: Duration::from_millis(30),
            elapsed: Duration::from_secs(2),
            since_last_full: Duration::from_millis(500),
            estimate_bytes: 100 * MIB,
            last_full_estimate_bytes: 98 * MIB,
            cap_bytes: 200 * MIB,
            same_process_set: true,
        };
        assert!(may_skip_full_reading(&base));

        // 1. Last full read was fast (<= 25ms) -> must take full reading.
        assert!(!may_skip_full_reading(&FastEstimateContext {
            last_full_duration: Duration::from_millis(25),
            ..base
        }));
        // 2. Within first second or >= 2.5s since last full -> must take full reading.
        assert!(!may_skip_full_reading(&FastEstimateContext {
            elapsed: Duration::from_secs(1),
            ..base
        }));
        assert!(!may_skip_full_reading(&FastEstimateContext {
            since_last_full: Duration::from_millis(2_500),
            ..base
        }));
        // 3. Estimate >= 60% of cap -> must take full reading.
        assert!(!may_skip_full_reading(&FastEstimateContext {
            estimate_bytes: 120 * MIB,
            ..base
        }));
        // 4. Process set changed or estimate drifted >= 5% of cap -> must take full reading.
        assert!(!may_skip_full_reading(&FastEstimateContext {
            same_process_set: false,
            ..base
        }));
        assert!(!may_skip_full_reading(&FastEstimateContext {
            estimate_bytes: 108 * MIB, // delta 10 MiB == 5% of 200 MiB
            ..base
        }));
    }
}
