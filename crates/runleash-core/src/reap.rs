//! Pure reap state machine and verified signal target planner for graceful-to-hard
//! termination (sections 3.3.8, 4.2, 4.5, and 5.2).

use std::collections::HashSet;
use std::time::Duration;

use crate::traits::{ProcId, ProcInfo, Signal};
use crate::tree::{FORK_BOMB_THRESHOLD, verify_group_target, verify_signal_target};

/// Grace period before reaping lingering descendants after a normal leader exit
/// (section 3.3.8: 500 ms).
pub const LINGERING_WAIT: Duration = Duration::from_millis(500);

/// Maximum polling interval while waiting for signalled processes to exit.
pub const REAP_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Current stage of the reap sequence.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum ReapStage {
    #[default]
    Idle,
    Interrupt,
    Terminate,
    Kill,
    Done,
}

/// Mutable state for the reap sequence.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ReapState {
    pub stage: ReapStage,
    pub stage_started_at: Duration,
    pub interrupt_grace: Duration,
    pub terminate_grace: Duration,
    pub kill_grace: Duration,
    pub immediate_kill: bool,
}

impl ReapState {
    /// Creates a new reap state with the configured grace periods.
    #[must_use]
    pub const fn new(
        interrupt_grace: Duration,
        terminate_grace: Duration,
        kill_grace: Duration,
        immediate_kill: bool,
    ) -> Self {
        Self {
            stage: ReapStage::Idle,
            stage_started_at: Duration::ZERO,
            interrupt_grace,
            terminate_grace,
            kill_grace,
            immediate_kill,
        }
    }

    /// Escalates an in-progress reap straight to step 3 (`SIGKILL`), used when a second
    /// cancellation signal arrives (sections 3.3.8 and 5.4).
    pub fn escalate_to_kill(&mut self) {
        self.immediate_kill = true;
    }

    /// Records that `signal` was dispatched at monotonic time `now`, advancing the stage.
    pub fn record_signal_sent(&mut self, signal: Signal, now: Duration) {
        self.stage = match signal {
            Signal::Interrupt => ReapStage::Interrupt,
            Signal::Terminate | Signal::Continue => ReapStage::Terminate,
            Signal::Kill | Signal::Stop => ReapStage::Kill,
        };
        self.stage_started_at = now;
    }

    /// Marks the reap sequence as complete.
    pub fn mark_done(&mut self) {
        self.stage = ReapStage::Done;
    }
}

/// Next action instructed by `next_reap_step`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ReapAction {
    Wait(Duration),
    SendSignal {
        signal: Signal,
        follow_with_cont: bool,
        stop_before_kill: bool,
    },
    Finished,
    Incomplete {
        survivors: Vec<ProcId>,
    },
}

/// Verified signal targets computed for one reap step (sections 3.3.8, 4.5, and R3).
///
/// Guarantees that no PID `<= 1`, no excluded PID (supervisor or guardian), and no
/// unverified process (`start == None`) is ever included in a signallable target.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ReapTargets {
    /// Leader process group to signal, ONLY set when the session is confirmed and the
    /// PGID passes [`verify_group_target`].
    pub group: Option<i32>,
    /// Verified live non-zombie processes currently in `group` (used as fallback if
    /// `signal_group` returns `EPERM` on a mixed-UID group).
    pub in_group_verified: Vec<ProcId>,
    /// Verified live non-zombie processes outside `group` (or all verified processes
    /// when `group` is `None`).
    pub individual_verified: Vec<ProcId>,
    /// Live non-zombie processes that lack a verified start time (`start == None`) and
    /// therefore must never be signalled individually.
    pub unverified_identity: Vec<ProcInfo>,
}

/// Filters live non-zombie tracked processes into verified signal targets (R3).
///
/// - Never includes zombies, PIDs `<= 1`, or PIDs in `excluded_pids`.
/// - Sets `group = Some(pgid)` ONLY when `session_confirmed` is true and
///   `verify_group_target(pgid, excluded_pids)` succeeds.
/// - Individual targets strictly require `verify_signal_target(proc.id, excluded_pids)`.
#[must_use]
pub fn plan_signal_targets(
    live_non_zombie: &[ProcInfo],
    leader_pgid: Option<i32>,
    session_confirmed: bool,
    excluded_pids: &HashSet<i32>,
) -> ReapTargets {
    let group = if session_confirmed {
        leader_pgid.filter(|&pgid| verify_group_target(pgid, excluded_pids).is_ok())
    } else {
        None
    };

    let mut in_group_verified = Vec::new();
    let mut individual_verified = Vec::new();
    let mut unverified_identity = Vec::new();

    for proc in live_non_zombie {
        if proc.zombie || proc.id.pid <= 1 || excluded_pids.contains(&proc.id.pid) {
            continue;
        }
        if verify_signal_target(proc.id, excluded_pids).is_err() {
            unverified_identity.push(proc.clone());
            continue;
        }
        if group.is_some_and(|pgid| proc.pgid == pgid) {
            in_group_verified.push(proc.id);
        } else {
            individual_verified.push(proc.id);
        }
    }

    ReapTargets {
        group,
        in_group_verified,
        individual_verified,
        unverified_identity,
    }
}

/// Computes the next reap transition given currently alive **non-zombie** processes
/// (sections 3.3.8 and 4.2).
///
/// Callers must pass only live, non-zombie tracked processes in `alive` (section 3.3.8:
/// completion is judged only by live, non-zombie tracked processes).
#[must_use]
pub fn next_reap_step(state: &ReapState, alive: &[ProcId], now: Duration) -> ReapAction {
    if alive.is_empty() {
        return ReapAction::Finished;
    }

    let stop_before_kill = alive.len() > FORK_BOMB_THRESHOLD;

    match state.stage {
        ReapStage::Done => ReapAction::Incomplete {
            survivors: alive.to_vec(),
        },
        ReapStage::Idle => {
            if state.immediate_kill || stop_before_kill {
                ReapAction::SendSignal {
                    signal: Signal::Kill,
                    follow_with_cont: false,
                    stop_before_kill,
                }
            } else {
                ReapAction::SendSignal {
                    signal: Signal::Interrupt,
                    follow_with_cont: false,
                    stop_before_kill: false,
                }
            }
        }
        ReapStage::Interrupt => {
            if state.immediate_kill || stop_before_kill {
                return ReapAction::SendSignal {
                    signal: Signal::Kill,
                    follow_with_cont: false,
                    stop_before_kill,
                };
            }
            let elapsed = now.saturating_sub(state.stage_started_at);
            if elapsed >= state.interrupt_grace {
                ReapAction::SendSignal {
                    signal: Signal::Terminate,
                    follow_with_cont: true,
                    stop_before_kill: false,
                }
            } else {
                let remaining = state.interrupt_grace.saturating_sub(elapsed);
                ReapAction::Wait(remaining.min(REAP_POLL_INTERVAL))
            }
        }
        ReapStage::Terminate => {
            if state.immediate_kill || stop_before_kill {
                return ReapAction::SendSignal {
                    signal: Signal::Kill,
                    follow_with_cont: false,
                    stop_before_kill,
                };
            }
            let elapsed = now.saturating_sub(state.stage_started_at);
            if elapsed >= state.terminate_grace {
                ReapAction::SendSignal {
                    signal: Signal::Kill,
                    follow_with_cont: false,
                    stop_before_kill,
                }
            } else {
                let remaining = state.terminate_grace.saturating_sub(elapsed);
                ReapAction::Wait(remaining.min(REAP_POLL_INTERVAL))
            }
        }
        ReapStage::Kill => {
            let elapsed = now.saturating_sub(state.stage_started_at);
            if elapsed >= state.kill_grace {
                ReapAction::Incomplete {
                    survivors: alive.to_vec(),
                }
            } else {
                let remaining = state.kill_grace.saturating_sub(elapsed);
                ReapAction::Wait(remaining.min(REAP_POLL_INTERVAL))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    fn pid(n: i32) -> ProcId {
        ProcId {
            pid: n,
            start: Some(1000 + u64::try_from(n).unwrap()),
        }
    }

    fn default_state(immediate_kill: bool) -> ReapState {
        ReapState::new(
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_secs(5),
            immediate_kill,
        )
    }

    #[test]
    fn graceful_sequence_progresses_sigint_sigterm_sigcont_sigkill_then_incomplete() {
        let mut state = default_state(false);
        let alive = [pid(500)];
        let mut now = Duration::from_secs(10);

        // Step 1: Idle -> SIGINT
        assert_eq!(
            next_reap_step(&state, &alive, now),
            ReapAction::SendSignal {
                signal: Signal::Interrupt,
                follow_with_cont: false,
                stop_before_kill: false,
            }
        );
        state.record_signal_sent(Signal::Interrupt, now);

        // Within 2s interrupt grace -> Wait
        now += Duration::from_millis(500);
        assert!(matches!(
            next_reap_step(&state, &alive, now),
            ReapAction::Wait(d) if d <= REAP_POLL_INTERVAL
        ));

        // After 2s -> Step 2: SIGTERM + SIGCONT
        now = Duration::from_secs(12);
        assert_eq!(
            next_reap_step(&state, &alive, now),
            ReapAction::SendSignal {
                signal: Signal::Terminate,
                follow_with_cont: true,
                stop_before_kill: false,
            }
        );
        state.record_signal_sent(Signal::Terminate, now);

        // Within 3s terminate grace -> Wait
        now += Duration::from_secs(1);
        assert!(matches!(
            next_reap_step(&state, &alive, now),
            ReapAction::Wait(_)
        ));

        // After 3s -> Step 3: SIGKILL
        now = Duration::from_secs(15);
        assert_eq!(
            next_reap_step(&state, &alive, now),
            ReapAction::SendSignal {
                signal: Signal::Kill,
                follow_with_cont: false,
                stop_before_kill: false,
            }
        );
        state.record_signal_sent(Signal::Kill, now);

        // Within 5s kill grace -> Wait
        now += Duration::from_secs(2);
        assert!(matches!(
            next_reap_step(&state, &alive, now),
            ReapAction::Wait(_)
        ));

        // After 5s with survivors still alive -> Incomplete
        now = Duration::from_secs(20);
        assert_eq!(
            next_reap_step(&state, &alive, now),
            ReapAction::Incomplete {
                survivors: vec![pid(500)],
            }
        );
    }

    #[test]
    fn second_cancel_signal_jumps_straight_to_sigkill() {
        let mut state = default_state(false);
        let alive = [pid(500)];
        let now = Duration::from_secs(1);

        state.record_signal_sent(Signal::Interrupt, now);
        // Before interrupt grace elapses, escalate!
        state.escalate_to_kill();
        assert_eq!(
            next_reap_step(&state, &alive, now + Duration::from_millis(10)),
            ReapAction::SendSignal {
                signal: Signal::Kill,
                follow_with_cont: false,
                stop_before_kill: false,
            }
        );
    }

    #[test]
    fn immediate_kill_skips_sigint_and_sigterm() {
        let state = default_state(true);
        let alive = [pid(500)];
        assert_eq!(
            next_reap_step(&state, &alive, Duration::from_secs(1)),
            ReapAction::SendSignal {
                signal: Signal::Kill,
                follow_with_cont: false,
                stop_before_kill: false,
            }
        );
    }

    #[test]
    fn fork_bomb_over_4096_requests_stop_before_kill() {
        let state = default_state(false);
        let alive: Vec<ProcId> = (2..=(i32::try_from(FORK_BOMB_THRESHOLD).unwrap() + 2))
            .map(pid)
            .collect();
        assert!(alive.len() > FORK_BOMB_THRESHOLD);
        assert_eq!(
            next_reap_step(&state, &alive, Duration::from_secs(1)),
            ReapAction::SendSignal {
                signal: Signal::Kill,
                follow_with_cont: false,
                stop_before_kill: true,
            }
        );
    }

    #[test]
    fn empty_alive_always_finishes() {
        let state = default_state(false);
        assert_eq!(
            next_reap_step(&state, &[], Duration::from_secs(0)),
            ReapAction::Finished
        );
    }

    #[test]
    fn plan_signal_targets_enforces_r3_exclusions_and_session_confirmation() {
        let excluded = HashSet::from([100, 101]);
        let make = |p: i32, start: Option<u64>, pgid: i32, zombie: bool| ProcInfo {
            id: ProcId { pid: p, start },
            ppid: 100,
            pgid,
            sid: 500,
            uid: 1000,
            name: OsString::from(format!("p{p}")),
            zombie,
        };

        let procs = vec![
            make(1, Some(1), 1, false),      // PID 1 -> excluded
            make(100, Some(10), 500, false), // supervisor -> excluded
            make(101, Some(20), 500, false), // guardian -> excluded
            make(500, Some(50), 500, false), // leader in group
            make(501, Some(51), 500, true),  // zombie -> skipped
            make(502, None, 500, false),     // missing start time -> unverified
            make(600, Some(60), 600, false), // escaped setsid child
        ];

        // Confirmed session: group = Some(500), leader in_group, 600 individual, 502 unverified.
        let confirmed = plan_signal_targets(&procs, Some(500), true, &excluded);
        assert_eq!(confirmed.group, Some(500));
        assert_eq!(
            confirmed.in_group_verified,
            vec![ProcId {
                pid: 500,
                start: Some(50)
            }]
        );
        assert_eq!(
            confirmed.individual_verified,
            vec![ProcId {
                pid: 600,
                start: Some(60)
            }]
        );
        assert_eq!(confirmed.unverified_identity.len(), 1);
        assert_eq!(confirmed.unverified_identity[0].id.pid, 502);

        // Unconfirmed session: group MUST be None; verified procs signalled individually only.
        let unconfirmed = plan_signal_targets(&procs, Some(500), false, &excluded);
        assert_eq!(unconfirmed.group, None);
        assert!(unconfirmed.in_group_verified.is_empty());
        assert_eq!(
            unconfirmed.individual_verified,
            vec![
                ProcId {
                    pid: 500,
                    start: Some(50)
                },
                ProcId {
                    pid: 600,
                    start: Some(60)
                },
            ]
        );

        // Excluded leader PGID must never be targeted.
        let bad_group = plan_signal_targets(&procs, Some(100), true, &excluded);
        assert_eq!(bad_group.group, None);
    }
}
