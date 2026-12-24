//! Pure reap state machine for graceful-to-hard termination (sections 3.3.8 and 4.2).

use std::time::Duration;

use crate::traits::{ProcId, Signal};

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

/// Computes the next reap transition given currently alive non-zombie processes (section 4.2).
#[must_use]
pub fn next_reap_step(_state: &ReapState, alive: &[ProcId], _now: Duration) -> ReapAction {
    if alive.is_empty() {
        ReapAction::Finished
    } else {
        ReapAction::Incomplete {
            survivors: alive.to_vec(),
        }
    }
}
