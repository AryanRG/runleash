//! Process tree tracking and session confirmation rules (section 4.5; implemented in Milestone 3).

use std::collections::HashSet;

use crate::traits::ProcId;

/// Outcome of confirming whether a recorded session still belongs to this run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SessionConfirmation {
    Confirmed,
    NotOurs,
    Unconfirmed,
}

/// Set of tracked process identities belonging to a single run.
#[derive(Clone, Debug, Default)]
pub struct TrackedTree {
    pub leader: Option<ProcId>,
    pub tracked: HashSet<ProcId>,
}
