#![forbid(unsafe_code)]

//! Slot queue, supervisor, guardian, receipt persistence, and status inspection for `runleash`.

pub mod environment;
pub mod guardian;
pub mod live_runs;
pub mod nested;
pub mod queue;
pub mod receipt;
pub mod relay;
pub mod state;
pub mod status;
pub mod supervisor;
pub mod tmpdir;

pub use live_runs::{
    ActiveRunInfo, SlotReader, StateDirHealth, StateLiveRuns, StateSnapshot, WaitingTicketInfo,
};
pub use queue::{
    CapacityDecision, QueueError, QueueRequest, QueueWaitReason, QueueWaitUpdate, SlotLease,
    acquire_slot, acquire_slot_simple,
};
pub use state::{RunPhase, RunRecord, StateLayout, TicketRecord, is_valid_run_id};
