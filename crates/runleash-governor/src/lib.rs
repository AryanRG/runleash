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

pub use environment::{WorkloadEnvInput, available_cpus, build_workload_env};
pub use guardian::{ControlFrame, PersistedRunRecord, reap_for_recovery, run_guardian};
pub use live_runs::{
    ActiveRunInfo, SlotReader, StateDirHealth, StateLiveRuns, StateSnapshot, WaitingTicketInfo,
};
pub use nested::{NestedMode, REEXEC_ENV_VAR, detect_nested_mode, detect_nested_mode_with};
pub use queue::{
    CapacityDecision, QueueError, QueueRequest, QueueWaitReason, QueueWaitUpdate, SlotLease,
    acquire_slot, acquire_slot_simple, acquire_slot_with_cleanup,
};
pub use receipt::{
    ReceiptWriteOutcome, build_not_started_receipt, create_reserve, format_stderr_fallback_receipt,
    generate_run_id, remove_reserve, validate_receipt_copy_path, write_receipt,
    write_receipt_no_replace,
};
pub use relay::{POST_REAP_DRAIN_LIMIT, RelayConfig, RelayHandle, RelaySummary, start_relays};
pub use state::{
    ClaimedStaleRun, RETENTION_INTERVAL, RetentionSummary, RunPhase, RunRecord, StaleCleanupReport,
    StateLayout, TicketRecord, cleanup_claimed_stale_run, is_valid_run_id, parse_utc_rfc3339,
    run_retention_if_due, run_retention_now,
};
pub use status::{
    DEFAULT_RECENT_LIMIT, StateStatusSnapshot, StatusOptions, collect_state_status, collect_status,
    collect_status_with_probes,
};
pub use supervisor::{SupervisorError, SupervisorRequest, SupervisorResult, run_supervisor};
pub use tmpdir::{
    MIN_SOCKET_HEADROOM_BYTES, RunTmpDir, TmpDirError, create_run_tmp_dir, remove_run_tmp_dir,
    socket_headroom_for_root, validate_configured_tmp_root,
};
