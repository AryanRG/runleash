//! Human and JSON output renderer for `runleash run` (section 3.3.9).

use std::fmt::Write as _;
use std::io;
use std::path::Path;
use std::time::Duration;

use runleash_core::reason::{RunOutcome, RunReason};
use runleash_core::schema::run::RunReceipt;
use runleash_core::units::{format_duration, format_size};

/// Formats a `RunReceipt` as a concise single-line summary.
#[must_use]
pub fn format_run_summary(receipt: &RunReceipt) -> String {
    match receipt.reason {
        Some(reason) => format!(
            "runleash: {} ({}: {reason})",
            receipt.label, receipt.outcome
        ),
        None => format!("runleash: {} ({})", receipt.label, receipt.outcome),
    }
}

/// Formats a `RunReceipt` as pretty JSON for `--json` stdout output.
pub fn format_run_json(receipt: &RunReceipt) -> io::Result<String> {
    serde_json::to_string_pretty(receipt)
        .map_err(|err| io::Error::other(format!("failed to serialize run receipt: {err}")))
}

/// Formats agent-helpful stderr diagnostics for `runleash run` (section 3.3.9).
///
/// Emits nothing for an ordinary clean workload finish with no lingering processes,
/// no `--keep-tmp` path, and no warnings. Whenever `runleash` caused the exit, prints
/// clear, actionable diagnostics distinguishing resource limits from test failures.
#[must_use]
pub fn format_run_human_diagnostics(receipt: &RunReceipt, receipt_path: Option<&Path>) -> String {
    let mut out = String::new();
    let elapsed = format_duration(Duration::from_millis(receipt.elapsed_ms));
    let mut show_receipt_path = false;

    match (receipt.outcome, receipt.reason) {
        (RunOutcome::Limit, Some(RunReason::MemoryCap)) => {
            show_receipt_path = true;
            let peak_str = receipt
                .memory
                .as_ref()
                .and_then(|m| m.peak_enforced_bytes)
                .map_or_else(|| "unknown".to_owned(), format_size);
            let cap_str = format_size(receipt.limits.memory_bytes);
            let _ = writeln!(
                out,
                "runleash: stopped: MEMORY_CAP. The process tree reached {peak_str} (cap {cap_str}) after {elapsed}."
            );
            let _ = writeln!(
                out,
                "runleash: this is a resource limit, not a test failure. Lower the worker count or run fewer tests, then retry."
            );
        }
        (RunOutcome::Limit, Some(RunReason::Timeout)) => {
            show_receipt_path = true;
            let limit_str = receipt.limits.timeout_ms.map_or_else(
                || "none".to_owned(),
                |ms| format_duration(Duration::from_millis(ms)),
            );
            let _ = writeln!(
                out,
                "runleash: stopped: TIMEOUT. Exceeded timeout {limit_str} after {elapsed}."
            );
            let _ = writeln!(
                out,
                "runleash: this is a resource limit, not a test failure. Split the work or raise --timeout, then retry."
            );
        }
        (RunOutcome::Limit, Some(RunReason::DiskFloor)) => {
            show_receipt_path = true;
            let floor_str = format_size(receipt.limits.disk_floor_bytes);
            let _ = writeln!(
                out,
                "runleash: stopped: DISK_FLOOR. Free disk space fell below {floor_str} after {elapsed}."
            );
            let _ = writeln!(
                out,
                "runleash: this is a resource limit, not a test failure. Free disk space, then retry."
            );
        }
        (RunOutcome::Limit, Some(RunReason::LogCap)) => {
            show_receipt_path = true;
            let cap_str = format_size(receipt.limits.log_cap_bytes);
            let _ = writeln!(
                out,
                "runleash: stopped: LOG_CAP. Output log reached {cap_str} with on_log_cap=kill after {elapsed}."
            );
            let _ = writeln!(
                out,
                "runleash: this is a resource limit, not a test failure. Reduce output or use --on-log-cap truncate, then retry."
            );
        }
        (RunOutcome::InternalError, Some(RunReason::MemoryProbe)) => {
            show_receipt_path = true;
            let _ = writeln!(
                out,
                "runleash: stopped: MEMORY_PROBE. Memory probing failed on a live process after {elapsed}."
            );
            let _ = writeln!(
                out,
                "runleash: this is a governance error, not a test failure. Inspect the receipt for details."
            );
        }
        (RunOutcome::InternalError, Some(RunReason::ReapIncomplete)) => {
            show_receipt_path = true;
            let count = receipt.reap.as_ref().map_or(0, |r| r.survivors.len());
            let _ = writeln!(
                out,
                "runleash: stopped: REAP_INCOMPLETE. {count} descendant process(es) survived SIGKILL."
            );
        }
        (RunOutcome::Cancelled, Some(RunReason::Cancelled)) => {
            show_receipt_path = true;
            let _ = writeln!(out, "runleash: cancelled: CANCELLED after {elapsed}.");
        }
        (RunOutcome::NotStarted, Some(RunReason::QueueTimeout)) => {
            let waited = format_duration(Duration::from_millis(receipt.queue_ms));
            let _ = writeln!(
                out,
                "runleash: not started: QUEUE_TIMEOUT after waiting {waited}. Retry later."
            );
        }
        (RunOutcome::NotStarted, Some(RunReason::CapacityHold)) => {
            let waited = format_duration(Duration::from_millis(receipt.queue_ms));
            let _ = writeln!(
                out,
                "runleash: not started: CAPACITY_HOLD after waiting {waited}. Retry later."
            );
        }
        (RunOutcome::NotStarted, Some(RunReason::Cancelled)) => {
            let _ = writeln!(out, "runleash: not started: CANCELLED while queued.");
        }
        (RunOutcome::NotStarted, Some(RunReason::DiskFloor)) => {
            let floor_str = format_size(receipt.limits.disk_floor_bytes);
            let _ = writeln!(
                out,
                "runleash: not started: DISK_FLOOR (minimum free space {floor_str}). Free disk space, then retry."
            );
        }
        (RunOutcome::NotStarted, Some(RunReason::SpawnFailed | RunReason::Internal))
        | (RunOutcome::InternalError, Some(_)) => {
            show_receipt_path = true;
        }
        _ => {}
    }

    if let Some(reap) = &receipt.reap {
        if !reap.lingering.is_empty() {
            show_receipt_path = true;
            let _ = writeln!(
                out,
                "runleash: reaped {} lingering descendant process(es) after workload exited.",
                reap.lingering.len()
            );
        }
        if let Some(ref tmp_path) = reap.tmp_path {
            let _ = writeln!(out, "runleash: kept temp directory: {tmp_path}");
        }
    }

    if !receipt.warnings.is_empty() {
        show_receipt_path = true;
        let list: Vec<&str> = receipt.warnings.iter().map(|w| w.as_str()).collect();
        let _ = writeln!(out, "runleash: warnings: {}", list.join(", "));
    }

    if show_receipt_path {
        if let Some(path) = receipt_path {
            let _ = writeln!(out, "runleash: receipt: {}", path.display());
        }
    }

    out
}
