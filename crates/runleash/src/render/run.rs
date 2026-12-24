//! Output renderer for `runleash run` (implemented in Milestone 7).

use runleash_core::schema::run::RunReceipt;

/// Formats a `RunReceipt` for human stderr diagnostics.
#[must_use]
pub fn format_run_summary(receipt: &RunReceipt) -> String {
    format!("runleash: {} ({})", receipt.label, receipt.outcome)
}
