//! Output renderer for `runleash check` (implemented in Milestone 2).

use runleash_core::schema::check::CheckReport;

/// Formats a `CheckReport` for human output.
#[must_use]
pub fn format_check_human(report: &CheckReport) -> String {
    format!("{}", report.verdict)
}
