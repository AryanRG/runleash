//! Output renderer for `runleash status` (implemented in Milestone 8).

use runleash_core::schema::status::StatusReportDoc;

/// Formats a `StatusReportDoc` for human output.
#[must_use]
pub fn format_status_human(report: &StatusReportDoc) -> String {
    format!(
        "ACTIVE ({} of {} slots)",
        report.system.slots.active, report.system.slots.total
    )
}
