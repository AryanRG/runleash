//! Output renderer for `runleash prune` (implemented in Milestone 9).

use runleash_core::schema::prune::PruneReport;

/// Formats a `PruneReport` for human output.
#[must_use]
pub fn format_prune_human(report: &PruneReport) -> String {
    format!("{} items scanned", report.totals.candidate_count)
}
