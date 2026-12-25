//! Output renderer for `runleash prune` (sections 3.5.9 and 5.9).

use core::fmt::Write as _;

use runleash_core::reason::{ArtifactKind, PruneApplyResult, PruneDecision};
use runleash_core::schema::prune::{PruneItemDoc, PruneModeDoc, PruneReport};

const KIB: f64 = 1024.0;
const MIB: f64 = 1024.0 * KIB;
const GIB: f64 = 1024.0 * MIB;
const TIB: f64 = 1024.0 * GIB;

/// Formats a `PruneReport` for human output (summary mode).
#[must_use]
pub fn format_prune_human(report: &PruneReport) -> String {
    format_prune_human_with_options(report, false)
}

/// Formats a `PruneReport` for human output, optionally showing every refusal reason
/// for every kept or refused item (`explain = true`).
#[must_use]
pub fn format_prune_human_with_options(report: &PruneReport, explain: bool) -> String {
    let mut out = String::new();

    for warning in &report.warnings {
        let _ = writeln!(out, "warning: {}", escape_terminal_control(warning));
    }
    if !report.warnings.is_empty() && !report.items.is_empty() {
        out.push('\n');
    }

    let max_path_len = report
        .items
        .iter()
        .map(|item| escape_terminal_control(&item.path).len())
        .max()
        .unwrap_or(0)
        .min(60);

    for item in &report.items {
        format_item_line(&mut out, item, max_path_len, explain);
    }

    if !report.items.is_empty() {
        out.push('\n');
    }

    let remove_size = format_human_bytes(report.totals.remove_allocated_bytes);
    match report.mode {
        PruneModeDoc::DryRun => {
            let _ = writeln!(
                out,
                "Dry run. {remove_size} in {} {} could be removed. {} {} kept.",
                report.totals.remove_count,
                plural(report.totals.remove_count, "item", "items"),
                report.totals.keep_count,
                plural(report.totals.keep_count, "item", "items"),
            );
        }
        PruneModeDoc::Apply => {
            let mut removed = 0usize;
            let mut refused = 0usize;
            let mut restored = 0usize;
            let mut failed = 0usize;
            let mut kept = 0usize;
            for item in &report.items {
                match item.result {
                    Some(PruneApplyResult::Removed) => removed += 1,
                    Some(PruneApplyResult::Refused) => refused += 1,
                    Some(PruneApplyResult::Restored) => restored += 1,
                    Some(PruneApplyResult::Failed) => failed += 1,
                    None => kept += 1,
                }
            }
            let mut summary_parts = vec![format!("{removed} removed")];
            if refused > 0 {
                summary_parts.push(format!("{refused} refused"));
            }
            if restored > 0 {
                summary_parts.push(format!("{restored} restored"));
            }
            if failed > 0 {
                summary_parts.push(format!("{failed} failed"));
            }
            summary_parts.push(format!("{kept} kept"));
            let _ = writeln!(out, "Apply finished. {}.", summary_parts.join(", "));
            if let Some(freed) = report.totals.measured_freed_bytes {
                let _ = writeln!(
                    out,
                    "Measured free space change: {}.",
                    format_signed_bytes(freed)
                );
            }
        }
    }

    for limitation in &report.limitations {
        let _ = writeln!(out, "{}", escape_terminal_control(limitation));
    }

    if report.mode == PruneModeDoc::DryRun && report.totals.remove_count > 0 {
        out.push_str("Run again with --apply to delete.\n");
    }

    out
}

/// Formats an interactive confirmation prompt for `prune --apply` on a TTY
/// (sections 3.5.1 and 3.5.8).
#[must_use]
pub fn format_confirm_prompt(report: &PruneReport, has_worktrees: bool) -> String {
    let mut out = String::new();
    let remove_items: Vec<&PruneItemDoc> = report
        .items
        .iter()
        .filter(|i| i.decision == PruneDecision::Remove)
        .collect();
    let total_size = format_human_bytes(report.totals.remove_allocated_bytes);
    let _ = writeln!(
        out,
        "About to remove {} {} ({total_size}):",
        remove_items.len(),
        plural(remove_items.len(), "item", "items")
    );
    for item in &remove_items {
        let size = format_human_bytes(item.allocated_bytes);
        let kind = item.kind.as_str();
        let safe_path = escape_terminal_control(&item.path);
        let _ = writeln!(out, "  REMOVE {size:>9}  {kind:<12}  {safe_path}");
    }
    let any_wt = has_worktrees
        || remove_items
            .iter()
            .any(|i| i.kind == ArtifactKind::Worktree);
    if any_wt {
        let _ = writeln!(
            out,
            "Note: removing a worktree deletes its regenerable artifacts before final Git checks; if the worktree changes during apply, it is kept while artifacts may already be gone."
        );
    }
    out.push_str("Proceed with deletion? [y/N] ");
    out
}

/// Formats a `PruneReport` as pretty JSON (`runleash.prune/v1`).
pub fn format_prune_json(report: &PruneReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

fn format_item_line(out: &mut String, item: &PruneItemDoc, path_width: usize, explain: bool) {
    let label = match item.result {
        Some(PruneApplyResult::Removed) => "REMOVED",
        Some(PruneApplyResult::Refused) => "REFUSED",
        Some(PruneApplyResult::Restored) => "RESTORED",
        Some(PruneApplyResult::Failed) => "FAILED",
        None => item.decision.as_str(),
    };
    let size = format_human_bytes(item.allocated_bytes);
    let kind = item.kind.as_str();
    let safe_path = escape_terminal_control(&item.path);

    let show_reasons = item.decision == PruneDecision::Keep
        || matches!(
            item.result,
            Some(PruneApplyResult::Refused | PruneApplyResult::Restored | PruneApplyResult::Failed)
        );

    let detail = if !show_reasons {
        let mut parts = Vec::new();
        if let Some(ts) = &item.last_activity {
            parts.push(format!("last {}", escape_terminal_control(ts)));
        }
        if item.directories.len() > 1 {
            parts.push(format!("{} dirs", item.directories.len()));
        }
        if let Some(repo) = &item.repository {
            if item.kind == ArtifactKind::Worktree {
                parts.push("clean, pushed".to_owned());
                if let Some(branch) = &repo.branch {
                    parts.push(format!("branch {}", escape_terminal_control(branch)));
                }
                if !repo.rescue_refs.is_empty() {
                    let safe_refs: Vec<String> = repo
                        .rescue_refs
                        .iter()
                        .map(|r| escape_terminal_control(r))
                        .collect();
                    parts.push(format!("rescue refs: {}", safe_refs.join(", ")));
                }
            }
        }
        parts.join(", ")
    } else if explain {
        String::new()
    } else if let Some(first) = item.reasons.first() {
        let first_msg = escape_terminal_control(&first.message);
        if item.reasons.len() > 1 {
            format!(
                "{} ({first_msg}) (+{} more; use --explain)",
                first.code,
                item.reasons.len() - 1
            )
        } else {
            format!("{} ({first_msg})", first.code)
        }
    } else {
        label.to_owned()
    };

    if detail.is_empty() {
        let _ = writeln!(out, "  {label:<8} {size:>9}  {kind:<12}  {safe_path}");
    } else {
        let _ = writeln!(
            out,
            "  {label:<8} {size:>9}  {kind:<12}  {safe_path:<path_width$}  {detail}"
        );
    }

    if explain && show_reasons {
        for reason in &item.reasons {
            let _ = writeln!(
                out,
                "      {}: {}",
                reason.code,
                escape_terminal_control(&reason.message)
            );
        }
    }
}

/// Escapes ASCII and C1 terminal control characters so untrusted filenames and Git
/// metadata cannot inject terminal escape sequences (section 5.9).
#[must_use]
pub fn escape_terminal_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch == '\n' {
            out.push_str("\\n");
        } else if ch == '\r' {
            out.push_str("\\r");
        } else if ch == '\t' {
            out.push_str("\\t");
        } else if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            let _ = write!(out, "\\x{code:02x}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats bytes into a human-friendly binary unit string (`1.1 GiB`, `64.0 MiB`, `512 B`).
#[must_use]
pub fn format_human_bytes(bytes: u64) -> String {
    let f = bytes as f64;
    if f >= TIB {
        format!("{:.1} TiB", f / TIB)
    } else if f >= GIB {
        format!("{:.1} GiB", f / GIB)
    } else if f >= MIB {
        format!("{:.1} MiB", f / MIB)
    } else if f >= KIB {
        format!("{:.1} KiB", f / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_signed_bytes(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_owned();
    }
    let abs = delta.unsigned_abs();
    let mag = format_human_bytes(abs);
    if delta > 0 {
        format!("+{mag}")
    } else {
        format!("-{mag}")
    }
}

fn plural<'a>(count: usize, singular: &'a str, plural_form: &'a str) -> &'a str {
    if count == 1 { singular } else { plural_form }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::reason::PruneReason;
    use runleash_core::schema::PRUNE_SCHEMA_V1;
    use runleash_core::schema::prune::{PruneReasonEntry, PruneRepoDoc, PruneTotalsDoc};

    #[test]
    fn escapes_terminal_control_sequences() {
        assert_eq!(
            escape_terminal_control("hello\x1b[31mred\x1b[0m\nline2"),
            "hello\\x1b[31mred\\x1b[0m\\nline2"
        );
    }

    #[test]
    fn explain_lists_every_reason_for_kept_items() {
        let report = PruneReport {
            schema: PRUNE_SCHEMA_V1.to_owned(),
            mode: PruneModeDoc::DryRun,
            roots: vec!["/code".to_owned()],
            items: vec![PruneItemDoc {
                id: "item-1".to_owned(),
                path: "/code/app/.venv".to_owned(),
                path_b64: None,
                kind: ArtifactKind::Venv,
                decision: PruneDecision::Keep,
                reasons: vec![
                    PruneReasonEntry {
                        code: PruneReason::Recent,
                        message: "last activity was 1h ago".to_owned(),
                    },
                    PruneReasonEntry {
                        code: PruneReason::Kept,
                        message: "protected by keep rule".to_owned(),
                    },
                ],
                allocated_bytes: 2 * 1024 * 1024,
                last_activity: None,
                directories: Vec::new(),
                repository: None,
                rebuild: None,
                result: None,
            }],
            totals: PruneTotalsDoc {
                candidate_count: 1,
                remove_count: 0,
                keep_count: 1,
                remove_allocated_bytes: 0,
                keep_allocated_bytes: 2 * 1024 * 1024,
                measured_freed_bytes: None,
            },
            limitations: vec!["Consumers outside the scanned roots cannot be detected.".to_owned()],
            warnings: Vec::new(),
        };

        let summary = format_prune_human_with_options(&report, false);
        assert!(summary.contains("RECENT"));
        assert!(summary.contains("+1 more"));

        let explained = format_prune_human_with_options(&report, true);
        assert!(explained.contains("RECENT: last activity was 1h ago"));
        assert!(explained.contains("KEPT: protected by keep rule"));
    }

    #[test]
    fn apply_report_shows_results_rescue_refs_and_freed_bytes() {
        let report = PruneReport {
            schema: PRUNE_SCHEMA_V1.to_owned(),
            mode: PruneModeDoc::Apply,
            roots: vec!["/code".to_owned()],
            items: vec![PruneItemDoc {
                id: "wt-1".to_owned(),
                path: "/code/wt-a".to_owned(),
                path_b64: None,
                kind: ArtifactKind::Worktree,
                decision: PruneDecision::Remove,
                reasons: Vec::new(),
                allocated_bytes: 4 * 1024 * 1024,
                last_activity: None,
                directories: Vec::new(),
                repository: Some(PruneRepoDoc {
                    root: "/code/wt-a".to_owned(),
                    root_b64: None,
                    branch: Some("feat-a".to_owned()),
                    head: Some("0123456789abcdef0123456789abcdef01234567".to_owned()),
                    rescue_refs: vec!["refs/runleash/rescue/apply-1/wt-1-0".to_owned()],
                }),
                rebuild: None,
                result: Some(PruneApplyResult::Removed),
            }],
            totals: PruneTotalsDoc {
                candidate_count: 1,
                remove_count: 1,
                keep_count: 0,
                remove_allocated_bytes: 4 * 1024 * 1024,
                keep_allocated_bytes: 0,
                measured_freed_bytes: Some(4 * 1024 * 1024),
            },
            limitations: Vec::new(),
            warnings: Vec::new(),
        };

        let rendered = format_prune_human(&report);
        assert!(rendered.contains("REMOVED"));
        assert!(rendered.contains("refs/runleash/rescue/apply-1/wt-1-0"));
        assert!(rendered.contains("Measured free space change: +4.0 MiB."));

        let prompt = format_confirm_prompt(&report, true);
        assert!(prompt.contains("About to remove 1 item"));
        assert!(prompt.contains("regenerable artifacts before final Git checks"));
    }
}
