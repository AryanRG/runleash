//! Human and JSON output renderers for `runleash status` (sections 3.6 and 5.9).

use std::fmt::Write as _;

use runleash_core::schema::check::MemoryScopeDoc;
use runleash_core::schema::status::StatusReportDoc;
use runleash_core::traits::PressureLevel;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const TIB: u64 = 1024 * GIB;

/// Formats a `StatusReportDoc` for human output (sections 3.6 and 5.9).
///
/// Escapes terminal control characters in all untrusted fields (run IDs, labels,
/// paths, phases, survivor process names, and degraded tags).
#[must_use]
pub fn format_status_human(report: &StatusReportDoc) -> String {
    let mut out = String::new();
    let sys = &report.system;

    let pressure = match sys.pressure {
        Some(PressureLevel::Normal) => "normal",
        Some(PressureLevel::Warning) => "warning",
        Some(PressureLevel::Critical) => "critical",
        None => "unknown",
    };
    let swap = match sys.swap_used_bytes {
        Some(bytes) => format_human_bytes(bytes),
        None => "unknown".to_owned(),
    };
    let disk = match sys.disk_free_bytes {
        Some(bytes) => format!("{} free", format_human_bytes(bytes)),
        None => "unknown".to_owned(),
    };

    let _ = write!(
        out,
        "System   pressure {pressure}   swap {swap}   disk {disk}   agents {}/{}",
        sys.agents.active, sys.agents.max,
    );
    if sys.memory_scope == MemoryScopeDoc::Cgroup {
        out.push_str("   scope cgroup");
    }
    out.push('\n');

    if !report.degraded.is_empty() {
        let escaped: Vec<String> = report
            .degraded
            .iter()
            .map(|d| escape_terminal_control(d))
            .collect();
        let _ = writeln!(out, "Degraded {}", escaped.join(", "));
    }

    let _ = writeln!(
        out,
        "\nACTIVE ({} of {} slots)",
        sys.slots.active, sys.slots.total
    );
    if report.active.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for run in &report.active {
            let short_id = short_run_id(&run.run_id);
            let label = escape_terminal_control(&run.label);
            let cwd = escape_terminal_control(&run.cwd);
            let elapsed = format_human_ms(run.elapsed_ms);
            let time_col = match run.timeout_ms {
                Some(t) => format!("{elapsed} of {}", format_human_ms(t)),
                None => elapsed,
            };
            let mem_now = run
                .memory_now_bytes
                .map_or_else(|| "-".to_owned(), format_human_bytes);
            let mem_cap = format_human_bytes(run.memory_cap_bytes);
            let _ = writeln!(
                out,
                "  slot {}  {short_id}  {label:<16}  {time_col:<14}  {mem_now} of {mem_cap}  {cwd}",
                run.slot
            );
        }
    }

    if !report.waiting.is_empty() {
        let _ = writeln!(out, "\nWAITING ({})", report.waiting.len());
        for waiter in &report.waiting {
            let short_id = short_run_id(&waiter.run_id);
            let label = escape_terminal_control(&waiter.label);
            let cwd = escape_terminal_control(&waiter.cwd);
            let waited = format_human_ms(waiter.waited_ms);
            let _ = writeln!(
                out,
                "  {:<6}  {short_id}  {label:<16}  {waited:<14}  {cwd}",
                waiter.position
            );
        }
    }

    if !report.orphaned.is_empty() {
        let _ = writeln!(out, "\nORPHANED ({})", report.orphaned.len());
        for orphan in &report.orphaned {
            let short_id = short_run_id(&orphan.run_id);
            let label = escape_terminal_control(&orphan.label);
            let phase = escape_terminal_control(&orphan.phase);
            let survivors = if orphan.survivors.is_empty() {
                "none".to_owned()
            } else {
                orphan
                    .survivors
                    .iter()
                    .map(|s| {
                        let name = escape_terminal_control(&s.name);
                        match &s.status {
                            Some(st) => {
                                format!("{} ({name}, {})", s.pid, escape_terminal_control(st))
                            }
                            None => format!("{} ({name})", s.pid),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let _ = writeln!(
                out,
                "  {short_id}  {label:<16}  {phase:<10}  survivors: {survivors}"
            );
        }
    }

    out.push_str("\nRECENT\n");
    if report.recent.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for recent in &report.recent {
            let short_id = short_run_id(&recent.run_id);
            let label = escape_terminal_control(&recent.label);
            let status_col = if recent.receipt_missing {
                "RECEIPT_MISSING"
            } else if let Some(reason) = recent.reason {
                reason.as_str()
            } else if let Some(outcome) = recent.outcome {
                outcome.as_str()
            } else {
                "unknown"
            };
            let elapsed = recent
                .elapsed_ms
                .map_or_else(|| "-".to_owned(), format_human_ms);
            let peak = recent.peak_memory_bytes.map_or_else(
                || "peak -".to_owned(),
                |b| format!("peak {}", format_human_bytes(b)),
            );
            let _ = writeln!(
                out,
                "  {short_id}  {label:<16}  {status_col:<15}  {elapsed:<8}  {peak}"
            );
        }
    }

    out
}

/// Formats a `StatusReportDoc` as pretty-printed `runleash.status/v1` JSON.
pub fn format_status_json(report: &StatusReportDoc) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Escapes ASCII and C1 terminal control characters so untrusted labels, paths, and
/// process names cannot inject terminal escape sequences (section 5.9).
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

fn short_run_id(run_id: &str) -> String {
    let escaped = escape_terminal_control(run_id);
    escaped.chars().take(8).collect()
}

fn format_human_bytes(bytes: u64) -> String {
    if bytes == 0 {
        "0 B".to_owned()
    } else if bytes >= TIB {
        format!("{:.1} TiB", bytes as f64 / TIB as f64)
    } else if bytes >= 10 * GIB {
        format!("{} GiB", (bytes.saturating_add(GIB / 2)) / GIB)
    } else if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= 10 * MIB {
        format!("{} MiB", (bytes.saturating_add(MIB / 2)) / MIB)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{} KiB", (bytes.saturating_add(KIB / 2)) / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_human_ms(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    let total_secs = ms / 1_000;
    let hours = total_secs / 3_600;
    let mins = (total_secs % 3_600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours}h{mins:02}m")
    } else if mins > 0 {
        if secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{secs:02}s")
        }
    } else {
        format!("{secs}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::reason::{RunOutcome, RunReason};
    use runleash_core::schema::STATUS_SCHEMA_V1;
    use runleash_core::schema::check::{AgentReadingsDoc, SlotReadingsDoc, SystemReadingsDoc};
    use runleash_core::schema::run::ReapProcessEntry;
    use runleash_core::schema::status::{
        ActiveRunDoc, OrphanedRunDoc, RecentRunDoc, WaitingRunDoc,
    };

    fn validate_against_status_schema(value: &serde_json::Value) {
        let schema_json: serde_json::Value =
            serde_json::from_str(include_str!("../../../../schemas/status.v1.json"))
                .expect("status schema must be valid JSON");
        let validator = jsonschema::validator_for(&schema_json)
            .expect("status schema must compile as valid JSON Schema");
        let errors: Vec<String> = validator
            .iter_errors(value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "status report failed schema validation: {errors:?}"
        );
    }

    fn sample_report() -> StatusReportDoc {
        StatusReportDoc {
            schema: STATUS_SCHEMA_V1.to_owned(),
            system: SystemReadingsDoc {
                pressure: Some(PressureLevel::Normal),
                psi_some_avg10: Some(0.1),
                psi_full_avg10: Some(0.0),
                memory_scope: MemoryScopeDoc::Host,
                memory_total_bytes: Some(16 * GIB),
                memory_available_bytes: Some(10 * GIB),
                swap_used_bytes: Some(3 * GIB),
                swap_limit_bytes: Some(8 * GIB),
                disk_free_bytes: Some(129 * GIB),
                slots: SlotReadingsDoc {
                    active: 1,
                    total: 2,
                    waiting: 1,
                },
                agents: AgentReadingsDoc { active: 4, max: 8 },
            },
            active: vec![ActiveRunDoc {
                slot: 0,
                run_id: "01JFW3N0V6Y2M7Q4K8T5B9C1DE".to_owned(),
                label: "cargo test".to_owned(),
                cwd: "/code/parser-fix-a".to_owned(),
                cwd_b64: None,
                elapsed_ms: 130_000,
                timeout_ms: Some(1_800_000),
                memory_now_bytes: Some(3_006_477_107),
                memory_cap_bytes: 4 * GIB,
            }],
            waiting: vec![WaitingRunDoc {
                position: 1,
                ticket: 42,
                run_id: "01JFW3Q7V6Y2M7Q4K8T5B9C1DE".to_owned(),
                label: "npm run build".to_owned(),
                cwd: "/code/site-redesign".to_owned(),
                cwd_b64: None,
                waited_ms: 41_000,
            }],
            recent: vec![
                RecentRunDoc {
                    run_id: "01JFW2ZKV6Y2M7Q4K8T5B9C1DE".to_owned(),
                    label: "pytest".to_owned(),
                    outcome: Some(RunOutcome::Success),
                    reason: None,
                    receipt_missing: false,
                    elapsed_ms: Some(62_000),
                    peak_memory_bytes: Some(966_367_641),
                    finished_at: Some("2026-01-15T10:00:00Z".to_owned()),
                },
                RecentRunDoc {
                    run_id: "01JFW2XAV6Y2M7Q4K8T5B9C1DE".to_owned(),
                    label: "cargo test".to_owned(),
                    outcome: Some(RunOutcome::Limit),
                    reason: Some(RunReason::MemoryCap),
                    receipt_missing: false,
                    elapsed_ms: Some(92_000),
                    peak_memory_bytes: Some(5_476_083_302),
                    finished_at: Some("2026-01-15T09:55:00Z".to_owned()),
                },
                RecentRunDoc {
                    run_id: "01JFW200V6Y2M7Q4K8T5B9C1DE".to_owned(),
                    label: "diskfull".to_owned(),
                    outcome: None,
                    reason: None,
                    receipt_missing: true,
                    elapsed_ms: None,
                    peak_memory_bytes: None,
                    finished_at: Some("2026-01-15T09:50:00Z".to_owned()),
                },
            ],
            orphaned: vec![OrphanedRunDoc {
                run_id: "01ORPHANV6Y2M7Q4K8T5B9C1DE".to_owned(),
                label: "bad\x1b[31mjob".to_owned(),
                phase: "running".to_owned(),
                survivors: vec![
                    ReapProcessEntry {
                        pid: 4242,
                        name: "sleep".to_owned(),
                        status: None,
                    },
                    ReapProcessEntry {
                        pid: 4243,
                        name: "sh\x1b[0m".to_owned(),
                        status: Some("unverified".to_owned()),
                    },
                ],
            }],
            degraded: Vec::new(),
        }
    }

    #[test]
    fn status_json_validates_strictly_against_schema() {
        let report = sample_report();
        let json_str = format_status_json(&report).expect("serialize status JSON");
        let value: serde_json::Value =
            serde_json::from_str(&json_str).expect("parse rendered JSON");
        validate_against_status_schema(&value);
        let round_trip: StatusReportDoc =
            serde_json::from_str(&json_str).expect("deserialize status JSON");
        assert_eq!(round_trip, report);
    }

    #[test]
    fn status_human_renders_all_sections_and_escapes_terminal_control_chars() {
        let report = sample_report();
        let rendered = format_status_human(&report);

        assert!(rendered.contains("System   pressure normal"));
        assert!(rendered.contains("ACTIVE (1 of 2 slots)"));
        assert!(rendered.contains("01JFW3N0"));
        assert!(rendered.contains("WAITING (1)"));
        assert!(rendered.contains("01JFW3Q7"));
        assert!(rendered.contains("ORPHANED (1)"));
        assert!(rendered.contains("4242 (sleep)"));
        assert!(rendered.contains("unverified"));
        assert!(rendered.contains("RECENT"));
        assert!(rendered.contains("MEMORY_CAP"));
        assert!(rendered.contains("RECEIPT_MISSING"));

        // Raw ESC byte must NEVER appear in rendered output (section 5.9).
        assert!(
            !rendered.contains('\x1b'),
            "raw ESC leaked into status human output:\n{rendered}"
        );
        assert!(rendered.contains("bad\\x1b[31mjob"));
        assert!(rendered.contains("sh\\x1b[0m"));
    }
}
