//! Human and JSON output renderers for `runleash check` (section 3.4).

use std::fmt::Write as _;

use runleash_core::schema::check::{CheckReport, MemoryScopeDoc};
use runleash_core::traits::PressureLevel;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// Formats a `CheckReport` for human output (section 3.4).
#[must_use]
pub fn format_check_human(report: &CheckReport) -> String {
    let readings = &report.readings;
    let pressure = match readings.pressure {
        Some(PressureLevel::Normal) => "normal",
        Some(PressureLevel::Warning) => "warning",
        Some(PressureLevel::Critical) => "critical",
        None => "unknown",
    };
    let pressure_field = format!("pressure={pressure}");
    let swap = match readings.swap_used_bytes {
        Some(bytes) => format_compact_bytes(bytes),
        None => "unknown".to_owned(),
    };
    let disk = match readings.disk_free_bytes {
        Some(bytes) => format!("disk={} free", format_compact_bytes(bytes)),
        None => "disk=unknown".to_owned(),
    };

    let mut out = String::new();
    let _ = write!(
        out,
        "{:<5} {pressure_field:<16} swap={swap}  {disk}  slots={}/{}  waiting={}  agents={}/{}",
        report.verdict.as_str(),
        readings.slots.active,
        readings.slots.total,
        readings.slots.waiting,
        readings.agents.active,
        readings.agents.max,
    );
    if readings.memory_scope == MemoryScopeDoc::Cgroup {
        out.push_str("  scope=cgroup");
    }
    out.push('\n');

    for reason in &report.reasons {
        let _ = writeln!(out, "      {}: {}", reason.code.as_str(), reason.message);
    }
    if !report.degraded.is_empty() {
        let _ = writeln!(out, "      degraded: {}", report.degraded.join(", "));
    }

    out
}

/// Formats a `CheckReport` as pretty-printed `runleash.check/v1` JSON.
pub fn format_check_json(report: &CheckReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

fn format_compact_bytes(bytes: u64) -> String {
    if bytes == 0 {
        "0B".to_owned()
    } else if bytes >= 10 * GIB {
        format!("{}GiB", (bytes.saturating_add(GIB / 2)) / GIB)
    } else if bytes >= GIB {
        format!("{:.1}GiB", bytes as f64 / GIB as f64)
    } else if bytes >= 10 * MIB {
        format!("{}MiB", (bytes.saturating_add(MIB / 2)) / MIB)
    } else if bytes >= MIB {
        format!("{:.1}MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{}KiB", (bytes.saturating_add(KIB / 2)) / KIB)
    } else {
        format!("{bytes}B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::reason::{CheckReason, CheckVerdict};
    use runleash_core::schema::CHECK_SCHEMA_V1;
    use runleash_core::schema::check::{
        AgentReadingsDoc, CheckReasonEntry, CheckTargetDoc, SlotReadingsDoc, SystemReadingsDoc,
    };

    fn validate_against_check_schema(value: &serde_json::Value) {
        let schema_json: serde_json::Value =
            serde_json::from_str(include_str!("../../../../schemas/check.v1.json"))
                .expect("check schema must be valid JSON");
        let validator = jsonschema::validator_for(&schema_json)
            .expect("check schema must compile as valid JSON Schema");
        let errors: Vec<String> = validator
            .iter_errors(value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "check report failed schema validation: {errors:?}"
        );
    }

    #[test]
    fn human_formats_go_matching_section_3_4() {
        let report = CheckReport {
            schema: CHECK_SCHEMA_V1.to_owned(),
            verdict: CheckVerdict::Go,
            target: CheckTargetDoc::Agent,
            reasons: Vec::new(),
            readings: SystemReadingsDoc {
                pressure: Some(PressureLevel::Normal),
                psi_some_avg10: Some(0.5),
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
                    waiting: 0,
                },
                agents: AgentReadingsDoc { active: 4, max: 8 },
            },
            degraded: Vec::new(),
        };

        assert_eq!(
            format_check_human(&report),
            "GO    pressure=normal  swap=3.0GiB  disk=129GiB free  slots=1/2  waiting=0  agents=4/8\n"
        );
    }

    #[test]
    fn human_formats_hold_with_warning_pressure_and_reason() {
        let report = CheckReport {
            schema: CHECK_SCHEMA_V1.to_owned(),
            verdict: CheckVerdict::Hold,
            target: CheckTargetDoc::Agent,
            reasons: vec![CheckReasonEntry {
                code: CheckReason::MemoryPressure,
                message: "pressure is at warning and swap use is 9.1 GiB (limit 8.0 GiB)"
                    .to_owned(),
            }],
            readings: SystemReadingsDoc {
                pressure: Some(PressureLevel::Warning),
                psi_some_avg10: None,
                psi_full_avg10: None,
                memory_scope: MemoryScopeDoc::Host,
                memory_total_bytes: Some(16 * GIB),
                memory_available_bytes: None,
                swap_used_bytes: Some(9_771_050_598),
                swap_limit_bytes: Some(8 * GIB),
                disk_free_bytes: Some(41 * GIB),
                slots: SlotReadingsDoc {
                    active: 2,
                    total: 2,
                    waiting: 3,
                },
                agents: AgentReadingsDoc { active: 6, max: 8 },
            },
            degraded: Vec::new(),
        };

        assert_eq!(
            format_check_human(&report),
            concat!(
                "HOLD  pressure=warning swap=9.1GiB  disk=41GiB free  slots=2/2  waiting=3  agents=6/8\n",
                "      MEMORY_PRESSURE: pressure is at warning and swap use is 9.1 GiB (limit 8.0 GiB)\n",
            )
        );
    }

    #[test]
    fn human_formats_hold_with_reasons_degraded_unknowns_and_cgroup_scope() {
        let report = CheckReport {
            schema: CHECK_SCHEMA_V1.to_owned(),
            verdict: CheckVerdict::Hold,
            target: CheckTargetDoc::Run,
            reasons: vec![
                CheckReasonEntry {
                    code: CheckReason::SensorUnavailable,
                    message: "no pressure or memory reading for cgroup".to_owned(),
                },
                CheckReasonEntry {
                    code: CheckReason::NoFreeSlot,
                    message: "all 2 slots are busy".to_owned(),
                },
            ],
            readings: SystemReadingsDoc {
                pressure: None,
                psi_some_avg10: None,
                psi_full_avg10: None,
                memory_scope: MemoryScopeDoc::Cgroup,
                memory_total_bytes: Some(8 * GIB),
                memory_available_bytes: None,
                swap_used_bytes: None,
                swap_limit_bytes: None,
                disk_free_bytes: None,
                slots: SlotReadingsDoc {
                    active: 2,
                    total: 2,
                    waiting: 1,
                },
                agents: AgentReadingsDoc { active: 3, max: 4 },
            },
            degraded: vec!["psi_missing".to_owned(), "swap_unreadable".to_owned()],
        };

        assert_eq!(
            format_check_human(&report),
            concat!(
                "HOLD  pressure=unknown swap=unknown  disk=unknown  slots=2/2  waiting=1  agents=3/4  scope=cgroup\n",
                "      SENSOR_UNAVAILABLE: no pressure or memory reading for cgroup\n",
                "      NO_FREE_SLOT: all 2 slots are busy\n",
                "      degraded: psi_missing, swap_unreadable\n",
            )
        );
    }

    #[test]
    fn human_formats_critical_pressure_with_single_separator_space() {
        let report = CheckReport {
            schema: CHECK_SCHEMA_V1.to_owned(),
            verdict: CheckVerdict::Hold,
            target: CheckTargetDoc::Agent,
            reasons: vec![CheckReasonEntry {
                code: CheckReason::MemoryPressure,
                message: "pressure is critical".to_owned(),
            }],
            readings: SystemReadingsDoc {
                pressure: Some(PressureLevel::Critical),
                psi_some_avg10: Some(25.0),
                psi_full_avg10: Some(12.5),
                memory_scope: MemoryScopeDoc::Host,
                memory_total_bytes: Some(16 * GIB),
                memory_available_bytes: Some(512 * MIB),
                swap_used_bytes: Some(0),
                swap_limit_bytes: None,
                disk_free_bytes: Some(12 * MIB),
                slots: SlotReadingsDoc {
                    active: 0,
                    total: 2,
                    waiting: 0,
                },
                agents: AgentReadingsDoc { active: 1, max: 8 },
            },
            degraded: Vec::new(),
        };

        assert_eq!(
            format_check_human(&report),
            concat!(
                "HOLD  pressure=critical swap=0B  disk=12MiB free  slots=0/2  waiting=0  agents=1/8\n",
                "      MEMORY_PRESSURE: pressure is critical\n",
            )
        );
    }

    #[test]
    fn compact_bytes_handles_units_and_overflow() {
        assert_eq!(format_compact_bytes(0), "0B");
        assert_eq!(format_compact_bytes(1), "1B");
        assert_eq!(format_compact_bytes(1023), "1023B");
        assert_eq!(format_compact_bytes(KIB), "1KiB");
        assert_eq!(format_compact_bytes(1536), "2KiB");
        assert_eq!(format_compact_bytes(MIB), "1.0MiB");
        assert_eq!(format_compact_bytes(MIB + 512 * KIB), "1.5MiB");
        assert_eq!(format_compact_bytes(10 * MIB), "10MiB");
        assert_eq!(format_compact_bytes(12 * MIB), "12MiB");
        assert_eq!(format_compact_bytes(3 * GIB), "3.0GiB");
        assert_eq!(format_compact_bytes(9_771_050_598), "9.1GiB");
        assert_eq!(format_compact_bytes(44_023_414_784), "41GiB");
        assert_eq!(format_compact_bytes(129 * GIB), "129GiB");
        assert_eq!(format_compact_bytes(u64::MAX), "17179869183GiB");
    }

    #[test]
    fn json_round_trips_and_validates_against_schema() {
        let reports = [
            CheckReport {
                schema: CHECK_SCHEMA_V1.to_owned(),
                verdict: CheckVerdict::Go,
                target: CheckTargetDoc::Run,
                reasons: Vec::new(),
                readings: SystemReadingsDoc {
                    pressure: Some(PressureLevel::Normal),
                    psi_some_avg10: Some(0.25),
                    psi_full_avg10: Some(0.0),
                    memory_scope: MemoryScopeDoc::Cgroup,
                    memory_total_bytes: Some(8 * GIB),
                    memory_available_bytes: Some(6 * GIB),
                    swap_used_bytes: Some(0),
                    swap_limit_bytes: None,
                    disk_free_bytes: Some(129 * GIB),
                    slots: SlotReadingsDoc {
                        active: 0,
                        total: 1,
                        waiting: 0,
                    },
                    agents: AgentReadingsDoc { active: 2, max: 4 },
                },
                degraded: Vec::new(),
            },
            CheckReport {
                schema: CHECK_SCHEMA_V1.to_owned(),
                verdict: CheckVerdict::Hold,
                target: CheckTargetDoc::Agent,
                reasons: vec![
                    CheckReasonEntry {
                        code: CheckReason::MemoryPressure,
                        message: "pressure is at warning and swap use is 9.1 GiB (limit 8.0 GiB)"
                            .to_owned(),
                    },
                    CheckReasonEntry {
                        code: CheckReason::DiskFloor,
                        message: "disk free 5.0 GiB is below floor 10 GiB".to_owned(),
                    },
                ],
                readings: SystemReadingsDoc {
                    pressure: Some(PressureLevel::Warning),
                    psi_some_avg10: None,
                    psi_full_avg10: None,
                    memory_scope: MemoryScopeDoc::Host,
                    memory_total_bytes: Some(16 * GIB),
                    memory_available_bytes: None,
                    swap_used_bytes: Some(9_771_050_598),
                    swap_limit_bytes: Some(8 * GIB),
                    disk_free_bytes: Some(5 * GIB),
                    slots: SlotReadingsDoc {
                        active: 2,
                        total: 2,
                        waiting: 3,
                    },
                    agents: AgentReadingsDoc { active: 6, max: 8 },
                },
                degraded: vec!["cgroup_v1_unsupported".to_owned()],
            },
        ];

        for report in &reports {
            let rendered = format_check_json(report).expect("check report should serialize");
            let value: serde_json::Value =
                serde_json::from_str(&rendered).expect("rendered JSON should parse");
            validate_against_check_schema(&value);
            let round_tripped: CheckReport =
                serde_json::from_str(&rendered).expect("rendered JSON should deserialize");
            assert_eq!(&round_tripped, report);
        }
    }
}
