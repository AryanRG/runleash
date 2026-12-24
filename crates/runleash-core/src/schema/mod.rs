//! Public JSON document schemas for `run`, `check`, `prune`, and `status`.

pub mod check;
pub mod prune;
pub mod run;
pub mod status;

pub const RUN_SCHEMA_V1: &str = "runleash.run/v1";
pub const CHECK_SCHEMA_V1: &str = "runleash.check/v1";
pub const PRUNE_SCHEMA_V1: &str = "runleash.prune/v1";
pub const STATUS_SCHEMA_V1: &str = "runleash.status/v1";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::{
        ArtifactKind, CheckReason, CheckVerdict, PruneDecision, PruneReason, RunOutcome, RunReason,
    };
    use crate::traits::{PressureLevel, Signal};

    fn validate_against(schema_str: &str, value: &serde_json::Value) {
        let schema_json: serde_json::Value =
            serde_json::from_str(schema_str).expect("schema must be valid JSON");
        let validator = jsonschema::validator_for(&schema_json)
            .expect("schema must compile as valid JSON Schema");
        let errors: Vec<String> = validator
            .iter_errors(value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "document failed schema validation: {errors:?}"
        );
    }

    #[test]
    fn run_receipt_validates_against_schema() {
        let receipt = run::RunReceipt {
            schema: RUN_SCHEMA_V1.to_owned(),
            run_id: "01JFW3N0V6Y2M7Q4K8T5B9C1DE".to_owned(),
            runleash_version: "0.1.0".to_owned(),
            label: "cargo test".to_owned(),
            command: vec!["cargo".to_owned(), "test".to_owned()],
            cwd: "/workspace/project".to_owned(),
            cwd_b64: None,
            outcome: RunOutcome::Limit,
            reason: Some(RunReason::MemoryCap),
            exit_code: Some(121),
            workload: Some(run::WorkloadExit {
                exit_code: None,
                signal: Some(9),
            }),
            queued_at: "2026-01-15T10:00:00Z".to_owned(),
            started_at: Some("2026-01-15T10:00:41Z".to_owned()),
            finished_at: "2026-01-15T10:02:13Z".to_owned(),
            queue_ms: 41_000,
            elapsed_ms: 92_000,
            slot: Some(0),
            limits: run::RunLimitsDoc {
                memory_bytes: 4_294_967_296,
                timeout_ms: Some(1_800_000),
                disk_floor_bytes: 10_737_418_240,
                log_cap_bytes: 67_108_864,
            },
            memory: Some(run::MemoryReceipt {
                peak_enforced_bytes: Some(5_511_234_567),
                peak_sum_bytes: Some(5_511_234_567),
                peak_process_bytes: Some(2_011_234_567),
                samples: 214,
                probe: "linux-pss-anon-shmem-swap".to_owned(),
                degraded: false,
                top_at_peak: vec![run::ProcessMemoryEntry {
                    pid: 4242,
                    name: "rustc".to_owned(),
                    bytes: 2_011_234_567,
                }],
            }),
            disk: Some(run::DiskReceipt {
                min_free_bytes: 52_613_349_376,
            }),
            log: Some(run::LogReceipt {
                path: "/state/runs/01JFW3N0V6Y2M7Q4K8T5B9C1DE/output.log".to_owned(),
                path_b64: None,
                bytes: 1_048_576,
                truncated: false,
            }),
            reap: Some(run::ReapReceipt {
                signals: vec![Signal::Kill],
                lingering: Vec::new(),
                survivors: Vec::new(),
                tmp_removed: true,
                tmp_path: None,
                tmp_path_b64: None,
            }),
            warnings: Vec::new(),
        };

        let value = serde_json::to_value(&receipt).unwrap();
        validate_against(include_str!("../../../../schemas/run.v1.json"), &value);

        let mut kept_tmp_receipt = receipt;
        if let Some(reap) = kept_tmp_receipt.reap.as_mut() {
            reap.tmp_removed = false;
            reap.tmp_path = Some("/tmp/rl-01JFW3N0".to_owned());
            reap.tmp_path_b64 = Some("L3RtcC9ybC0wMUpGVzNOMC8=".to_owned());
        }
        let kept_value = serde_json::to_value(&kept_tmp_receipt).unwrap();
        validate_against(include_str!("../../../../schemas/run.v1.json"), &kept_value);
    }

    #[test]
    fn check_report_validates_against_schema() {
        let report = check::CheckReport {
            schema: CHECK_SCHEMA_V1.to_owned(),
            verdict: CheckVerdict::Hold,
            target: check::CheckTargetDoc::Agent,
            reasons: vec![check::CheckReasonEntry {
                code: CheckReason::MemoryPressure,
                message: "pressure is at warning".to_owned(),
            }],
            readings: check::SystemReadingsDoc {
                pressure: Some(PressureLevel::Warning),
                psi_some_avg10: None,
                psi_full_avg10: None,
                memory_scope: check::MemoryScopeDoc::Host,
                memory_total_bytes: Some(17_179_869_184),
                memory_available_bytes: None,
                swap_used_bytes: Some(9_771_050_598),
                swap_limit_bytes: Some(8_589_934_592),
                disk_free_bytes: Some(44_023_414_784),
                slots: check::SlotReadingsDoc {
                    active: 2,
                    total: 2,
                    waiting: 3,
                },
                agents: check::AgentReadingsDoc { active: 6, max: 8 },
            },
            degraded: Vec::new(),
        };

        let value = serde_json::to_value(&report).unwrap();
        validate_against(include_str!("../../../../schemas/check.v1.json"), &value);
    }

    #[test]
    fn prune_report_validates_against_schema() {
        let report = prune::PruneReport {
            schema: PRUNE_SCHEMA_V1.to_owned(),
            mode: prune::PruneModeDoc::DryRun,
            roots: vec!["/workspace/code".to_owned()],
            items: vec![prune::PruneItemDoc {
                id: "item-1".to_owned(),
                path: "/workspace/code/app/.venv".to_owned(),
                path_b64: None,
                kind: ArtifactKind::Venv,
                decision: PruneDecision::Keep,
                reasons: vec![prune::PruneReasonEntry {
                    code: PruneReason::ProjectInUse,
                    message: "pid 5120 codex".to_owned(),
                }],
                allocated_bytes: 1_048_576,
                last_activity: Some("2026-01-01T00:00:00Z".to_owned()),
                directories: vec![prune::PruneDirDoc {
                    path: "/workspace/code/app/.venv".to_owned(),
                    path_b64: None,
                    device: 1,
                    inode: 42,
                    mtime_ns: 1_700_000_000_000_000_000,
                }],
                repository: None,
                rebuild: Some(prune::RebuildInfoDoc::Tool {
                    tool: "python3 -m venv".to_owned(),
                    lockfile: None,
                }),
                result: None,
            }],
            totals: prune::PruneTotalsDoc {
                candidate_count: 1,
                remove_count: 0,
                keep_count: 1,
                remove_allocated_bytes: 0,
                keep_allocated_bytes: 1_048_576,
                measured_freed_bytes: None,
            },
            limitations: vec!["Consumers outside the scanned roots cannot be detected.".to_owned()],
            warnings: Vec::new(),
        };

        let value = serde_json::to_value(&report).unwrap();
        validate_against(include_str!("../../../../schemas/prune.v1.json"), &value);
    }

    #[test]
    fn status_report_validates_against_schema() {
        let report = status::StatusReportDoc {
            schema: STATUS_SCHEMA_V1.to_owned(),
            system: check::SystemReadingsDoc {
                pressure: Some(PressureLevel::Normal),
                psi_some_avg10: Some(0.0),
                psi_full_avg10: Some(0.0),
                memory_scope: check::MemoryScopeDoc::Host,
                memory_total_bytes: Some(17_179_869_184),
                memory_available_bytes: Some(10_000_000_000),
                swap_used_bytes: Some(0),
                swap_limit_bytes: None,
                disk_free_bytes: Some(100_000_000_000),
                slots: check::SlotReadingsDoc {
                    active: 0,
                    total: 2,
                    waiting: 0,
                },
                agents: check::AgentReadingsDoc { active: 1, max: 8 },
            },
            active: Vec::new(),
            waiting: Vec::new(),
            recent: Vec::new(),
            orphaned: Vec::new(),
            degraded: Vec::new(),
        };

        let value = serde_json::to_value(&report).unwrap();
        validate_against(include_str!("../../../../schemas/status.v1.json"), &value);
    }
}
