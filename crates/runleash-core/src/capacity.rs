//! Pure capacity policy for `runleash check` (sections 3.4 and 4.2).

use crate::config::{MaxAgents, MaxSwap};
use crate::reason::{CheckReason, CheckVerdict};
use crate::schema::CHECK_SCHEMA_V1;
use crate::schema::check::{
    AgentReadingsDoc, CheckReasonEntry, CheckReport, CheckTargetDoc, MemoryScopeDoc,
    SlotReadingsDoc, SystemReadingsDoc,
};
use crate::traits::{MemoryScope, PressureLevel, PressureReading, ScopeKind, SlotCounts};

/// Target mode for `runleash check --for`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum CheckFor {
    #[default]
    Agent,
    Run,
}

/// Snapshot of system readings fed into `decide_capacity`.
#[derive(Clone, Debug)]
pub struct Readings {
    pub scopes: Vec<MemoryScope>,
    pub disk_free_bytes: u64,
    pub slots: SlotCounts,
    pub active_agents: usize,
}

/// Policy thresholds governing GO vs HOLD.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CheckPolicy {
    pub target: CheckFor,
    pub disk_floor_bytes: u64,
    pub max_agents: usize,
    pub max_swap: MaxSwap,
}

/// Explanation entry for a HOLD decision.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VerdictReason {
    pub code: CheckReason,
    pub message: String,
}

/// Pure output of `decide_capacity`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verdict {
    pub verdict: CheckVerdict,
    pub reasons: Vec<VerdictReason>,
}

/// Detailed result of evaluating system readings against capacity policy.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CapacityEvaluation {
    pub verdict: Verdict,
    pub representative_scope_index: Option<usize>,
    pub representative_pressure: Option<PressureLevel>,
    pub representative_swap_limit: Option<u64>,
    pub degraded: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ScopeHoldRank {
    None = 0,
    SensorUnavailable = 1,
    WarningHold = 2,
    CriticalHold = 3,
}

/// Returns the smallest positive `total` memory value across all scopes.
#[must_use]
pub fn smallest_scope_total(scopes: &[MemoryScope]) -> Option<u64> {
    scopes
        .iter()
        .map(|s| s.total)
        .filter(|&total| total > 0)
        .min()
}

/// Computes the default `max_agents` limit: `max(2, round(RAM in GiB / 2))`.
#[must_use]
pub fn default_max_agents(ram_bytes: u64) -> usize {
    const GIB: u128 = 1024 * 1024 * 1024;
    let rounded = (u128::from(ram_bytes) + GIB) / (2 * GIB);
    usize::try_from(rounded).unwrap_or(usize::MAX).max(2)
}

/// Resolves `MaxAgents::Auto` from the smallest scope total, or returns the fixed value.
#[must_use]
pub fn resolve_max_agents(setting: MaxAgents, ram_bytes: u64) -> usize {
    match setting {
        MaxAgents::Auto => default_max_agents(ram_bytes),
        MaxAgents::Fixed(n) => n,
    }
}

fn is_macos_scope(scope: &MemoryScope) -> bool {
    matches!(scope.pressure, Some(PressureReading::Level(_))) && scope.available.is_none()
}

fn usable_psi(scope: &MemoryScope) -> Option<(f32, f32)> {
    match scope.pressure {
        Some(PressureReading::Psi { some, full })
            if some.is_finite() && full.is_finite() && some >= 0.0 && full >= 0.0 =>
        {
            Some((some, full))
        }
        _ => None,
    }
}

/// Derives the discrete pressure level for a single memory scope.
#[must_use]
pub fn scope_pressure_level(scope: &MemoryScope) -> Option<PressureLevel> {
    if is_macos_scope(scope) {
        if let Some(PressureReading::Level(level)) = scope.pressure {
            return Some(level);
        }
    }

    let psi = usable_psi(scope);
    let avail = scope.available;

    if psi.is_none() && avail.is_none() {
        return None;
    }

    if scope.total == 0 && psi.is_none() {
        return if avail == Some(0) {
            Some(PressureLevel::Critical)
        } else {
            None
        };
    }

    let critical_psi = psi.is_some_and(|(_, full)| full >= 10.0);
    let critical_avail =
        avail.is_some_and(|a| scope.total > 0 && u128::from(a) * 20 < u128::from(scope.total));
    if critical_psi || critical_avail {
        return Some(PressureLevel::Critical);
    }

    let warning_psi = psi.is_some_and(|(some, _)| some >= 10.0);
    let warning_avail = avail
        .is_some_and(|a| scope.total > 0 && u128::from(a) * 100 < u128::from(scope.total) * 15);
    if warning_psi || warning_avail {
        return Some(PressureLevel::Warning);
    }

    Some(PressureLevel::Normal)
}

/// Computes the swap limit for a single scope under `max_swap` (section 3.4).
#[must_use]
pub fn scope_swap_limit(scope: &MemoryScope, max_swap: MaxSwap) -> Option<u64> {
    let base = match max_swap {
        MaxSwap::Auto => scope.total / 2,
        MaxSwap::Bytes(b) => b,
    };

    if is_macos_scope(scope) {
        return Some(base);
    }

    let swap = scope.swap?;
    if swap.total == 0 {
        return None;
    }

    let cap_75 = u64::try_from((u128::from(swap.total) * 3) / 4).unwrap_or(u64::MAX);
    Some(base.min(cap_75))
}

fn scope_label(scope: &MemoryScope) -> String {
    match &scope.kind {
        ScopeKind::Host => "host".to_owned(),
        ScopeKind::Cgroup(path) => format!("cgroup {}", path.display()),
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_owned());
    }
}

fn format_human_bytes(bytes: u64) -> String {
    const KIB: u128 = 1024;
    const MIB: u128 = 1024 * KIB;
    const GIB: u128 = 1024 * MIB;
    const TIB: u128 = 1024 * GIB;

    let b = u128::from(bytes);
    let (unit, label) = if b >= TIB {
        (TIB, "TiB")
    } else if b >= GIB {
        (GIB, "GiB")
    } else if b >= MIB {
        (MIB, "MiB")
    } else if b >= KIB {
        (KIB, "KiB")
    } else {
        return format!("{bytes} B");
    };

    let tenths = (b * 10 + unit / 2) / unit;
    format!("{}.{} {label}", tenths / 10, tenths % 10)
}

fn format_avail_pct_floor(avail: u64, total: u64) -> String {
    let tenths = (u128::from(avail) * 1000) / u128::from(total);
    format!("{}.{}%", tenths / 10, tenths % 10)
}

fn scope_has_smaller_avail_share(cand: &MemoryScope, best: &MemoryScope) -> Option<bool> {
    match (
        cand.available.filter(|_| cand.total > 0),
        best.available.filter(|_| best.total > 0),
    ) {
        (Some(ca), Some(ba)) => {
            let lhs = u128::from(ca) * u128::from(best.total);
            let rhs = u128::from(ba) * u128::from(cand.total);
            if lhs != rhs { Some(lhs < rhs) } else { None }
        }
        (Some(_), None) => Some(true),
        (None, Some(_)) => Some(false),
        (None, None) => None,
    }
}

fn evaluate_scope_reason(
    scope: &MemoryScope,
    level: Option<PressureLevel>,
    max_swap: MaxSwap,
) -> (ScopeHoldRank, Option<VerdictReason>) {
    let label = scope_label(scope);

    match level {
        None => (
            ScopeHoldRank::SensorUnavailable,
            Some(VerdictReason {
                code: CheckReason::SensorUnavailable,
                message: format!(
                    "{label}: memory pressure and available memory sensors are unavailable"
                ),
            }),
        ),
        Some(PressureLevel::Normal) => (ScopeHoldRank::None, None),
        Some(PressureLevel::Critical) => {
            let mut triggers = Vec::new();
            if is_macos_scope(scope) {
                triggers.push("pressure level is critical".to_owned());
            } else {
                if let Some((_, full)) = usable_psi(scope) {
                    if full >= 10.0 {
                        triggers.push(format!("PSI full avg10 is {full:.1} (threshold 10.0)"));
                    }
                }
                if let Some(avail) = scope.available {
                    if scope.total > 0 && u128::from(avail) * 20 < u128::from(scope.total) {
                        triggers.push(format!(
                            "available memory is {} of {} ({}, below 5%)",
                            format_human_bytes(avail),
                            format_human_bytes(scope.total),
                            format_avail_pct_floor(avail, scope.total),
                        ));
                    } else if scope.total == 0 && avail == 0 {
                        triggers.push("available memory is 0 B".to_owned());
                    }
                }
            }
            let detail = if triggers.is_empty() {
                "pressure is critical".to_owned()
            } else {
                triggers.join("; ")
            };
            (
                ScopeHoldRank::CriticalHold,
                Some(VerdictReason {
                    code: CheckReason::MemoryPressure,
                    message: format!("{label}: {detail}"),
                }),
            )
        }
        Some(PressureLevel::Warning) => {
            let mut triggers = Vec::new();
            if is_macos_scope(scope) {
                triggers.push("pressure is at warning".to_owned());
            } else {
                if let Some((some, _)) = usable_psi(scope) {
                    if some >= 10.0 {
                        triggers.push(format!("PSI some avg10 is {some:.1} (threshold 10.0)"));
                    }
                }
                if let Some(avail) = scope.available {
                    if scope.total > 0 && u128::from(avail) * 100 < u128::from(scope.total) * 15 {
                        triggers.push(format!(
                            "available memory is {} of {} ({}, below 15%)",
                            format_human_bytes(avail),
                            format_human_bytes(scope.total),
                            format_avail_pct_floor(avail, scope.total),
                        ));
                    }
                }
            }
            let warning_detail = if triggers.is_empty() {
                "pressure is at warning".to_owned()
            } else {
                triggers.join("; ")
            };

            match scope.swap {
                None => (
                    ScopeHoldRank::WarningHold,
                    Some(VerdictReason {
                        code: CheckReason::MemoryPressure,
                        message: format!("{label}: {warning_detail} and swap usage is unreadable"),
                    }),
                ),
                Some(swap) => {
                    if !is_macos_scope(scope) && swap.total == 0 {
                        return (
                            ScopeHoldRank::WarningHold,
                            Some(VerdictReason {
                                code: CheckReason::MemoryPressure,
                                message: format!("{label}: {warning_detail} and scope has no swap"),
                            }),
                        );
                    }

                    let limit = scope_swap_limit(scope, max_swap).unwrap_or(0);
                    if swap.used >= limit {
                        (
                            ScopeHoldRank::WarningHold,
                            Some(VerdictReason {
                                code: CheckReason::MemoryPressure,
                                message: format!(
                                    "{label}: {warning_detail} and swap use is {} (limit {})",
                                    format_human_bytes(swap.used),
                                    format_human_bytes(limit),
                                ),
                            }),
                        )
                    } else {
                        (ScopeHoldRank::None, None)
                    }
                }
            }
        }
    }
}

/// Evaluates system readings against capacity policy and returns the verdict along
/// with the representative scope metadata and deduplicated degraded sensor tags.
#[must_use]
pub fn evaluate_capacity(readings: &Readings, policy: &CheckPolicy) -> CapacityEvaluation {
    let mut reasons = Vec::new();
    let mut degraded = Vec::new();

    if readings.scopes.is_empty() {
        reasons.push(VerdictReason {
            code: CheckReason::SensorUnavailable,
            message: "no memory scopes available".to_owned(),
        });
    }

    let mut best_hold: Option<(usize, ScopeHoldRank, &MemoryScope, Option<PressureLevel>)> = None;
    let mut best_avail: Option<(usize, &MemoryScope, Option<PressureLevel>)> = None;

    for (idx, scope) in readings.scopes.iter().enumerate() {
        for &tag in &scope.degraded {
            push_unique(&mut degraded, tag);
        }

        let level = scope_pressure_level(scope);
        let (hold_rank, reason) = evaluate_scope_reason(scope, level, policy.max_swap);
        if let Some(r) = reason {
            reasons.push(r);
        }

        if hold_rank > ScopeHoldRank::None {
            let replace = match best_hold {
                None => true,
                Some((_, best_rank, best_scope, _)) => {
                    if hold_rank != best_rank {
                        hold_rank > best_rank
                    } else {
                        match scope_has_smaller_avail_share(scope, best_scope) {
                            Some(smaller) => smaller,
                            None => scope.total < best_scope.total,
                        }
                    }
                }
            };
            if replace {
                best_hold = Some((idx, hold_rank, scope, level));
            }
        }

        if scope.available.is_some() && scope.total > 0 {
            let replace = match best_avail {
                None => true,
                Some((_, best_scope, _)) => {
                    match scope_has_smaller_avail_share(scope, best_scope) {
                        Some(smaller) => smaller,
                        None => scope.total < best_scope.total,
                    }
                }
            };
            if replace {
                best_avail = Some((idx, scope, level));
            }
        }
    }

    let representative = match best_hold {
        Some((idx, _, scope, level)) => Some((idx, scope, level)),
        None => match best_avail {
            Some((idx, scope, level)) => Some((idx, scope, level)),
            None => readings
                .scopes
                .first()
                .map(|scope| (0, scope, scope_pressure_level(scope))),
        },
    };

    if readings.disk_free_bytes < policy.disk_floor_bytes {
        reasons.push(VerdictReason {
            code: CheckReason::DiskFloor,
            message: format!(
                "free disk space is {} (floor {})",
                format_human_bytes(readings.disk_free_bytes),
                format_human_bytes(policy.disk_floor_bytes),
            ),
        });
    }

    if readings.active_agents >= policy.max_agents {
        reasons.push(VerdictReason {
            code: CheckReason::AgentLimit,
            message: format!(
                "active agents is {} (limit {})",
                readings.active_agents, policy.max_agents
            ),
        });
    }

    if policy.target == CheckFor::Run
        && (readings.slots.active >= readings.slots.total || readings.slots.waiting > 0)
    {
        reasons.push(VerdictReason {
            code: CheckReason::NoFreeSlot,
            message: format!(
                "no free slot available (slots {}/{}, waiting {})",
                readings.slots.active, readings.slots.total, readings.slots.waiting
            ),
        });
    }

    let verdict = if reasons.is_empty() {
        CheckVerdict::Go
    } else {
        CheckVerdict::Hold
    };

    let (representative_scope_index, representative_pressure, representative_swap_limit) =
        match representative {
            Some((idx, scope, level)) => {
                (Some(idx), level, scope_swap_limit(scope, policy.max_swap))
            }
            None => (None, None, None),
        };

    CapacityEvaluation {
        verdict: Verdict { verdict, reasons },
        representative_scope_index,
        representative_pressure,
        representative_swap_limit,
        degraded,
    }
}

/// Evaluates system readings against capacity policy without performing I/O.
#[must_use]
pub fn decide_capacity(readings: &Readings, policy: &CheckPolicy) -> Verdict {
    evaluate_capacity(readings, policy).verdict
}

/// Evaluates readings and constructs a `runleash.check/v1` report document.
#[must_use]
pub fn build_check_report(
    readings: &Readings,
    disk_free: Option<u64>,
    policy: &CheckPolicy,
    extra_degraded: &[&str],
) -> CheckReport {
    let adjusted;
    let eval_readings = match disk_free {
        Some(bytes) if bytes == readings.disk_free_bytes => readings,
        Some(bytes) => {
            adjusted = Readings {
                scopes: readings.scopes.clone(),
                disk_free_bytes: bytes,
                slots: readings.slots,
                active_agents: readings.active_agents,
            };
            &adjusted
        }
        None => {
            adjusted = Readings {
                scopes: readings.scopes.clone(),
                disk_free_bytes: u64::MAX,
                slots: readings.slots,
                active_agents: readings.active_agents,
            };
            &adjusted
        }
    };

    let mut eval = evaluate_capacity(eval_readings, policy);

    let mut degraded = Vec::new();
    for &entry in extra_degraded {
        push_unique(&mut degraded, entry);
    }
    for entry in &eval.degraded {
        push_unique(&mut degraded, entry);
    }

    if disk_free.is_none() {
        eval.verdict.verdict = CheckVerdict::Hold;
        eval.verdict.reasons.push(VerdictReason {
            code: CheckReason::SensorUnavailable,
            message: "disk free space sensor is unavailable".to_owned(),
        });
        push_unique(&mut degraded, "disk_free_unavailable");
    }

    let rep_scope = eval
        .representative_scope_index
        .and_then(|idx| readings.scopes.get(idx));

    let (
        memory_scope,
        memory_total_bytes,
        memory_available_bytes,
        psi_some_avg10,
        psi_full_avg10,
        swap_used_bytes,
    ) = match rep_scope {
        Some(scope) => {
            let scope_doc = match scope.kind {
                ScopeKind::Host => MemoryScopeDoc::Host,
                ScopeKind::Cgroup(_) => MemoryScopeDoc::Cgroup,
            };
            let total = if scope.total > 0 {
                Some(scope.total)
            } else {
                None
            };
            let (psi_some, psi_full) = match usable_psi(scope) {
                Some((some, full)) => (Some(some), Some(full)),
                None => (None, None),
            };
            let swap_used = scope.swap.map(|s| s.used);
            (
                scope_doc,
                total,
                scope.available,
                psi_some,
                psi_full,
                swap_used,
            )
        }
        None => (MemoryScopeDoc::Host, None, None, None, None, None),
    };

    let target = match policy.target {
        CheckFor::Agent => CheckTargetDoc::Agent,
        CheckFor::Run => CheckTargetDoc::Run,
    };

    let reasons = eval
        .verdict
        .reasons
        .into_iter()
        .map(|r| CheckReasonEntry {
            code: r.code,
            message: r.message,
        })
        .collect();

    CheckReport {
        schema: CHECK_SCHEMA_V1.to_owned(),
        verdict: eval.verdict.verdict,
        target,
        reasons,
        readings: SystemReadingsDoc {
            pressure: eval.representative_pressure,
            psi_some_avg10,
            psi_full_avg10,
            memory_scope,
            memory_total_bytes,
            memory_available_bytes,
            swap_used_bytes,
            swap_limit_bytes: eval.representative_swap_limit,
            disk_free_bytes: disk_free,
            slots: SlotReadingsDoc {
                active: readings.slots.active,
                total: readings.slots.total,
                waiting: readings.slots.waiting,
            },
            agents: AgentReadingsDoc {
                active: readings.active_agents,
                max: policy.max_agents,
            },
        },
        degraded,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::config::Config;
    use crate::traits::SwapReading;

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    fn base_policy(target: CheckFor) -> CheckPolicy {
        CheckPolicy {
            target,
            disk_floor_bytes: 10 * GIB,
            max_agents: 8,
            max_swap: MaxSwap::Auto,
        }
    }

    fn base_readings(scopes: Vec<MemoryScope>) -> Readings {
        Readings {
            scopes,
            disk_free_bytes: 50 * GIB,
            slots: SlotCounts {
                active: 0,
                total: 2,
                waiting: 0,
            },
            active_agents: 1,
        }
    }

    fn macos_scope(
        total: u64,
        level: Option<PressureLevel>,
        swap: Option<SwapReading>,
    ) -> MemoryScope {
        MemoryScope {
            kind: ScopeKind::Host,
            total,
            available: None,
            pressure: level.map(PressureReading::Level),
            swap,
            degraded: Vec::new(),
        }
    }

    fn linux_scope(
        kind: ScopeKind,
        total: u64,
        available: Option<u64>,
        psi: Option<(f32, f32)>,
        swap: Option<SwapReading>,
        degraded: Vec<&'static str>,
    ) -> MemoryScope {
        MemoryScope {
            kind,
            total,
            available,
            pressure: psi.map(|(some, full)| PressureReading::Psi { some, full }),
            swap,
            degraded,
        }
    }

    fn validate_check_report(report: &CheckReport) {
        let schema_json: serde_json::Value =
            serde_json::from_str(include_str!("../../../schemas/check.v1.json"))
                .expect("check schema must be valid JSON");
        let validator = jsonschema::validator_for(&schema_json).expect("check schema must compile");
        let value = serde_json::to_value(report).expect("report must serialize");
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "report failed schema validation: {errors:?}\nreport JSON: {value}"
        );
    }

    #[test]
    fn default_max_agents_and_resolution() {
        assert_eq!(default_max_agents(0), 2);
        assert_eq!(default_max_agents(GIB), 2);
        assert_eq!(default_max_agents(4 * GIB), 2);
        assert_eq!(default_max_agents(5 * GIB), 3);
        assert_eq!(default_max_agents(8 * GIB), 4);
        assert_eq!(default_max_agents(15 * GIB + GIB / 2), 8);
        assert_eq!(default_max_agents(16 * GIB), 8);
        assert_eq!(default_max_agents(32 * GIB), 16);
        assert_eq!(default_max_agents(64 * GIB), 32);

        assert_eq!(resolve_max_agents(MaxAgents::Auto, 16 * GIB), 8);
        assert_eq!(resolve_max_agents(MaxAgents::Fixed(3), 64 * GIB), 3);
    }

    #[test]
    fn smallest_scope_total_filters_zero() {
        assert_eq!(smallest_scope_total(&[]), None);
        assert_eq!(
            smallest_scope_total(&[
                linux_scope(ScopeKind::Host, 0, None, None, None, Vec::new()),
                linux_scope(
                    ScopeKind::Cgroup(PathBuf::from("/cg")),
                    0,
                    None,
                    None,
                    None,
                    Vec::new(),
                ),
            ]),
            None
        );
        assert_eq!(
            smallest_scope_total(&[
                linux_scope(
                    ScopeKind::Host,
                    256 * GIB,
                    Some(200 * GIB),
                    None,
                    None,
                    Vec::new()
                ),
                linux_scope(
                    ScopeKind::Cgroup(PathBuf::from("/zero")),
                    0,
                    None,
                    None,
                    None,
                    Vec::new(),
                ),
                linux_scope(
                    ScopeKind::Cgroup(PathBuf::from("/app")),
                    8 * GIB,
                    Some(6 * GIB),
                    None,
                    None,
                    Vec::new(),
                ),
                linux_scope(
                    ScopeKind::Cgroup(PathBuf::from("/parent")),
                    16 * GIB,
                    Some(12 * GIB),
                    None,
                    None,
                    Vec::new(),
                ),
            ]),
            Some(8 * GIB)
        );
    }

    #[test]
    fn macos_verdict_table() {
        let policy = base_policy(CheckFor::Agent);

        // Normal + high swap -> GO.
        let normal_high_swap = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Normal),
            Some(SwapReading {
                total: 16 * GIB,
                used: 15 * GIB,
            }),
        )]);
        assert_eq!(
            decide_capacity(&normal_high_swap, &policy).verdict,
            CheckVerdict::Go
        );

        // Warning + low swap -> GO.
        let warn_low_swap = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            Some(SwapReading {
                total: 16 * GIB,
                used: 8 * GIB - 1,
            }),
        )]);
        assert_eq!(
            decide_capacity(&warn_low_swap, &policy).verdict,
            CheckVerdict::Go
        );

        // Warning + zero swap total & 0 used -> GO because macOS allocates swap on demand.
        let warn_zero_swap = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            Some(SwapReading { total: 0, used: 0 }),
        )]);
        let eval_zero = evaluate_capacity(&warn_zero_swap, &policy);
        assert_eq!(eval_zero.verdict.verdict, CheckVerdict::Go);
        assert_eq!(eval_zero.representative_swap_limit, Some(8 * GIB));

        // Warning + swap == limit -> HOLD.
        let warn_at_limit = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            Some(SwapReading {
                total: 16 * GIB,
                used: 8 * GIB,
            }),
        )]);
        let v_at_limit = decide_capacity(&warn_at_limit, &policy);
        assert_eq!(v_at_limit.verdict, CheckVerdict::Hold);
        assert_eq!(v_at_limit.reasons[0].code, CheckReason::MemoryPressure);
        assert!(v_at_limit.reasons[0].message.contains("host"));
        assert!(
            v_at_limit.reasons[0]
                .message
                .contains("8.0 GiB (limit 8.0 GiB)")
        );

        // Warning + swap > limit -> HOLD with formatted 9.1 GiB.
        let warn_over_limit = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            Some(SwapReading {
                total: 16 * GIB,
                used: 9_771_050_598,
            }),
        )]);
        let v_over = decide_capacity(&warn_over_limit, &policy);
        assert_eq!(v_over.verdict, CheckVerdict::Hold);
        assert_eq!(v_over.reasons[0].code, CheckReason::MemoryPressure);
        assert!(
            v_over.reasons[0]
                .message
                .contains("9.1 GiB (limit 8.0 GiB)")
        );

        // Warning + explicit MaxSwap::Bytes.
        let custom_policy = CheckPolicy {
            max_swap: MaxSwap::Bytes(2 * GIB),
            ..policy
        };
        let warn_custom = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            Some(SwapReading {
                total: 0,
                used: 2 * GIB,
            }),
        )]);
        assert_eq!(
            decide_capacity(&warn_custom, &custom_policy).verdict,
            CheckVerdict::Hold
        );
        assert_eq!(
            scope_swap_limit(&warn_custom.scopes[0], custom_policy.max_swap),
            Some(2 * GIB)
        );

        // Warning + unreadable swap -> HOLD.
        let warn_unreadable_swap = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Warning),
            None,
        )]);
        let v_unreadable = decide_capacity(&warn_unreadable_swap, &policy);
        assert_eq!(v_unreadable.verdict, CheckVerdict::Hold);
        assert_eq!(v_unreadable.reasons[0].code, CheckReason::MemoryPressure);
        assert!(v_unreadable.reasons[0].message.contains("unreadable"));

        // Critical -> HOLD.
        let critical = base_readings(vec![macos_scope(
            16 * GIB,
            Some(PressureLevel::Critical),
            Some(SwapReading { total: 0, used: 0 }),
        )]);
        let v_crit = decide_capacity(&critical, &policy);
        assert_eq!(v_crit.verdict, CheckVerdict::Hold);
        assert_eq!(v_crit.reasons[0].code, CheckReason::MemoryPressure);
        assert!(v_crit.reasons[0].message.contains("host"));
        assert!(v_crit.reasons[0].message.contains("critical"));

        // Pressure None -> HOLD SENSOR_UNAVAILABLE.
        let missing = base_readings(vec![macos_scope(16 * GIB, None, None)]);
        let v_missing = decide_capacity(&missing, &policy);
        assert_eq!(v_missing.verdict, CheckVerdict::Hold);
        assert_eq!(v_missing.reasons[0].code, CheckReason::SensorUnavailable);
        assert!(v_missing.reasons[0].message.contains("host"));
    }

    #[test]
    fn linux_verdict_table() {
        let policy = base_policy(CheckFor::Agent);

        // Normal + high swap -> GO.
        let normal_high_swap = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(16 * GIB),
            Some((0.5, 0.0)),
            Some(SwapReading {
                total: 4 * GIB,
                used: 4 * GIB,
            }),
            Vec::new(),
        )]);
        assert_eq!(
            decide_capacity(&normal_high_swap, &policy).verdict,
            CheckVerdict::Go
        );

        // PSI full >= 10 -> Critical HOLD even with high available memory.
        let psi_full = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(20 * GIB),
            Some((12.0, 10.0)),
            Some(SwapReading {
                total: 4 * GIB,
                used: 0,
            }),
            Vec::new(),
        )]);
        let eval_psi_full = evaluate_capacity(&psi_full, &policy);
        assert_eq!(eval_psi_full.verdict.verdict, CheckVerdict::Hold);
        assert_eq!(
            eval_psi_full.representative_pressure,
            Some(PressureLevel::Critical)
        );
        assert_eq!(
            eval_psi_full.verdict.reasons[0].code,
            CheckReason::MemoryPressure
        );
        assert!(
            eval_psi_full.verdict.reasons[0]
                .message
                .contains("PSI full avg10")
        );

        // Avail < 5% -> Critical HOLD.
        let avail_below_5 = base_readings(vec![linux_scope(
            ScopeKind::Host,
            100 * GIB,
            Some(5 * GIB - 1),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 8 * GIB,
                used: 0,
            }),
            Vec::new(),
        )]);
        let eval_b5 = evaluate_capacity(&avail_below_5, &policy);
        assert_eq!(eval_b5.verdict.verdict, CheckVerdict::Hold);
        assert_eq!(
            eval_b5.representative_pressure,
            Some(PressureLevel::Critical)
        );
        assert!(eval_b5.verdict.reasons[0].message.contains("below 5%"));

        // Exact 5% avail -> Warning (not Critical); GO when swap is low.
        let exact_5 = linux_scope(
            ScopeKind::Host,
            100 * GIB,
            Some(5 * GIB),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 8 * GIB,
                used: GIB,
            }),
            Vec::new(),
        );
        assert_eq!(scope_pressure_level(&exact_5), Some(PressureLevel::Warning));
        assert_eq!(
            decide_capacity(&base_readings(vec![exact_5]), &policy).verdict,
            CheckVerdict::Go
        );

        // Exact 15% avail -> Normal even with maxed swap.
        let exact_15 = linux_scope(
            ScopeKind::Host,
            100 * GIB,
            Some(15 * GIB),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 8 * GIB,
                used: 8 * GIB,
            }),
            Vec::new(),
        );
        assert_eq!(scope_pressure_level(&exact_15), Some(PressureLevel::Normal));
        assert_eq!(
            decide_capacity(&base_readings(vec![exact_15]), &policy).verdict,
            CheckVerdict::Go
        );

        // PSI some >= 10 -> Warning.
        let psi_some = linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(20 * GIB),
            Some((10.0, 0.0)),
            Some(SwapReading {
                total: 4 * GIB,
                used: 3 * GIB,
            }),
            Vec::new(),
        );
        assert_eq!(
            scope_pressure_level(&psi_some),
            Some(PressureLevel::Warning)
        );
        let v_psi_some = decide_capacity(&base_readings(vec![psi_some]), &policy);
        assert_eq!(v_psi_some.verdict, CheckVerdict::Hold);
        assert!(v_psi_some.reasons[0].message.contains("PSI some avg10"));

        // Avail 6% + SwapTotal 0 -> HOLD without swap gate, swap_limit_bytes is None.
        let swapless = base_readings(vec![linux_scope(
            ScopeKind::Host,
            100 * GIB,
            Some(6 * GIB),
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        )]);
        let eval_swapless = evaluate_capacity(&swapless, &policy);
        assert_eq!(eval_swapless.verdict.verdict, CheckVerdict::Hold);
        assert_eq!(
            eval_swapless.representative_pressure,
            Some(PressureLevel::Warning)
        );
        assert_eq!(eval_swapless.representative_swap_limit, None);
        assert!(eval_swapless.verdict.reasons[0].message.contains("no swap"));

        // Avail 6% + 4 GiB swap on 32 GiB RAM -> limit is 3 GiB (2.9 GiB GO, 3 GiB HOLD).
        let used_2_9 = 2 * GIB + 921 * MIB;
        let under_cap = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some((32 * GIB * 6) / 100),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 4 * GIB,
                used: used_2_9,
            }),
            Vec::new(),
        )]);
        let eval_under = evaluate_capacity(&under_cap, &policy);
        assert_eq!(eval_under.verdict.verdict, CheckVerdict::Go);
        assert_eq!(eval_under.representative_swap_limit, Some(3 * GIB));

        let at_cap = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some((32 * GIB * 6) / 100),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 4 * GIB,
                used: 3 * GIB,
            }),
            Vec::new(),
        )]);
        assert_eq!(
            decide_capacity(&at_cap, &policy).verdict,
            CheckVerdict::Hold
        );

        // Explicit max_swap = 8 GiB on 4 GiB swap is capped to 3 GiB.
        let explicit_policy = CheckPolicy {
            max_swap: MaxSwap::Bytes(8 * GIB),
            ..policy
        };
        assert_eq!(
            scope_swap_limit(&under_cap.scopes[0], explicit_policy.max_swap),
            Some(3 * GIB)
        );
        assert_eq!(
            decide_capacity(&under_cap, &explicit_policy).verdict,
            CheckVerdict::Go
        );
        assert_eq!(
            decide_capacity(&at_cap, &explicit_policy).verdict,
            CheckVerdict::Hold
        );

        // Unreadable swap under warning -> HOLD.
        let unreadable_swap = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(2 * GIB),
            Some((0.0, 0.0)),
            None,
            Vec::new(),
        )]);
        let v_unreadable = decide_capacity(&unreadable_swap, &policy);
        assert_eq!(v_unreadable.verdict, CheckVerdict::Hold);
        assert!(v_unreadable.reasons[0].message.contains("unreadable"));

        // Missing PSI with healthy MemAvailable -> GO with degraded.
        let missing_psi = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(16 * GIB),
            None,
            Some(SwapReading { total: 0, used: 0 }),
            vec!["psi_unavailable"],
        )]);
        let eval_no_psi = evaluate_capacity(&missing_psi, &policy);
        assert_eq!(eval_no_psi.verdict.verdict, CheckVerdict::Go);
        assert_eq!(
            eval_no_psi.representative_pressure,
            Some(PressureLevel::Normal)
        );
        assert_eq!(eval_no_psi.degraded, vec!["psi_unavailable"]);

        // Missing PSI + missing MemAvailable -> HOLD SENSOR_UNAVAILABLE.
        let missing_both = base_readings(vec![linux_scope(
            ScopeKind::Host,
            32 * GIB,
            None,
            None,
            Some(SwapReading { total: 0, used: 0 }),
            vec!["psi_unavailable", "meminfo_unavailable"],
        )]);
        let v_both = decide_capacity(&missing_both, &policy);
        assert_eq!(v_both.verdict, CheckVerdict::Hold);
        assert_eq!(v_both.reasons[0].code, CheckReason::SensorUnavailable);

        // total == 0 and psi == None edge cases.
        let zero_total_zero_avail =
            linux_scope(ScopeKind::Host, 0, Some(0), None, None, Vec::new());
        assert_eq!(
            scope_pressure_level(&zero_total_zero_avail),
            Some(PressureLevel::Critical)
        );
        let zero_total_nonzero_avail =
            linux_scope(ScopeKind::Host, 0, Some(1024), None, None, Vec::new());
        assert_eq!(scope_pressure_level(&zero_total_nonzero_avail), None);
    }

    #[test]
    fn non_finite_and_negative_psi_treated_as_unusable() {
        let policy = base_policy(CheckFor::Agent);

        for bad_psi in [
            (f32::NAN, 0.0),
            (0.0, f32::NAN),
            (f32::INFINITY, 0.0),
            (0.0, f32::NEG_INFINITY),
            (-0.1, 0.0),
            (0.0, -5.0),
        ] {
            let no_avail = linux_scope(
                ScopeKind::Host,
                32 * GIB,
                None,
                Some(bad_psi),
                None,
                Vec::new(),
            );
            assert_eq!(scope_pressure_level(&no_avail), None);
            assert_eq!(
                decide_capacity(&base_readings(vec![no_avail]), &policy).reasons[0].code,
                CheckReason::SensorUnavailable
            );

            let healthy_avail = linux_scope(
                ScopeKind::Host,
                32 * GIB,
                Some(16 * GIB),
                Some(bad_psi),
                Some(SwapReading { total: 0, used: 0 }),
                Vec::new(),
            );
            assert_eq!(
                scope_pressure_level(&healthy_avail),
                Some(PressureLevel::Normal)
            );
            let report = build_check_report(
                &base_readings(vec![healthy_avail]),
                Some(50 * GIB),
                &policy,
                &[],
            );
            assert_eq!(report.verdict, CheckVerdict::Go);
            assert_eq!(report.readings.psi_some_avg10, None);
            assert_eq!(report.readings.psi_full_avg10, None);
            validate_check_report(&report);
        }
    }

    #[test]
    fn multi_scope_cgroup_selection_and_sizing() {
        let policy = base_policy(CheckFor::Agent);
        let cg_path = PathBuf::from("/sys/fs/cgroup/app");

        // Healthy 256 GiB host + constrained 8 GiB cgroup -> HOLD naming cgroup.
        let host = linux_scope(
            ScopeKind::Host,
            256 * GIB,
            Some(200 * GIB),
            Some((0.0, 0.0)),
            Some(SwapReading {
                total: 16 * GIB,
                used: 0,
            }),
            vec!["host_note"],
        );
        let cg = linux_scope(
            ScopeKind::Cgroup(cg_path.clone()),
            8 * GIB,
            Some(256 * MIB),
            Some((15.0, 12.0)),
            Some(SwapReading { total: 0, used: 0 }),
            vec!["host_note", "cg_note"],
        );
        let readings = base_readings(vec![host.clone(), cg]);
        let eval = evaluate_capacity(&readings, &policy);
        assert_eq!(eval.verdict.verdict, CheckVerdict::Hold);
        assert_eq!(eval.representative_scope_index, Some(1));
        assert_eq!(eval.representative_pressure, Some(PressureLevel::Critical));
        assert_eq!(eval.degraded, vec!["host_note", "cg_note"]);
        assert!(
            eval.verdict.reasons[0]
                .message
                .contains(&format!("cgroup {}", cg_path.display()))
        );

        let report = build_check_report(
            &readings,
            Some(50 * GIB),
            &policy,
            &["cgroup_v1_unsupported"],
        );
        assert_eq!(report.readings.memory_scope, MemoryScopeDoc::Cgroup);
        assert_eq!(report.readings.memory_total_bytes, Some(8 * GIB));
        assert_eq!(
            report.degraded,
            vec!["cgroup_v1_unsupported", "host_note", "cg_note"]
        );
        validate_check_report(&report);

        // Sizing derived from smallest scope total (8 GiB container on 256 GiB host).
        let smallest = smallest_scope_total(&readings.scopes).expect("non-empty total");
        assert_eq!(smallest, 8 * GIB);
        let defaults = Config::defaults_for_ram_bytes(smallest);
        assert_eq!(defaults.slots.count, 1);
        assert_eq!(defaults.run.memory_bytes, 4 * GIB);
        assert_eq!(default_max_agents(smallest), 4);

        // GO selects scope with smallest available share.
        let cg_tighter = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/sys/fs/cgroup/tight")),
            8 * GIB,
            Some(4 * GIB), // 50% vs host 78%
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        );
        let go_eval = evaluate_capacity(&base_readings(vec![host.clone(), cg_tighter]), &policy);
        assert_eq!(go_eval.verdict.verdict, CheckVerdict::Go);
        assert_eq!(go_eval.representative_scope_index, Some(1));

        let cg_roomier = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/sys/fs/cgroup/roomy")),
            8 * GIB,
            Some(7 * GIB), // 87.5% vs host 78%
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        );
        let go_host = evaluate_capacity(&base_readings(vec![host, cg_roomier]), &policy);
        assert_eq!(go_host.verdict.verdict, CheckVerdict::Go);
        assert_eq!(go_host.representative_scope_index, Some(0));

        // Priority: Critical > Warning > SensorUnavailable.
        let unavail = linux_scope(ScopeKind::Host, 64 * GIB, None, None, None, Vec::new());
        let warn = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/warn")),
            16 * GIB,
            Some(GIB),
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        );
        let crit = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/crit")),
            32 * GIB,
            Some(GIB),
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        );
        let prio_eval = evaluate_capacity(&base_readings(vec![unavail, warn, crit]), &policy);
        assert_eq!(prio_eval.representative_scope_index, Some(2));
        assert_eq!(
            prio_eval.representative_pressure,
            Some(PressureLevel::Critical)
        );
    }

    #[test]
    fn tie_break_equal_share_prefers_smaller_total_then_earlier_index() {
        let policy = base_policy(CheckFor::Agent);
        let big = linux_scope(
            ScopeKind::Host,
            256 * GIB,
            Some(128 * GIB),
            Some((0.0, 0.0)),
            None,
            Vec::new(),
        );
        let small_a = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/a")),
            8 * GIB,
            Some(4 * GIB),
            Some((0.0, 0.0)),
            None,
            Vec::new(),
        );
        let small_b = linux_scope(
            ScopeKind::Cgroup(PathBuf::from("/b")),
            8 * GIB,
            Some(4 * GIB),
            Some((0.0, 0.0)),
            None,
            Vec::new(),
        );
        let eval = evaluate_capacity(&base_readings(vec![big, small_a, small_b]), &policy);
        assert_eq!(eval.representative_scope_index, Some(1));

        // GO with no available memory anywhere picks index 0.
        let m0 = macos_scope(32 * GIB, Some(PressureLevel::Normal), None);
        let m1 = macos_scope(8 * GIB, Some(PressureLevel::Normal), None);
        let m_eval = evaluate_capacity(&base_readings(vec![m0, m1]), &policy);
        assert_eq!(m_eval.representative_scope_index, Some(0));
    }

    #[test]
    fn disk_agent_and_slot_rules() {
        let healthy = linux_scope(
            ScopeKind::Host,
            32 * GIB,
            Some(16 * GIB),
            Some((0.0, 0.0)),
            Some(SwapReading { total: 0, used: 0 }),
            Vec::new(),
        );
        let mut policy = base_policy(CheckFor::Agent);

        // Disk above and equal -> GO; below -> HOLD DISK_FLOOR.
        let mut r = base_readings(vec![healthy.clone()]);
        r.disk_free_bytes = policy.disk_floor_bytes;
        assert_eq!(decide_capacity(&r, &policy).verdict, CheckVerdict::Go);

        r.disk_free_bytes = policy.disk_floor_bytes - 1;
        let v_disk = decide_capacity(&r, &policy);
        assert_eq!(v_disk.verdict, CheckVerdict::Hold);
        assert_eq!(v_disk.reasons[0].code, CheckReason::DiskFloor);

        // disk_free: None -> HOLD SENSOR_UNAVAILABLE + disk_free_unavailable, no DISK_FLOOR.
        let max_floor_policy = CheckPolicy {
            disk_floor_bytes: u64::MAX,
            ..policy
        };
        let r_none = build_check_report(
            &base_readings(vec![healthy.clone()]),
            None,
            &max_floor_policy,
            &[],
        );
        assert_eq!(r_none.verdict, CheckVerdict::Hold);
        assert_eq!(r_none.readings.disk_free_bytes, None);
        assert_eq!(r_none.degraded, vec!["disk_free_unavailable"]);
        assert!(
            r_none
                .reasons
                .iter()
                .all(|x| x.code != CheckReason::DiskFloor)
        );
        assert!(
            r_none
                .reasons
                .iter()
                .any(|x| x.code == CheckReason::SensorUnavailable)
        );
        validate_check_report(&r_none);

        // Agent limit: active < max -> GO; active == max -> HOLD AGENT_LIMIT.
        let mut r_agent = base_readings(vec![healthy.clone()]);
        r_agent.active_agents = policy.max_agents - 1;
        assert_eq!(decide_capacity(&r_agent, &policy).verdict, CheckVerdict::Go);
        r_agent.active_agents = policy.max_agents;
        let v_agent = decide_capacity(&r_agent, &policy);
        assert_eq!(v_agent.verdict, CheckVerdict::Hold);
        assert_eq!(v_agent.reasons[0].code, CheckReason::AgentLimit);

        // Slots for Agent: full slots and waiters never HOLD.
        let mut r_slots = base_readings(vec![healthy]);
        r_slots.slots = SlotCounts {
            active: 2,
            total: 2,
            waiting: 3,
        };
        assert_eq!(decide_capacity(&r_slots, &policy).verdict, CheckVerdict::Go);

        // Slots for Run: active >= total OR waiting > 0 holds.
        policy.target = CheckFor::Run;
        let v_full = decide_capacity(&r_slots, &policy);
        assert_eq!(v_full.verdict, CheckVerdict::Hold);
        assert_eq!(v_full.reasons[0].code, CheckReason::NoFreeSlot);

        r_slots.slots = SlotCounts {
            active: 0,
            total: 2,
            waiting: 1,
        };
        let v_waiting = decide_capacity(&r_slots, &policy);
        assert_eq!(v_waiting.verdict, CheckVerdict::Hold);
        assert_eq!(v_waiting.reasons[0].code, CheckReason::NoFreeSlot);

        r_slots.slots = SlotCounts {
            active: 1,
            total: 2,
            waiting: 0,
        };
        assert_eq!(decide_capacity(&r_slots, &policy).verdict, CheckVerdict::Go);
    }

    #[test]
    fn check_reports_validate_against_schema_all_modes() {
        let agent_policy = base_policy(CheckFor::Agent);
        let run_policy = base_policy(CheckFor::Run);

        let reports = vec![
            // macOS GO.
            build_check_report(
                &base_readings(vec![macos_scope(
                    16 * GIB,
                    Some(PressureLevel::Normal),
                    Some(SwapReading {
                        total: 0,
                        used: 3 * GIB,
                    }),
                )]),
                Some(129 * GIB),
                &agent_policy,
                &[],
            ),
            // macOS HOLD (warning + swap >= limit).
            build_check_report(
                &base_readings(vec![macos_scope(
                    16 * GIB,
                    Some(PressureLevel::Warning),
                    Some(SwapReading {
                        total: 16 * GIB,
                        used: 9_771_050_598,
                    }),
                )]),
                Some(41 * GIB),
                &agent_policy,
                &[],
            ),
            // macOS HOLD (sensor unavailable).
            build_check_report(
                &base_readings(vec![macos_scope(16 * GIB, None, None)]),
                Some(41 * GIB),
                &agent_policy,
                &[],
            ),
            // Linux GO.
            build_check_report(
                &base_readings(vec![linux_scope(
                    ScopeKind::Host,
                    32 * GIB,
                    Some(20 * GIB),
                    Some((0.2, 0.0)),
                    Some(SwapReading {
                        total: 4 * GIB,
                        used: 0,
                    }),
                    Vec::new(),
                )]),
                Some(100 * GIB),
                &run_policy,
                &[],
            ),
            // Linux HOLD swapless warning (swap_limit_bytes must be null).
            build_check_report(
                &base_readings(vec![linux_scope(
                    ScopeKind::Host,
                    32 * GIB,
                    Some(2 * GIB),
                    Some((12.0, 0.0)),
                    Some(SwapReading { total: 0, used: 0 }),
                    Vec::new(),
                )]),
                Some(100 * GIB),
                &agent_policy,
                &[],
            ),
            // Linux GO degraded.
            build_check_report(
                &base_readings(vec![linux_scope(
                    ScopeKind::Host,
                    32 * GIB,
                    Some(20 * GIB),
                    None,
                    Some(SwapReading { total: 0, used: 0 }),
                    vec!["psi_unavailable"],
                )]),
                Some(100 * GIB),
                &agent_policy,
                &["cgroup_v1_unsupported"],
            ),
            // Empty scopes + missing disk sensor.
            build_check_report(&base_readings(Vec::new()), None, &agent_policy, &[]),
        ];

        assert_eq!(reports[4].readings.swap_limit_bytes, None);
        assert_eq!(reports[6].readings.memory_scope, MemoryScopeDoc::Host);
        assert_eq!(reports[6].readings.memory_total_bytes, None);
        assert_eq!(reports[6].verdict, CheckVerdict::Hold);

        for report in &reports {
            validate_check_report(report);
        }
    }
}
