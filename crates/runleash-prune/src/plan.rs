//! Plan creation, serialization, and narrowing intersection (sections 3.5.7 and P5).

use std::collections::HashMap;
use std::io;

use runleash_core::reason::{PruneDecision, PruneReason};
use runleash_core::schema::PRUNE_SCHEMA_V1;
use runleash_core::schema::prune::{
    PruneDirDoc, PruneItemDoc, PruneReasonEntry, PruneReport, PruneTotalsDoc,
};

/// Serializes a `PruneReport` (`runleash.prune/v1`) as pretty JSON for `--save-plan`.
pub fn serialize_plan(plan: &PruneReport) -> io::Result<String> {
    if plan.schema != PRUNE_SCHEMA_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unexpected prune schema `{}`", plan.schema),
        ));
    }
    serde_json::to_string_pretty(plan)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Parses and validates a saved `runleash.prune/v1` plan JSON document.
pub fn deserialize_plan(json: &str) -> io::Result<PruneReport> {
    let report: PruneReport = serde_json::from_str(json)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if report.schema != PRUNE_SCHEMA_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported prune plan schema `{}`, expected `{PRUNE_SCHEMA_V1}`",
                report.schema
            ),
        ));
    }
    Ok(report)
}

/// Recomputes `PruneTotalsDoc` from a slice of `PruneItemDoc` entries.
#[must_use]
pub fn compute_totals(items: &[PruneItemDoc], measured_freed_bytes: Option<i64>) -> PruneTotalsDoc {
    let mut remove_count = 0usize;
    let mut keep_count = 0usize;
    let mut remove_allocated_bytes = 0u64;
    let mut keep_allocated_bytes = 0u64;

    for item in items {
        match item.decision {
            PruneDecision::Remove => {
                remove_count += 1;
                remove_allocated_bytes =
                    remove_allocated_bytes.saturating_add(item.allocated_bytes);
            }
            PruneDecision::Keep => {
                keep_count += 1;
                keep_allocated_bytes = keep_allocated_bytes.saturating_add(item.allocated_bytes);
            }
        }
    }

    PruneTotalsDoc {
        candidate_count: items.len(),
        remove_count,
        keep_count,
        remove_allocated_bytes,
        keep_allocated_bytes,
        measured_freed_bytes,
    }
}

/// Intersects a fresh scan with a saved plan so a plan can only narrow deletions (invariant P5).
///
/// An item remains `REMOVE` only if:
/// - it is `REMOVE` in `fresh`,
/// - it is present as `REMOVE` in `saved` (matched by `id` or primary `path`), and
/// - its `kind` and every directory's `(path, path_b64, device, inode, mtime_ns)` match `saved`.
///
/// Any item altered or added since `saved` is refused with `CHANGED_SINCE_PLAN`.
pub fn intersect_with_plan(fresh: &PruneReport, saved: &PruneReport) -> io::Result<PruneReport> {
    if fresh.schema != PRUNE_SCHEMA_V1 || saved.schema != PRUNE_SCHEMA_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "plan schema mismatch",
        ));
    }

    let mut saved_by_id: HashMap<&str, &PruneItemDoc> = HashMap::new();
    let mut saved_by_path: HashMap<&str, &PruneItemDoc> = HashMap::new();
    for item in &saved.items {
        saved_by_id.insert(item.id.as_str(), item);
        saved_by_path.insert(item.path.as_str(), item);
    }

    let mut result_items = Vec::with_capacity(fresh.items.len());
    for fresh_item in &fresh.items {
        let mut item = fresh_item.clone();
        if item.decision != PruneDecision::Remove {
            result_items.push(item);
            continue;
        }

        let matched = saved_by_id
            .get(item.id.as_str())
            .or_else(|| saved_by_path.get(item.path.as_str()))
            .copied();

        match matched {
            None => {
                item.decision = PruneDecision::Keep;
                item.reasons.push(PruneReasonEntry {
                    code: PruneReason::ChangedSincePlan,
                    message: "item was not present in the saved plan".to_owned(),
                });
            }
            Some(saved_item) if saved_item.decision != PruneDecision::Remove => {
                item.decision = PruneDecision::Keep;
                item.reasons.push(PruneReasonEntry {
                    code: PruneReason::ChangedSincePlan,
                    message: "item was marked KEEP in the saved plan".to_owned(),
                });
            }
            Some(saved_item) => {
                if saved_item.kind != item.kind {
                    item.decision = PruneDecision::Keep;
                    item.reasons.push(PruneReasonEntry {
                        code: PruneReason::ChangedSincePlan,
                        message: format!(
                            "item kind changed from `{}` to `{}` since saved plan",
                            saved_item.kind, item.kind
                        ),
                    });
                } else if !directories_unchanged(&item.directories, &saved_item.directories) {
                    item.decision = PruneDecision::Keep;
                    item.reasons.push(PruneReasonEntry {
                        code: PruneReason::ChangedSincePlan,
                        message:
                            "item directory identity or modification time changed since saved plan"
                                .to_owned(),
                    });
                }
            }
        }

        result_items.push(item);
    }

    let totals = compute_totals(&result_items, fresh.totals.measured_freed_bytes);
    Ok(PruneReport {
        schema: PRUNE_SCHEMA_V1.to_owned(),
        mode: fresh.mode,
        roots: fresh.roots.clone(),
        items: result_items,
        totals,
        limitations: fresh.limitations.clone(),
        warnings: fresh.warnings.clone(),
    })
}

fn directories_unchanged(fresh: &[PruneDirDoc], saved: &[PruneDirDoc]) -> bool {
    if fresh.len() != saved.len() {
        return false;
    }
    let mut f_sorted: Vec<&PruneDirDoc> = fresh.iter().collect();
    let mut s_sorted: Vec<&PruneDirDoc> = saved.iter().collect();
    f_sorted.sort_by(|a, b| a.path.cmp(&b.path));
    s_sorted.sort_by(|a, b| a.path.cmp(&b.path));
    f_sorted == s_sorted
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::reason::ArtifactKind;
    use runleash_core::schema::prune::PruneModeDoc;

    fn sample_item(id: &str, path: &str, mtime_ns: i128, decision: PruneDecision) -> PruneItemDoc {
        PruneItemDoc {
            id: id.to_owned(),
            path: path.to_owned(),
            path_b64: None,
            kind: ArtifactKind::Venv,
            decision,
            reasons: Vec::new(),
            allocated_bytes: 2048,
            last_activity: None,
            directories: vec![PruneDirDoc {
                path: path.to_owned(),
                path_b64: None,
                device: 1,
                inode: 42,
                mtime_ns,
            }],
            repository: None,
            rebuild: None,
            result: None,
        }
    }

    fn sample_report(items: Vec<PruneItemDoc>) -> PruneReport {
        let totals = compute_totals(&items, None);
        PruneReport {
            schema: PRUNE_SCHEMA_V1.to_owned(),
            mode: PruneModeDoc::DryRun,
            roots: vec!["/code".to_owned()],
            items,
            totals,
            limitations: Vec::new(),
            warnings: Vec::new(),
        }
    }

    #[test]
    fn intersect_with_plan_only_narrows_and_detects_changed_items() {
        let saved = sample_report(vec![
            sample_item("a", "/code/a/.venv", 100, PruneDecision::Remove),
            sample_item("b", "/code/b/.venv", 200, PruneDecision::Remove),
            sample_item("c", "/code/c/.venv", 300, PruneDecision::Keep),
        ]);
        let fresh = sample_report(vec![
            sample_item("a", "/code/a/.venv", 100, PruneDecision::Remove),
            sample_item("b", "/code/b/.venv", 999, PruneDecision::Remove), // mtime changed
            sample_item("c", "/code/c/.venv", 300, PruneDecision::Remove), // was KEEP in saved
            sample_item("d", "/code/d/.venv", 400, PruneDecision::Remove), // added since saved
        ]);

        let out = intersect_with_plan(&fresh, &saved).unwrap();
        assert_eq!(out.totals.remove_count, 1);
        assert_eq!(out.totals.keep_count, 3);
        assert_eq!(out.items[0].decision, PruneDecision::Remove);
        for refused in &out.items[1..] {
            assert_eq!(refused.decision, PruneDecision::Keep);
            assert!(
                refused
                    .reasons
                    .iter()
                    .any(|r| r.code == PruneReason::ChangedSincePlan)
            );
        }
    }

    #[test]
    fn plan_round_trips_json() {
        let report = sample_report(vec![sample_item(
            "a",
            "/code/a/.venv",
            100,
            PruneDecision::Remove,
        )]);
        let json = serialize_plan(&report).unwrap();
        let parsed = deserialize_plan(&json).unwrap();
        assert_eq!(parsed, report);
    }
}
