//! Plan creation, serialization, and narrowing intersection (sections 3.5.7 and P5).

use std::collections::{HashMap, HashSet};
use std::io;

use runleash_core::reason::{PruneApplyResult, PruneDecision, PruneReason};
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
    validate_plan_item_ids(&report.items)?;
    Ok(report)
}

fn validate_plan_item_ids(items: &[PruneItemDoc]) -> io::Result<()> {
    let mut seen = HashSet::with_capacity(items.len());
    for item in items {
        if item.id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "prune plan contains an item with an empty id",
            ));
        }
        if !seen.insert(item.id.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("prune plan contains duplicate item id `{}`", item.id),
            ));
        }
    }
    Ok(())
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

/// Result of intersecting a fresh scan with a saved plan for `prune --apply --plan`
/// (invariant P5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PlanNarrowResult {
    /// Narrowed report where only unchanged items that are `REMOVE` in both `fresh` and
    /// `saved` remain `REMOVE`.
    pub report: PruneReport,
    /// True if at least one item that was `REMOVE` in the saved plan changed, became
    /// `KEEP`, or disappeared in the fresh scan (requiring exit code 1 per section 3.2).
    pub any_saved_selected_refused: bool,
}

/// Intersects a fresh scan with a saved plan so a plan can only narrow deletions (invariant P5).
///
/// An item remains `REMOVE` only if:
/// - it is `REMOVE` in `fresh`,
/// - it is present as `REMOVE` in `saved` (matched by `id` or primary `path`), and
/// - its `path`, `path_b64`, `kind`, and every directory's `(path, path_b64, device, inode, mtime_ns)` match `saved`.
///
/// Any item altered or added since `saved` is refused with `CHANGED_SINCE_PLAN`.
pub fn intersect_with_plan(fresh: &PruneReport, saved: &PruneReport) -> io::Result<PruneReport> {
    let narrowed = intersect_with_plan_inner(fresh, saved, false)?;
    Ok(narrowed.report)
}

/// Intersects a fresh scan with a saved plan for `--apply --plan`, marking every
/// `saved` `REMOVE` item that changed, became `KEEP`, or disappeared as `refused`
/// so `--apply` reports it and exits with code 1 (sections 3.2 and 3.5.7; P5).
pub fn intersect_with_plan_for_apply(
    fresh: &PruneReport,
    saved: &PruneReport,
) -> io::Result<PlanNarrowResult> {
    intersect_with_plan_inner(fresh, saved, true)
}

fn intersect_with_plan_inner(
    fresh: &PruneReport,
    saved: &PruneReport,
    for_apply: bool,
) -> io::Result<PlanNarrowResult> {
    if fresh.schema != PRUNE_SCHEMA_V1 || saved.schema != PRUNE_SCHEMA_V1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "plan schema mismatch",
        ));
    }
    validate_plan_item_ids(&saved.items)?;

    let mut saved_by_id: HashMap<&str, &PruneItemDoc> = HashMap::new();
    let mut saved_by_path: HashMap<&str, &PruneItemDoc> = HashMap::new();
    for item in &saved.items {
        saved_by_id.insert(item.id.as_str(), item);
        saved_by_path.insert(item.path.as_str(), item);
    }

    let mut matched_saved_ids: HashSet<String> = HashSet::new();
    let mut any_saved_selected_refused = false;
    let mut result_items = Vec::with_capacity(fresh.items.len());

    for fresh_item in &fresh.items {
        let mut item = fresh_item.clone();
        let matched = saved_by_id
            .get(item.id.as_str())
            .or_else(|| saved_by_path.get(item.path.as_str()))
            .copied();

        if let Some(saved_item) = matched {
            matched_saved_ids.insert(saved_item.id.clone());
        }

        if item.decision != PruneDecision::Remove {
            if for_apply
                && matched.is_some_and(|saved_item| saved_item.decision == PruneDecision::Remove)
            {
                item.result = Some(PruneApplyResult::Refused);
                any_saved_selected_refused = true;
            }
            result_items.push(item);
            continue;
        }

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
                    if for_apply {
                        item.result = Some(PruneApplyResult::Refused);
                        any_saved_selected_refused = true;
                    }
                } else if saved_item.path != item.path || saved_item.path_b64 != item.path_b64 {
                    item.decision = PruneDecision::Keep;
                    item.reasons.push(PruneReasonEntry {
                        code: PruneReason::ChangedSincePlan,
                        message: "item path changed since saved plan".to_owned(),
                    });
                    if for_apply {
                        item.result = Some(PruneApplyResult::Refused);
                        any_saved_selected_refused = true;
                    }
                } else if !directories_unchanged(&item.directories, &saved_item.directories) {
                    item.decision = PruneDecision::Keep;
                    item.reasons.push(PruneReasonEntry {
                        code: PruneReason::ChangedSincePlan,
                        message:
                            "item directory identity or modification time changed since saved plan"
                                .to_owned(),
                    });
                    if for_apply {
                        item.result = Some(PruneApplyResult::Refused);
                        any_saved_selected_refused = true;
                    }
                }
            }
        }

        result_items.push(item);
    }

    // Any item marked REMOVE in the saved plan that is absent from the fresh scan
    // (for example, added by hand to the plan file, deleted externally, or its parent
    // replaced by a symlink) must never be deleted and must be reported as refused.
    if for_apply {
        for saved_item in &saved.items {
            if saved_item.decision == PruneDecision::Remove
                && !matched_saved_ids.contains(&saved_item.id)
            {
                let mut missing = saved_item.clone();
                missing.decision = PruneDecision::Keep;
                missing.reasons.push(PruneReasonEntry {
                    code: PruneReason::ChangedSincePlan,
                    message: "item from saved plan is no longer present or valid in fresh scan"
                        .to_owned(),
                });
                missing.result = Some(PruneApplyResult::Refused);
                any_saved_selected_refused = true;
                result_items.push(missing);
            }
        }
    }

    let totals = compute_totals(&result_items, fresh.totals.measured_freed_bytes);
    Ok(PlanNarrowResult {
        report: PruneReport {
            schema: PRUNE_SCHEMA_V1.to_owned(),
            mode: fresh.mode,
            roots: fresh.roots.clone(),
            items: result_items,
            totals,
            limitations: fresh.limitations.clone(),
            warnings: fresh.warnings.clone(),
        },
        any_saved_selected_refused,
    })
}

fn directories_unchanged(fresh: &[PruneDirDoc], saved: &[PruneDirDoc]) -> bool {
    if fresh.is_empty() || fresh.len() != saved.len() {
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
    fn intersect_for_apply_refuses_added_or_altered_plan_items_p5() {
        let mut tampered_saved = sample_report(vec![
            sample_item("a", "/code/a/.venv", 100, PruneDecision::Remove),
            sample_item("fake", "/code/important", 100, PruneDecision::Remove),
            sample_item("kept", "/code/k/.venv", 100, PruneDecision::Remove),
        ]);
        // Also alter inode on item "b" in saved plan.
        let mut altered = sample_item("b", "/code/b/.venv", 100, PruneDecision::Remove);
        altered.directories[0].inode = 9999;
        tampered_saved.items.push(altered);

        let mut kept_fresh = sample_item("kept", "/code/k/.venv", 100, PruneDecision::Keep);
        kept_fresh.reasons.push(PruneReasonEntry {
            code: PruneReason::Kept,
            message: "protected".to_owned(),
        });
        let fresh = sample_report(vec![
            sample_item("a", "/code/a/.venv", 100, PruneDecision::Remove),
            sample_item("b", "/code/b/.venv", 100, PruneDecision::Remove),
            kept_fresh,
        ]);

        let narrowed = intersect_with_plan_for_apply(&fresh, &tampered_saved).unwrap();
        assert!(narrowed.any_saved_selected_refused);
        assert_eq!(narrowed.report.totals.remove_count, 1);
        assert_eq!(narrowed.report.items[0].id, "a");
        assert_eq!(narrowed.report.items[0].decision, PruneDecision::Remove);

        let b = narrowed.report.items.iter().find(|i| i.id == "b").unwrap();
        assert_eq!(b.decision, PruneDecision::Keep);
        assert_eq!(b.result, Some(PruneApplyResult::Refused));

        let k = narrowed
            .report
            .items
            .iter()
            .find(|i| i.id == "kept")
            .unwrap();
        assert_eq!(k.decision, PruneDecision::Keep);
        assert_eq!(k.result, Some(PruneApplyResult::Refused));

        let fake = narrowed
            .report
            .items
            .iter()
            .find(|i| i.id == "fake")
            .unwrap();
        assert_eq!(fake.decision, PruneDecision::Keep);
        assert_eq!(fake.result, Some(PruneApplyResult::Refused));
        assert!(
            fake.reasons
                .iter()
                .any(|r| r.code == PruneReason::ChangedSincePlan)
        );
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

    #[test]
    fn deserialize_plan_rejects_empty_and_duplicate_item_ids() {
        let empty_id_report = sample_report(vec![sample_item(
            "",
            "/code/a/.venv",
            100,
            PruneDecision::Remove,
        )]);
        let empty_json = serialize_plan(&empty_id_report).unwrap();
        let err = deserialize_plan(&empty_json).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("empty id"));

        let dup_id_report = sample_report(vec![
            sample_item("dup-1", "/code/a/.venv", 100, PruneDecision::Remove),
            sample_item("dup-1", "/code/b/.venv", 200, PruneDecision::Remove),
        ]);
        let dup_json = serialize_plan(&dup_id_report).unwrap();
        let err = deserialize_plan(&dup_json).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("duplicate item id"));

        // Direct intersection without deserialize_plan also rejects invalid saved ids.
        let fresh = sample_report(vec![sample_item(
            "a",
            "/code/a/.venv",
            100,
            PruneDecision::Remove,
        )]);
        assert!(intersect_with_plan_for_apply(&fresh, &empty_id_report).is_err());
        assert!(intersect_with_plan_for_apply(&fresh, &dup_id_report).is_err());
    }
}
