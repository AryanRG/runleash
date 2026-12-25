//! Append-only JSONL journal record encoding, folding, and recovery state helpers
//! (sections 3.5.7 and 3.5.8).

use std::collections::BTreeMap;
use std::io;

use runleash_core::reason::PruneApplyResult;
use runleash_core::traits::{JournalDirEntry, JournalRecord, JournalRecordKind};

/// Parses a single JSONL journal line into a `JournalRecord`.
pub fn decode_record(line: &str) -> io::Result<JournalRecord> {
    serde_json::from_str(line).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Serializes a `JournalRecord` into a single JSONL line (without trailing newline).
pub fn encode_record(record: &JournalRecord) -> io::Result<String> {
    serde_json::to_string(record).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Maps a final [`JournalRecordKind`] to the `runleash.prune/v1` receipt `result`
/// field (section 3.5.7).
#[must_use]
pub const fn final_kind_to_apply_result(kind: JournalRecordKind) -> Option<PruneApplyResult> {
    match kind {
        JournalRecordKind::Done => Some(PruneApplyResult::Removed),
        JournalRecordKind::Aborted => Some(PruneApplyResult::Refused),
        JournalRecordKind::Restored => Some(PruneApplyResult::Restored),
        JournalRecordKind::RestoreBlocked | JournalRecordKind::Failed => {
            Some(PruneApplyResult::Failed)
        }
        JournalRecordKind::Renaming | JournalRecordKind::Deleting | JournalRecordKind::Worktree => {
            None
        }
    }
}

/// Returns the severity rank of a `RENAMING` recovery outcome for multi-directory
/// items: `FAILED` > `RESTORE_BLOCKED` > `RESTORED` > `ABORTED` (section 3.5.7).
#[must_use]
pub const fn recovery_severity_rank(kind: JournalRecordKind) -> u8 {
    match kind {
        JournalRecordKind::Aborted => 0,
        JournalRecordKind::Restored => 1,
        JournalRecordKind::RestoreBlocked => 2,
        JournalRecordKind::Failed => 3,
        JournalRecordKind::Done => 0,
        JournalRecordKind::Renaming | JournalRecordKind::Deleting | JournalRecordKind::Worktree => {
            3
        }
    }
}

/// Combines per-directory `RENAMING` recovery outcomes using the section 3.5.7
/// severity precedence (`FAILED` > `RESTORE_BLOCKED` > `RESTORED` > `ABORTED`).
#[must_use]
pub fn most_severe_recovery_kind(kinds: &[JournalRecordKind]) -> JournalRecordKind {
    let mut best = JournalRecordKind::Aborted;
    for &k in kinds {
        if recovery_severity_rank(k) > recovery_severity_rank(best) {
            best = k;
        }
    }
    best
}

/// Folded view across one or more append-only JSONL journal files, keyed by
/// `(apply_id, item_id)`.
///
/// A closing final record always supersedes any non-final record for the same key,
/// making recovery state independent of file iteration order across multiple apply
/// journal files.
#[derive(Clone, Debug, Default)]
pub struct JournalIndex {
    latest: BTreeMap<(String, String), JournalRecord>,
}

impl JournalIndex {
    /// Creates an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts one parsed [`JournalRecord`] using monotonic state precedence:
    /// - Any final record closes the `(apply_id, item_id)` item permanently.
    /// - Among non-final records, `Deleting` and `Worktree` supersede `Renaming`.
    /// - Among cumulative `Renaming` records, the record with at least as many
    ///   directories supersedes earlier ones.
    pub fn insert(&mut self, record: JournalRecord) {
        let key = (record.apply_id.clone(), record.item_id.clone());
        match self.latest.get(&key) {
            None => {
                self.latest.insert(key, record);
            }
            Some(existing) => {
                if existing.kind.is_final() {
                    // Once closed with a final record, a non-final record from another file
                    // must never reopen the item.
                    return;
                }
                if record.kind.is_final() {
                    self.latest.insert(key, record);
                    return;
                }
                let replace = match (existing.kind, record.kind) {
                    (JournalRecordKind::Renaming, JournalRecordKind::Deleting)
                    | (JournalRecordKind::Renaming, JournalRecordKind::Worktree) => true,
                    (JournalRecordKind::Deleting, JournalRecordKind::Renaming)
                    | (JournalRecordKind::Worktree, JournalRecordKind::Renaming) => false,
                    (JournalRecordKind::Renaming, JournalRecordKind::Renaming) => {
                        record.directories.len() >= existing.directories.len()
                    }
                    _ => true,
                };
                if replace {
                    self.latest.insert(key, record);
                }
            }
        }
    }

    /// Parses all non-empty lines from a JSONL document into this index, returning
    /// `(1_based_line_number, error)` for any malformed line.
    pub fn ingest_jsonl(&mut self, content: &str) -> Vec<(usize, io::Error)> {
        let mut errors = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match decode_record(trimmed) {
                Ok(rec) => self.insert(rec),
                Err(err) => errors.push((idx + 1, err)),
            }
        }
        errors
    }

    /// Returns the latest non-final record for every interrupted `(apply_id, item_id)` pair.
    #[must_use]
    pub fn unfinished(&self) -> Vec<JournalRecord> {
        self.latest
            .values()
            .filter(|rec| !rec.kind.is_final())
            .cloned()
            .collect()
    }

    /// Returns every closed record whose final state is `RESTORE_BLOCKED` or `FAILED`
    /// (which may have left trash directories on disk to report on later scans).
    #[must_use]
    pub fn leftover_trash_records(&self) -> Vec<&JournalRecord> {
        self.latest
            .values()
            .filter(|rec| {
                matches!(
                    rec.kind,
                    JournalRecordKind::RestoreBlocked | JournalRecordKind::Failed
                )
            })
            .collect()
    }

    /// Returns all folded latest records keyed by `(apply_id, item_id)`.
    #[must_use]
    pub fn latest_records(&self) -> &BTreeMap<(String, String), JournalRecord> {
        &self.latest
    }
}

/// Formats a human-readable warning for an interrupted (non-final) journal item.
#[must_use]
pub fn format_interrupted_warning(rec: &JournalRecord) -> String {
    let paths: Vec<String> = rec
        .directories
        .iter()
        .map(|d| d.original_path.to_string_lossy().into_owned())
        .collect();
    format!(
        "interrupted prune apply `{}` item `{}` (state {:?}): {} (run `prune --apply` over all affected roots to recover)",
        rec.apply_id,
        rec.item_id,
        rec.kind,
        paths.join(", ")
    )
}

/// Formats a warning for a remaining trash directory from a `RESTORE_BLOCKED` or `FAILED`
/// record, always naming both the trash path and its original path (section 3.5.7).
#[must_use]
pub fn format_leftover_trash_warning(rec: &JournalRecord, dir: &JournalDirEntry) -> Option<String> {
    let trash = dir.trash_path.as_ref()?;
    Some(format!(
        "remaining trash directory `{}` (original `{}`) from {:?} apply `{}`",
        trash.to_string_lossy(),
        dir.original_path.to_string_lossy(),
        rec.kind,
        rec.apply_id
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use runleash_core::traits::FileId;

    use super::*;

    fn dir_entry(orig: &str, trash: Option<&str>, ino: u64) -> JournalDirEntry {
        JournalDirEntry {
            original_path: PathBuf::from(orig),
            trash_path: trash.map(PathBuf::from),
            id: FileId {
                device: 1,
                inode: ino,
            },
        }
    }

    fn make_record(
        apply_id: &str,
        item_id: &str,
        kind: JournalRecordKind,
        dirs: Vec<JournalDirEntry>,
    ) -> JournalRecord {
        JournalRecord {
            apply_id: apply_id.to_owned(),
            item_id: item_id.to_owned(),
            kind,
            timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
            directories: dirs,
            worktree_branch: None,
            worktree_git_dir: None,
            message: None,
        }
    }

    #[test]
    fn final_record_closes_item_regardless_of_file_order() {
        let mut index = JournalIndex::new();
        let d = dir_entry("/code/a/.venv", Some("/code/a/.runleash-trash-1"), 10);

        // Even if the closing record from a later file is ingested before the earlier file's
        // non-final record, the item stays closed.
        index.insert(make_record(
            "apply-1",
            "item-1",
            JournalRecordKind::Restored,
            vec![d.clone()],
        ));
        index.insert(make_record(
            "apply-1",
            "item-1",
            JournalRecordKind::Renaming,
            vec![d],
        ));
        assert!(index.unfinished().is_empty());
    }

    #[test]
    fn deleting_and_cumulative_renaming_precedence() {
        let mut index = JournalIndex::new();
        let d1 = dir_entry("/code/a/node_modules", Some("/code/a/.runleash-trash-1"), 1);
        let d2 = dir_entry("/code/b/node_modules", Some("/code/b/.runleash-trash-2"), 2);

        index.insert(make_record(
            "apply-1",
            "ws",
            JournalRecordKind::Renaming,
            vec![d1.clone()],
        ));
        index.insert(make_record(
            "apply-1",
            "ws",
            JournalRecordKind::Renaming,
            vec![d1.clone(), d2.clone()],
        ));
        // A shorter renaming record cannot regress a cumulative one.
        index.insert(make_record(
            "apply-1",
            "ws",
            JournalRecordKind::Renaming,
            vec![d1.clone()],
        ));
        let unfinished = index.unfinished();
        assert_eq!(unfinished.len(), 1);
        assert_eq!(unfinished[0].directories.len(), 2);

        index.insert(make_record(
            "apply-1",
            "ws",
            JournalRecordKind::Deleting,
            vec![d1.clone(), d2],
        ));
        // Renaming cannot regress Deleting.
        index.insert(make_record(
            "apply-1",
            "ws",
            JournalRecordKind::Renaming,
            vec![d1],
        ));
        let unfinished = index.unfinished();
        assert_eq!(unfinished.len(), 1);
        assert_eq!(unfinished[0].kind, JournalRecordKind::Deleting);
    }

    #[test]
    fn recovery_severity_precedence_matches_spec() {
        assert_eq!(
            most_severe_recovery_kind(&[JournalRecordKind::Aborted]),
            JournalRecordKind::Aborted
        );
        assert_eq!(
            most_severe_recovery_kind(&[JournalRecordKind::Aborted, JournalRecordKind::Restored]),
            JournalRecordKind::Restored
        );
        assert_eq!(
            most_severe_recovery_kind(&[
                JournalRecordKind::Restored,
                JournalRecordKind::RestoreBlocked
            ]),
            JournalRecordKind::RestoreBlocked
        );
        assert_eq!(
            most_severe_recovery_kind(&[
                JournalRecordKind::Aborted,
                JournalRecordKind::Restored,
                JournalRecordKind::RestoreBlocked,
                JournalRecordKind::Failed,
            ]),
            JournalRecordKind::Failed
        );
    }

    #[test]
    fn jsonl_round_trip_and_corrupt_line_reporting() {
        let d = dir_entry("/code/a/.venv", Some("/code/a/.runleash-trash-1"), 42);
        let rec = make_record("apply-2", "item-x", JournalRecordKind::Renaming, vec![d]);
        let line = encode_record(&rec).unwrap();
        let text = format!("{line}\nnot-json\n\n");

        let mut index = JournalIndex::new();
        let errs = index.ingest_jsonl(&text);
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].0, 2);
        assert_eq!(index.unfinished(), vec![rec]);
    }

    use proptest::prelude::*;

    fn arb_kind() -> impl Strategy<Value = JournalRecordKind> {
        prop_oneof![
            Just(JournalRecordKind::Renaming),
            Just(JournalRecordKind::Deleting),
            Just(JournalRecordKind::Worktree),
            Just(JournalRecordKind::Done),
            Just(JournalRecordKind::Aborted),
            Just(JournalRecordKind::Restored),
            Just(JournalRecordKind::RestoreBlocked),
            Just(JournalRecordKind::Failed),
        ]
    }

    fn arb_dir_entry() -> impl Strategy<Value = JournalDirEntry> {
        (0u64..8, any::<bool>()).prop_map(|(ino, has_trash)| JournalDirEntry {
            original_path: PathBuf::from(format!("/code/pkg-{ino}/node_modules")),
            trash_path: has_trash
                .then(|| PathBuf::from(format!("/code/pkg-{ino}/.runleash-trash-{ino}"))),
            id: FileId {
                device: 1,
                inode: ino,
            },
        })
    }

    fn arb_record() -> impl Strategy<Value = JournalRecord> {
        (
            prop::sample::select(vec!["apply-1", "apply-2", "apply-3"]),
            prop::sample::select(vec!["item-a", "item-b", "item-c"]),
            arb_kind(),
            prop::collection::vec(arb_dir_entry(), 0..4),
        )
            .prop_map(|(apply_id, item_id, kind, dirs)| make_record(apply_id, item_id, kind, dirs))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn prop_journal_fold_is_deterministic_and_preserves_final_record_invariants(
            records in prop::collection::vec(arb_record(), 0..40)
        ) {
            let mut idx_a = JournalIndex::new();
            let mut idx_b = JournalIndex::new();
            for rec in &records {
                idx_a.insert(rec.clone());
                idx_b.insert(rec.clone());
            }

            // Deterministic folding across identical runs.
            prop_assert_eq!(idx_a.latest_records(), idx_b.latest_records());
            prop_assert_eq!(idx_a.unfinished(), idx_b.unfinished());

            // Check per-key invariants against the input sequence.
            let mut keys: std::collections::BTreeSet<(String, String)> =
                std::collections::BTreeSet::new();
            for rec in &records {
                keys.insert((rec.apply_id.clone(), rec.item_id.clone()));
            }

            for key in keys {
                let per_key: Vec<&JournalRecord> = records
                    .iter()
                    .filter(|r| r.apply_id == key.0 && r.item_id == key.1)
                    .collect();
                let folded = idx_a
                    .latest_records()
                    .get(&key)
                    .expect("seen key must exist in index");

                if let Some(first_final) = per_key.iter().find(|r| r.kind.is_final()) {
                    // Once closed with a final record, no subsequent record may reopen
                    // or replace it, and it must never appear in `unfinished()`.
                    prop_assert!(folded.kind.is_final());
                    prop_assert_eq!(folded, *first_final);
                    prop_assert!(
                        !idx_a
                            .unfinished()
                            .iter()
                            .any(|u| u.apply_id == key.0 && u.item_id == key.1)
                    );
                    let expected_leftover = matches!(
                        first_final.kind,
                        JournalRecordKind::RestoreBlocked | JournalRecordKind::Failed
                    );
                    prop_assert_eq!(
                        idx_a
                            .leftover_trash_records()
                            .iter()
                            .any(|r| r.apply_id == key.0 && r.item_id == key.1),
                        expected_leftover
                    );
                } else {
                    // Without a final record, the key remains unfinished.
                    prop_assert!(!folded.kind.is_final());
                    prop_assert!(
                        idx_a
                            .unfinished()
                            .iter()
                            .any(|u| u.apply_id == key.0 && u.item_id == key.1)
                    );
                    let saw_del_or_wt = per_key.iter().any(|r| {
                        matches!(
                            r.kind,
                            JournalRecordKind::Deleting | JournalRecordKind::Worktree
                        )
                    });
                    if saw_del_or_wt {
                        // Renaming can never regress Deleting or Worktree.
                        prop_assert_ne!(folded.kind, JournalRecordKind::Renaming);
                    } else {
                        // Only Renaming records: cumulative directory count is non-decreasing.
                        let max_dirs = per_key
                            .iter()
                            .map(|r| r.directories.len())
                            .max()
                            .unwrap_or(0);
                        prop_assert_eq!(folded.kind, JournalRecordKind::Renaming);
                        prop_assert_eq!(folded.directories.len(), max_dirs);
                    }
                }
            }

            // Round-tripping through JSONL with interleaved corrupt lines must yield
            // the exact same folded state without panicking.
            let mut jsonl = String::new();
            for (i, rec) in records.iter().enumerate() {
                let line = encode_record(rec).expect("encode record");
                jsonl.push_str(&line);
                jsonl.push('\n');
                if i % 5 == 0 {
                    jsonl.push_str("{corrupt json line\n\n");
                }
            }
            let mut from_jsonl = JournalIndex::new();
            let _errs = from_jsonl.ingest_jsonl(&jsonl);
            prop_assert_eq!(from_jsonl.latest_records(), idx_a.latest_records());
        }

        #[test]
        fn prop_ingest_jsonl_never_panics_on_arbitrary_utf8(text in "\\PC{0,300}") {
            let mut idx = JournalIndex::new();
            let _ = idx.ingest_jsonl(&text);
            let _ = idx.unfinished();
            let _ = idx.leftover_trash_records();
        }

        #[test]
        fn prop_most_severe_recovery_kind_is_order_independent(
            kinds in prop::collection::vec(
                prop_oneof![
                    Just(JournalRecordKind::Aborted),
                    Just(JournalRecordKind::Restored),
                    Just(JournalRecordKind::RestoreBlocked),
                    Just(JournalRecordKind::Failed),
                ],
                1..20
            )
        ) {
            let mut reversed = kinds.clone();
            reversed.reverse();
            let forward_res = most_severe_recovery_kind(&kinds);
            let reverse_res = most_severe_recovery_kind(&reversed);
            prop_assert_eq!(forward_res, reverse_res);
            for k in &kinds {
                prop_assert!(recovery_severity_rank(forward_res) >= recovery_severity_rank(*k));
            }
        }
    }
}
