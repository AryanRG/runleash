//! Process tree tracking and session confirmation rules (section 4.5).

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;

use crate::traits::{PipeId, ProbeError, ProcId, ProcInfo, ProcessTable, RunMarker};

/// Environment variable carrying the run identifier for escaped-process discovery
/// and nested-run detection (sections 3.3.6 and 4.5).
pub const RUN_ID_ENV_VAR: &str = "RUNLEASH_RUN_ID";

/// Maximum tracked process count before fork-bomb handling activates (sections 3.3.8 and 5.2).
///
/// A tree with strictly more than this many processes triggers `MEMORY_PROBE` and
/// `SIGSTOP`-before-`SIGKILL` reaping.
pub const FORK_BOMB_THRESHOLD: usize = 4_096;

/// Outcome of confirming whether a recorded session still belongs to this run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum SessionConfirmation {
    Confirmed,
    NotOurs,
    Unconfirmed,
}

/// Inputs required to confirm whether session `leader.pid` still belongs to this run
/// when the supervisor is no longer reserving the leader's PID (section 4.5).
#[derive(Clone, Debug)]
pub struct SessionCheckContext<'a> {
    pub leader: ProcId,
    pub stored: &'a HashSet<ProcId>,
    pub output_pipes: &'a [PipeId],
    pub run_id: Option<&'a OsStr>,
    pub excluded_pids: &'a HashSet<i32>,
    /// True when the current kernel boot ID matches the boot ID recorded in `run.json`.
    pub same_boot: bool,
}

/// Returns true when the recorded boot ID matches the current boot ID.
///
/// Both sides must agree: `(Some(a), Some(b))` matches only when `a == b`,
/// `(None, None)` matches when neither side provides a boot ID, and any one-sided
/// missing boot ID fails closed (`false`).
#[must_use]
pub fn boot_id_matches(recorded: Option<&str>, current: Option<&str>) -> bool {
    match (recorded, current) {
        (Some(rec), Some(cur)) => rec == cur,
        (None, None) => true,
        (Some(_), None) | (None, Some(_)) => false,
    }
}

/// Confirms whether the session with ID `ctx.leader.pid` still belongs to this run
/// (section 4.5).
///
/// Checks are applied in the exact order specified by section 4.5:
/// 1. Same boot ID required; otherwise `NotOurs`.
/// 2. If process `P` exists with the recorded start time -> `Confirmed`.
/// 3. If process `P` exists with a different start time (or different known session) -> `NotOurs`.
/// 4. If `P` does not exist and a member of session `P` is a stored identity with a
///    matching start time -> `Confirmed`.
/// 5. If `P` does not exist and a member of session `P` holds one of the run's output
///    pipes -> `Confirmed`. Pipes held by processes outside session `P` are ignored.
/// 6. If `P` does not exist and a member of session `P` carries `RUNLEASH_RUN_ID` -> `Confirmed`.
/// 7. Otherwise -> `Unconfirmed`.
#[must_use]
pub fn confirm_session(
    ctx: &SessionCheckContext<'_>,
    snapshot: &[ProcInfo],
    table: &dyn ProcessTable,
) -> SessionConfirmation {
    if !ctx.same_boot {
        return SessionConfirmation::NotOurs;
    }

    let leader_pid = ctx.leader.pid;
    if leader_pid <= 1 || ctx.excluded_pids.contains(&leader_pid) {
        return SessionConfirmation::NotOurs;
    }

    if let Some(leader_proc) = snapshot.iter().find(|p| p.id.pid == leader_pid) {
        return match (ctx.leader.start, leader_proc.id.start) {
            (Some(expected), Some(actual)) if expected == actual => SessionConfirmation::Confirmed,
            (Some(_), Some(_)) => SessionConfirmation::NotOurs,
            (Some(_), None) => {
                if leader_proc.sid != 0 && leader_proc.sid != leader_pid {
                    SessionConfirmation::NotOurs
                } else {
                    SessionConfirmation::Unconfirmed
                }
            }
            (None, _) => SessionConfirmation::Unconfirmed,
        };
    }

    let session_members: Vec<&ProcInfo> = snapshot
        .iter()
        .filter(|p| p.id.pid > 1 && p.sid == leader_pid && !ctx.excluded_pids.contains(&p.id.pid))
        .collect();

    if session_members.is_empty() {
        return SessionConfirmation::Unconfirmed;
    }

    // Rule 3: a member of session P is a stored identity with a matching start time.
    if session_members
        .iter()
        .any(|m| m.id.start.is_some() && ctx.stored.contains(&m.id))
    {
        return SessionConfirmation::Confirmed;
    }

    // Rule 4: a member of session P holds the write end of one of the run's output pipes.
    // Pipe ownership is only evidence for processes inside session P.
    if !ctx.output_pipes.is_empty()
        && session_members
            .iter()
            .any(|m| matches!(table.holds_pipe(m.id, ctx.output_pipes), Ok(true)))
    {
        return SessionConfirmation::Confirmed;
    }

    // Rule 5: a member of session P carries this run's RUNLEASH_RUN_ID marker.
    if let Some(expected_run_id) = ctx.run_id {
        if session_members.iter().any(|m| {
            matches!(
                table.run_marker(m.id),
                RunMarker::Value(ref value) if value.as_os_str() == expected_run_id
            )
        }) {
            return SessionConfirmation::Confirmed;
        }
    }

    SessionConfirmation::Unconfirmed
}

/// Options controlling one tracking pass over a process table snapshot (section 4.5).
#[derive(Clone, Debug)]
pub struct TreeScanOptions<'a> {
    /// Expected `RUNLEASH_RUN_ID` value for Rule 4.
    pub run_id: Option<&'a OsStr>,
    /// Whether to evaluate Rule 4 (marker scan) on this pass.
    pub scan_markers: bool,
    /// True while the supervisor reserves the leader PID, or after `confirm_session`
    /// returns `SessionConfirmation::Confirmed`. When false, Rule 1 is not applied.
    pub session_confirmed: bool,
    /// Linux subreaper PID (Rule 5): direct children of the supervisor that did not
    /// exist before the workload started are adopted into the tracked tree.
    pub supervisor_pid: Option<i32>,
    /// Children of the supervisor that already existed before the workload started.
    pub preexisting_supervisor_children: &'a HashSet<ProcId>,
    /// PIDs that must never enter the tracked set (supervisor and guardian).
    pub excluded_pids: &'a HashSet<i32>,
}

/// Result of one process-tree tracking pass over a snapshot.
#[derive(Clone, Debug, Default)]
pub struct TreeUpdate {
    /// Snapshot and lookup-confirmed processes, including zombies, sorted by PID.
    pub live: Vec<ProcInfo>,
    /// Live non-zombie processes belonging to this run (for memory sampling and reap completion).
    pub live_non_zombie: Vec<ProcInfo>,
    /// Identities newly added to `TrackedTree::tracked` during this pass.
    pub newly_tracked: Vec<ProcId>,
    /// Identities confirmed gone or replaced since the last pass.
    pub retired: Vec<ProcId>,
    /// Missing from the snapshot and neither verified nor confirmed gone by lookup.
    /// Kept for retry, never used as signal targets or as evidence of a live parent.
    pub unresolved: Vec<ProcId>,
    /// True if the live process count exceeds `FORK_BOMB_THRESHOLD` (4,096).
    pub fork_bomb: bool,
}

/// Result of a guardian or cleaner recovery pass combining session confirmation
/// and tree tracking (sections 4.5 and 5.3).
#[derive(Clone, Debug)]
pub struct RecoveryScan {
    pub confirmation: SessionConfirmation,
    pub update: TreeUpdate,
    /// Members of session `P` that could not be verified when `confirmation` is `Unconfirmed`.
    /// Must never be signalled; reported under `survivors` as `unverified` with `SESSION_UNCONFIRMED`.
    pub unverified_session_members: Vec<ProcInfo>,
}

impl RecoveryScan {
    /// Returns true when the recovery scan left unverified live members in an
    /// unconfirmed session and should emit the `SESSION_UNCONFIRMED` warning
    /// (sections 4.5 and 5.3).
    #[must_use]
    pub fn should_warn_session_unconfirmed(&self) -> bool {
        self.confirmation == SessionConfirmation::Unconfirmed
            && !self.unverified_session_members.is_empty()
    }
}

/// Set of tracked process identities belonging to a single run.
#[derive(Clone, Debug, Default)]
pub struct TrackedTree {
    pub leader: Option<ProcId>,
    pub tracked: HashSet<ProcId>,
}

impl TrackedTree {
    /// Creates a tree initialized with the workload leader.
    #[must_use]
    pub fn new(leader: ProcId) -> Self {
        let mut tracked = HashSet::new();
        tracked.insert(leader);
        Self {
            leader: Some(leader),
            tracked,
        }
    }

    /// Creates a tree from persisted identities (such as `run.json` in the guardian or cleaner).
    #[must_use]
    pub fn from_stored(leader: Option<ProcId>, stored: impl IntoIterator<Item = ProcId>) -> Self {
        let mut tracked: HashSet<ProcId> = stored.into_iter().collect();
        if let Some(leader_id) = leader {
            tracked.insert(leader_id);
        }
        Self { leader, tracked }
    }

    /// Runs one pass of rules 1 through 5 (section 4.5) against `snapshot`.
    ///
    /// - Rule 1: members of the leader's process group or session (only when `session_confirmed`).
    /// - Rule 2: descendants of any live tracked process in this snapshot (fixed point).
    ///   Never follows parent PID 1 or a tracked PID whose start time changed.
    /// - Rule 3: previously tracked identities that still have the same non-empty start time.
    /// - Rule 4: processes carrying `RUNLEASH_RUN_ID` (only when `scan_markers` is true).
    /// - Rule 5: on Linux, direct children of the supervisor not present before workload start.
    ///
    /// Excluded PIDs (supervisor and guardian) and PIDs <= 1 are never added.
    pub fn update(
        &mut self,
        snapshot: &[ProcInfo],
        table: &dyn ProcessTable,
        opts: &TreeScanOptions<'_>,
    ) -> TreeUpdate {
        let mut live_by_pid: HashMap<i32, ProcInfo> = HashMap::new();
        let leader_pid = self.leader.map(|id| id.pid);

        // Seed pass: Rules 1, 3, 4, and 5.
        for proc in snapshot {
            if proc.id.pid <= 1 || opts.excluded_pids.contains(&proc.id.pid) {
                continue;
            }

            let rule1 = opts.session_confirmed
                && leader_pid.is_some_and(|lp| lp > 1 && (proc.pgid == lp || proc.sid == lp));

            // Rule 3 strictly requires a verified start time so PID reuse can never match.
            let rule3 = proc.id.start.is_some() && self.tracked.contains(&proc.id);

            let rule5 = opts.supervisor_pid.is_some_and(|sup_pid| {
                sup_pid > 1
                    && proc.ppid == sup_pid
                    && !opts.preexisting_supervisor_children.contains(&proc.id)
            });

            let matched = rule1
                || rule3
                || rule5
                || (opts.scan_markers
                    && opts.run_id.is_some_and(|expected| {
                        matches!(
                            table.run_marker(proc.id),
                            RunMarker::Value(ref value) if value.as_os_str() == expected
                        )
                    }));

            if matched {
                live_by_pid.insert(proc.id.pid, proc.clone());
            }
        }

        // Both OS snapshots can omit individual processes. A matching lookup
        // restores Rule 3 before expanding descendants, even outside our session.
        let mut retired = Vec::new();
        let mut unresolved = Vec::new();
        self.tracked.retain(|id| {
            let keep = if id.pid <= 1 || opts.excluded_pids.contains(&id.pid) {
                false
            } else if let Some(info) = live_by_pid.get(&id.pid) {
                info.id.start.is_none() || info.id == *id
            } else {
                match table.lookup(id.pid) {
                    Ok(info) if id.start.is_some() && info.id == *id => {
                        live_by_pid.insert(id.pid, info);
                        true
                    }
                    Ok(info) if id.start.is_some() && info.id.start.is_some() => false,
                    Err(ProbeError::Gone) => false,
                    Ok(_) | Err(ProbeError::Denied | ProbeError::Other(_)) => {
                        unresolved.push(*id);
                        true
                    }
                }
            };
            if !keep {
                retired.push(*id);
            }
            keep
        });

        // Fixed-point expansion: Rule 2 (children of currently verified live tracked processes).
        // Because `live_by_pid` holds only processes verified on this pass, a previously
        // tracked PID whose start time changed is absent from `live_by_pid` and cannot pull
        // its new children into the tree. Parent PID 1 (and <= 0) is explicitly excluded.
        loop {
            let mut added = false;
            for proc in snapshot {
                if proc.id.pid <= 1
                    || opts.excluded_pids.contains(&proc.id.pid)
                    || live_by_pid.contains_key(&proc.id.pid)
                {
                    continue;
                }
                if proc.ppid > 1 && live_by_pid.contains_key(&proc.ppid) {
                    live_by_pid.insert(proc.id.pid, proc.clone());
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        unresolved.retain(|id| !live_by_pid.contains_key(&id.pid));
        let mut live: Vec<ProcInfo> = live_by_pid.into_values().collect();
        live.sort_by_key(|p| p.id.pid);

        let mut newly_tracked = Vec::new();
        for proc in &live {
            if self.tracked.insert(proc.id) {
                newly_tracked.push(proc.id);
            }
        }

        let live_non_zombie: Vec<ProcInfo> = live.iter().filter(|p| !p.zombie).cloned().collect();
        let fork_bomb = live.len() > FORK_BOMB_THRESHOLD;

        TreeUpdate {
            live,
            live_non_zombie,
            newly_tracked,
            retired,
            unresolved,
            fork_bomb,
        }
    }

    /// Performs a guardian or cleaner scan: first confirms the recorded session, then
    /// updates the tracked set accordingly, and collects any unverified session members
    /// if the session could not be confirmed (sections 4.5 and 5.3).
    pub fn update_for_recovery(
        &mut self,
        ctx: &SessionCheckContext<'_>,
        snapshot: &[ProcInfo],
        table: &dyn ProcessTable,
        scan_markers: bool,
    ) -> RecoveryScan {
        let confirmation = confirm_session(ctx, snapshot, table);
        if !ctx.same_boot {
            return RecoveryScan {
                confirmation: SessionConfirmation::NotOurs,
                update: TreeUpdate::default(),
                unverified_session_members: Vec::new(),
            };
        }

        let empty_preexisting = HashSet::new();
        let opts = TreeScanOptions {
            run_id: ctx.run_id,
            scan_markers,
            session_confirmed: confirmation == SessionConfirmation::Confirmed,
            supervisor_pid: None,
            preexisting_supervisor_children: &empty_preexisting,
            excluded_pids: ctx.excluded_pids,
        };
        let update = self.update(snapshot, table, &opts);

        let unverified_session_members = if confirmation == SessionConfirmation::Unconfirmed {
            let live_pids: HashSet<i32> = update.live.iter().map(|p| p.id.pid).collect();
            let mut members: Vec<ProcInfo> = snapshot
                .iter()
                .filter(|p| {
                    p.id.pid > 1
                        && p.sid == ctx.leader.pid
                        && !p.zombie
                        && !ctx.excluded_pids.contains(&p.id.pid)
                        && !live_pids.contains(&p.id.pid)
                })
                .cloned()
                .collect();
            members.sort_by_key(|p| p.id.pid);
            members
        } else {
            Vec::new()
        };

        RecoveryScan {
            confirmation,
            update,
            unverified_session_members,
        }
    }
}

/// Validates that `id` is eligible for individual signalling: it must have a verified
/// start time, a positive PID other than 1, and must not be an excluded PID (supervisor
/// or guardian) (sections 4.5 and 5.1 R3).
pub fn verify_signal_target(id: ProcId, excluded_pids: &HashSet<i32>) -> Result<(), ProbeError> {
    if id.pid <= 1 || excluded_pids.contains(&id.pid) || id.start.is_none() {
        return Err(ProbeError::Denied);
    }
    Ok(())
}

/// Validates that `pgid` is eligible for group signalling: it must be positive, not 1,
/// and must not match any excluded PID (sections 4.5 and 5.1 R3).
pub fn verify_group_target(pgid: i32, excluded_pids: &HashSet<i32>) -> Result<(), ProbeError> {
    if pgid <= 1 || excluded_pids.contains(&pgid) {
        return Err(ProbeError::Denied);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::ffi::{OsStr, OsString};
    use std::io;

    use crate::traits::{
        CommandLine, PipeId, ProbeError, ProcId, ProcInfo, ProcessTable, RunMarker,
    };

    use super::*;

    #[derive(Default)]
    struct MockTable {
        denied: Option<i32>,
        omitted: Option<ProcInfo>,
        markers: HashMap<ProcId, RunMarker>,
        pipes: HashMap<ProcId, HashSet<PipeId>>,
    }

    impl ProcessTable for MockTable {
        fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
            Ok(Vec::new())
        }

        fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
            if self.denied == Some(pid) {
                return Err(ProbeError::Denied);
            }
            self.omitted
                .as_ref()
                .filter(|p| p.id.pid == pid)
                .cloned()
                .ok_or(ProbeError::Gone)
        }

        fn run_marker(&self, id: ProcId) -> RunMarker {
            self.markers
                .get(&id)
                .cloned()
                .unwrap_or(RunMarker::Unreadable)
        }

        fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError> {
            Ok(self
                .pipes
                .get(&id)
                .is_some_and(|held| pipes.iter().any(|p| held.contains(p))))
        }

        fn command(&self, _id: ProcId) -> Option<CommandLine> {
            None
        }
    }

    fn proc_info(pid: i32, start: Option<u64>, ppid: i32, pgid: i32, sid: i32) -> ProcInfo {
        ProcInfo {
            id: ProcId { pid, start },
            ppid,
            pgid,
            sid,
            uid: 1000,
            name: OsString::from(format!("proc-{pid}")),
            zombie: false,
        }
    }

    #[test]
    fn session_confirmed_when_leader_exists_with_matching_start() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let snapshot = vec![proc_info(500, Some(1000), 100, 500, 500)];
        let stored = HashSet::from([leader]);
        let excluded = HashSet::from([100, 101]);
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[],
            run_id: Some(OsStr::new("run-1")),
            excluded_pids: &excluded,
            same_boot: true,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &MockTable::default()),
            SessionConfirmation::Confirmed
        );
    }

    #[test]
    fn session_not_ours_when_leader_pid_reused_with_different_start() {
        // Section 7.2: Session check: P reused with another start time -> Nothing is signalled.
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let mut table = MockTable::default();
        let pipe = PipeId { device: 1, id: 99 };
        let other_member = proc_info(501, Some(1005), 500, 500, 500);
        // Even if some other member existed with a pipe, P having a new start time proves
        // the old session ended (neither kernel reuses PID P while session P exists).
        table.pipes.insert(other_member.id, HashSet::from([pipe]));
        let snapshot = vec![proc_info(500, Some(9999), 1, 500, 500), other_member];
        let stored = HashSet::from([leader]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[pipe],
            run_id: Some(OsStr::new("run-1")),
            excluded_pids: &excluded,
            same_boot: true,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &table),
            SessionConfirmation::NotOurs
        );
    }

    #[test]
    fn session_confirmed_by_stored_member_when_leader_gone() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let child = ProcId {
            pid: 501,
            start: Some(1005),
        };
        let snapshot = vec![proc_info(501, Some(1005), 1, 500, 500)];
        let stored = HashSet::from([leader, child]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[],
            run_id: None,
            excluded_pids: &excluded,
            same_boot: true,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &MockTable::default()),
            SessionConfirmation::Confirmed
        );
    }

    #[test]
    fn session_confirmed_by_pipe_inside_session_only() {
        // Section 4.5 & 7.2: Pipe is evidence ONLY for a process inside session P.
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let pipe = PipeId { device: 0, id: 777 };
        let mut table = MockTable::default();

        // Case 1: pipe held only by a process in another session -> Unconfirmed.
        let outsider = proc_info(800, Some(2000), 1, 800, 800);
        let session_member = proc_info(502, Some(1010), 1, 500, 500);
        table.pipes.insert(outsider.id, HashSet::from([pipe]));
        let snapshot = vec![outsider, session_member.clone()];
        let stored = HashSet::from([leader]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[pipe],
            run_id: Some(OsStr::new("run-1")),
            excluded_pids: &excluded,
            same_boot: true,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &table),
            SessionConfirmation::Unconfirmed
        );

        // Case 2: member inside session P holds the pipe -> Confirmed.
        table.pipes.insert(session_member.id, HashSet::from([pipe]));
        assert_eq!(
            confirm_session(&ctx, &snapshot, &table),
            SessionConfirmation::Confirmed
        );
    }

    #[test]
    fn session_confirmed_by_marker_inside_session() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let member = proc_info(503, Some(1020), 1, 500, 500);
        let mut table = MockTable::default();
        table
            .markers
            .insert(member.id, RunMarker::Value(OsString::from("run-xyz")));
        let snapshot = vec![member];
        let stored = HashSet::from([leader]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[],
            run_id: Some(OsStr::new("run-xyz")),
            excluded_pids: &excluded,
            same_boot: true,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &table),
            SessionConfirmation::Confirmed
        );
    }

    #[test]
    fn session_not_ours_across_reboot() {
        assert!(!boot_id_matches(Some("boot-a"), Some("boot-b")));
        assert!(boot_id_matches(Some("boot-a"), Some("boot-a")));
        assert!(boot_id_matches(None, None));
        assert!(!boot_id_matches(None, Some("boot-a")));
        assert!(!boot_id_matches(Some("boot-a"), None));

        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let snapshot = vec![proc_info(500, Some(1000), 100, 500, 500)];
        let stored = HashSet::from([leader]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[],
            run_id: None,
            excluded_pids: &excluded,
            same_boot: false,
        };
        assert_eq!(
            confirm_session(&ctx, &snapshot, &MockTable::default()),
            SessionConfirmation::NotOurs
        );
    }

    #[test]
    fn leader_with_unknown_start_respects_known_vs_zero_sid() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let stored = HashSet::from([leader]);
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored,
            output_pipes: &[],
            run_id: None,
            excluded_pids: &excluded,
            same_boot: true,
        };

        // Unknown sid (0, e.g. getsid failed for zombie or other user) must be Unconfirmed.
        let unknown_sid_snap = vec![proc_info(500, None, 1, 500, 0)];
        assert_eq!(
            confirm_session(&ctx, &unknown_sid_snap, &MockTable::default()),
            SessionConfirmation::Unconfirmed
        );

        // Known different sid proves PID 500 is no longer leader of session 500.
        let other_sid_snap = vec![proc_info(500, None, 1, 900, 900)];
        assert_eq!(
            confirm_session(&ctx, &other_sid_snap, &MockTable::default()),
            SessionConfirmation::NotOurs
        );
    }

    #[test]
    fn tree_tracking_applies_rules_1_to_5_and_excludes_supervisor_and_guardian() {
        let sup_pid = 100;
        let guard_pid = 101;
        let preexisting = ProcId {
            pid: 102,
            start: Some(50),
        };
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let escaped_prev = ProcId {
            pid: 600,
            start: Some(1010),
        };

        let mut tree = TrackedTree::new(leader);
        tree.tracked.insert(escaped_prev);

        let mut table = MockTable::default();
        let marker_escapee = proc_info(700, Some(1020), 1, 700, 700);
        table.markers.insert(
            marker_escapee.id,
            RunMarker::Value(OsString::from("run-42")),
        );

        let snapshot = vec![
            proc_info(1, Some(1), 0, 1, 1),
            proc_info(sup_pid, Some(10), 1, sup_pid, sup_pid),
            proc_info(guard_pid, Some(20), sup_pid, guard_pid, guard_pid),
            proc_info(102, Some(50), sup_pid, 102, 102), // preexisting child of supervisor
            proc_info(500, Some(1000), sup_pid, 500, 500), // leader (rule 1)
            proc_info(501, Some(1001), 500, 500, 500),   // session/pgid member (rule 1)
            proc_info(600, Some(1010), 1, 600, 600),     // escaped but previously tracked (rule 3)
            proc_info(601, Some(1011), 600, 600, 600),   // child of rule 3 process (rule 2)
            proc_info(602, Some(1012), 601, 600, 600),   // grandchild (rule 2 fixed-point)
            marker_escapee,                              // rule 4
            proc_info(701, Some(1021), 700, 700, 700),   // child of rule 4 (rule 2)
            proc_info(800, Some(1030), sup_pid, 800, 800), // subreaper orphan (rule 5)
            proc_info(801, Some(1031), 800, 800, 800),   // child of subreaper orphan (rule 2)
            proc_info(900, Some(1040), 1, 900, 900),     // unrelated process with ppid 1
        ];

        let preexisting_set = HashSet::from([preexisting]);
        let excluded = HashSet::from([sup_pid, guard_pid]);
        let opts = TreeScanOptions {
            run_id: Some(OsStr::new("run-42")),
            scan_markers: true,
            session_confirmed: true,
            supervisor_pid: Some(sup_pid),
            preexisting_supervisor_children: &preexisting_set,
            excluded_pids: &excluded,
        };

        let update = tree.update(&snapshot, &table, &opts);
        let pids: Vec<i32> = update.live.iter().map(|p| p.id.pid).collect();
        assert_eq!(pids, vec![500, 501, 600, 601, 602, 700, 701, 800, 801]);
        assert!(!pids.contains(&1));
        assert!(!pids.contains(&sup_pid));
        assert!(!pids.contains(&guard_pid));
        assert!(!pids.contains(&102));
        assert!(!pids.contains(&900));
        assert!(!update.fork_bomb);

        let new_pids: HashSet<i32> = update.newly_tracked.iter().map(|id| id.pid).collect();
        assert_eq!(new_pids, HashSet::from([501, 601, 602, 700, 701, 800, 801]));
    }

    #[test]
    fn r2_lookup_restores_an_omitted_parent_before_descendant_discovery() {
        let parent = proc_info(600, Some(2), 1, 600, 600);
        let child = proc_info(601, Some(3), 600, 601, 601);
        let mut tree = TrackedTree::from_stored(None, [parent.id]);
        let mut table = MockTable {
            omitted: Some(parent.clone()),
            ..MockTable::default()
        };
        let opts = TreeScanOptions {
            run_id: None,
            scan_markers: false,
            session_confirmed: false,
            supervisor_pid: None,
            preexisting_supervisor_children: &HashSet::new(),
            excluded_pids: &HashSet::new(),
        };
        let update = tree.update(std::slice::from_ref(&child), &table, &opts);
        assert_eq!(update.newly_tracked, [child.id]);
        assert_eq!(update.live_non_zombie, [parent.clone(), child]);

        // Lookup must still reject PID reuse, even if the replacement has children.
        table.omitted = Some(proc_info(600, Some(4), 1, 600, 600));
        let other = proc_info(602, Some(5), 600, 600, 600);
        let update = tree.update(&[other], &table, &opts);
        assert!(update.live.is_empty());
        assert!(update.retired.contains(&parent.id));
    }

    #[test]
    fn r2_tracking_retires_dead_workers_but_keeps_unreadable_escapees() {
        let leader = proc_info(500, Some(1), 100, 500, 500);
        let escapee = proc_info(501, Some(2), 1, 501, 501);
        let mut tree = TrackedTree::from_stored(Some(leader.id), [escapee.id]);
        let table = MockTable {
            denied: Some(escapee.id.pid),
            ..MockTable::default()
        };
        let empty = HashSet::new();
        let opts = TreeScanOptions {
            run_id: None,
            scan_markers: false,
            session_confirmed: true,
            supervisor_pid: None,
            preexisting_supervisor_children: &empty,
            excluded_pids: &HashSet::new(),
        };
        let partial = tree.update(std::slice::from_ref(&leader), &table, &opts);
        assert_eq!(partial.unresolved, [escapee.id]);
        for start in 3..30_005 {
            let worker = proc_info(502, Some(start), 500, 500, 500);
            tree.update(&[leader.clone(), worker], &table, &opts);
            assert_eq!(tree.tracked.len(), 3);
        }
        let update = tree.update(&[leader, escapee.clone()], &table, &opts);
        assert!(update.live.contains(&escapee));
        assert!(update.newly_tracked.is_empty());
        assert_eq!(tree.tracked.len(), 2);
    }

    #[test]
    fn rule_2_ignores_pid_1_and_reused_tracked_pid() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let old_child = ProcId {
            pid: 600,
            start: Some(1010),
        };
        let mut tree = TrackedTree::new(leader);
        tree.tracked.insert(old_child);

        // PID 600 was reused by an unrelated process with start 9999 and spawned child 601.
        let snapshot = vec![
            proc_info(1, Some(1), 0, 1, 1),
            proc_info(600, Some(9999), 1, 600, 600),
            proc_info(601, Some(10000), 600, 600, 600),
            proc_info(700, Some(10001), 1, 700, 700),
        ];
        let empty_pre = HashSet::new();
        let empty_excl = HashSet::new();
        let opts = TreeScanOptions {
            run_id: None,
            scan_markers: false,
            session_confirmed: true,
            supervisor_pid: None,
            preexisting_supervisor_children: &empty_pre,
            excluded_pids: &empty_excl,
        };

        let update = tree.update(&snapshot, &MockTable::default(), &opts);
        assert!(update.live.is_empty());
    }

    #[test]
    fn zombies_stay_tracked_but_excluded_from_live_non_zombie() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let mut tree = TrackedTree::new(leader);
        let mut zombie_child = proc_info(501, Some(1001), 500, 500, 500);
        zombie_child.zombie = true;
        let snapshot = vec![proc_info(500, Some(1000), 100, 500, 500), zombie_child];

        let empty_pre = HashSet::new();
        let empty_excl = HashSet::new();
        let opts = TreeScanOptions {
            run_id: None,
            scan_markers: false,
            session_confirmed: true,
            supervisor_pid: None,
            preexisting_supervisor_children: &empty_pre,
            excluded_pids: &empty_excl,
        };
        let update = tree.update(&snapshot, &MockTable::default(), &opts);
        assert_eq!(update.live.len(), 2);
        assert_eq!(update.live_non_zombie.len(), 1);
        assert_eq!(update.live_non_zombie[0].id.pid, 500);
    }

    #[test]
    fn unconfirmed_recovery_lists_session_members_as_unverified_without_tracking_them() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let stored_escapee = ProcId {
            pid: 600,
            start: Some(1010),
        };
        let mut tree = TrackedTree::from_stored(Some(leader), [stored_escapee]);
        let stored_snapshot = tree.tracked.clone();
        let unverified_sleeper = proc_info(505, Some(1020), 1, 500, 500);
        let snapshot = vec![
            proc_info(600, Some(1010), 1, 600, 600),
            unverified_sleeper.clone(),
        ];
        let excluded = HashSet::new();
        let ctx = SessionCheckContext {
            leader,
            stored: &stored_snapshot,
            output_pipes: &[],
            run_id: Some(OsStr::new("run-1")),
            excluded_pids: &excluded,
            same_boot: true,
        };

        let scan = tree.update_for_recovery(&ctx, &snapshot, &MockTable::default(), true);
        assert_eq!(scan.confirmation, SessionConfirmation::Unconfirmed);
        assert!(scan.should_warn_session_unconfirmed());
        // Stored escapee IS verified and tracked, while unverified session member is NOT.
        assert_eq!(scan.update.live.len(), 1);
        assert_eq!(scan.update.live[0].id, stored_escapee);
        assert_eq!(scan.unverified_session_members.len(), 1);
        assert_eq!(scan.unverified_session_members[0].id, unverified_sleeper.id);

        // When no unverified members remain in the session, do not warn.
        let empty_session_snap = vec![proc_info(600, Some(1010), 1, 600, 600)];
        let scan_empty =
            tree.update_for_recovery(&ctx, &empty_session_snap, &MockTable::default(), true);
        assert_eq!(scan_empty.confirmation, SessionConfirmation::Unconfirmed);
        assert!(scan_empty.unverified_session_members.is_empty());
        assert!(!scan_empty.should_warn_session_unconfirmed());
    }

    #[test]
    fn pid_one_and_non_positive_pids_are_never_tracked() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let pid1 = ProcId {
            pid: 1,
            start: Some(1),
        };
        let mut tree = TrackedTree::from_stored(Some(leader), [pid1]);
        let mut table = MockTable::default();
        table
            .markers
            .insert(pid1, RunMarker::Value(OsString::from("run-1")));
        let snapshot = vec![
            proc_info(0, Some(1), 0, 500, 500),
            proc_info(1, Some(1), 500, 500, 500),
            proc_info(500, Some(1000), 100, 500, 500),
        ];
        let empty_pre = HashSet::new();
        let empty_excl = HashSet::new();
        let opts = TreeScanOptions {
            run_id: Some(OsStr::new("run-1")),
            scan_markers: true,
            session_confirmed: true,
            supervisor_pid: Some(500),
            preexisting_supervisor_children: &empty_pre,
            excluded_pids: &empty_excl,
        };
        let update = tree.update(&snapshot, &table, &opts);
        let pids: Vec<i32> = update.live.iter().map(|p| p.id.pid).collect();
        assert_eq!(pids, vec![500]);
    }

    #[test]
    fn fork_bomb_threshold_triggers_above_4096_processes() {
        let leader = ProcId {
            pid: 500,
            start: Some(1000),
        };
        let mut tree = TrackedTree::new(leader);
        let mut snapshot = Vec::with_capacity(FORK_BOMB_THRESHOLD + 1);
        snapshot.push(proc_info(500, Some(1000), 100, 500, 500));
        for i in 1..=FORK_BOMB_THRESHOLD {
            let pid = 1000 + i32::try_from(i).unwrap();
            snapshot.push(proc_info(pid, Some(2000 + i as u64), 500, 500, 500));
        }

        let empty_pre = HashSet::new();
        let empty_excl = HashSet::new();
        let opts = TreeScanOptions {
            run_id: None,
            scan_markers: false,
            session_confirmed: true,
            supervisor_pid: None,
            preexisting_supervisor_children: &empty_pre,
            excluded_pids: &empty_excl,
        };

        let update = tree.update(&snapshot, &MockTable::default(), &opts);
        assert_eq!(update.live.len(), FORK_BOMB_THRESHOLD + 1);
        assert!(update.fork_bomb);
    }

    #[test]
    fn verify_signal_target_rejects_excluded_pid_1_and_missing_start() {
        let excluded = HashSet::from([100, 101]);
        assert!(matches!(
            verify_signal_target(
                ProcId {
                    pid: 100,
                    start: Some(1)
                },
                &excluded
            ),
            Err(ProbeError::Denied)
        ));
        assert!(matches!(
            verify_signal_target(
                ProcId {
                    pid: 1,
                    start: Some(1)
                },
                &excluded
            ),
            Err(ProbeError::Denied)
        ));
        assert!(matches!(
            verify_signal_target(
                ProcId {
                    pid: 500,
                    start: None
                },
                &excluded
            ),
            Err(ProbeError::Denied)
        ));
        assert!(
            verify_signal_target(
                ProcId {
                    pid: 500,
                    start: Some(99)
                },
                &excluded
            )
            .is_ok()
        );

        assert!(matches!(
            verify_group_target(100, &excluded),
            Err(ProbeError::Denied)
        ));
        assert!(matches!(
            verify_group_target(1, &excluded),
            Err(ProbeError::Denied)
        ));
        assert!(verify_group_target(500, &excluded).is_ok());
    }
}
