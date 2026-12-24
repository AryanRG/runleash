//! Cross-platform trait boundaries defined in section 4.2 of `docs/design.md`.
//!
//! Implementations live in `runleash-sys` (and `runleash-governor`/`runleash-prune`
//! for higher-level traits), and fakes live in `runleash-testkit`.

use core::fmt;
use core::ops::ControlFlow;
use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

/// Identifies a process across PID reuse.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ProcId {
    pub pid: i32,
    /// Platform start time. Compare for equality only.
    /// `None` means the OS withheld it. Such a process must never be signalled individually.
    pub start: Option<u64>,
}

/// Snapshot metadata for a single OS process.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProcInfo {
    pub id: ProcId,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub uid: u32,
    pub name: OsString,
    pub zombie: bool,
}

/// Physical memory sample for one process.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemorySample {
    pub physical_now: u64,
    /// Set only when the OS reports a peak in the same unit as `physical_now`.
    pub lifetime_peak: Option<u64>,
    pub degraded: bool,
}

/// Error returned when probing or signalling a process.
#[derive(Debug)]
pub enum ProbeError {
    /// The process exited or its PID now belongs to another process.
    Gone,
    Denied,
    Other(io::Error),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gone => f.write_str("process gone or identity changed"),
            Self::Denied => f.write_str("permission denied"),
            Self::Other(err) => write!(f, "probe error: {err}"),
        }
    }
}

impl std::error::Error for ProbeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Other(err) => Some(err),
            Self::Gone | Self::Denied => None,
        }
    }
}

/// Kernel identity of a pipe, comparable between processes.
/// Linux: device and inode of the pipe. macOS: `pipe_handle` of the write end, with device 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct PipeId {
    pub device: u64,
    pub id: u64,
}

/// Result of inspecting a process's `RUNLEASH_RUN_ID` environment variable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RunMarker {
    Value(OsString),
    /// The environment was read and has no marker.
    Absent,
    /// The environment was withheld or empty. This proves nothing.
    Unreadable,
}

/// Executable path and command-line arguments of a process.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CommandLine {
    pub exe: Option<PathBuf>,
    pub args: Vec<OsString>,
}

/// Signals sent during the reap sequence (section 3.3.8).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Signal {
    #[serde(rename = "SIGINT")]
    Interrupt,
    #[serde(rename = "SIGTERM")]
    Terminate,
    #[serde(rename = "SIGCONT")]
    Continue,
    #[serde(rename = "SIGSTOP")]
    Stop,
    #[serde(rename = "SIGKILL")]
    Kill,
}

impl Signal {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
            Self::Continue => "SIGCONT",
            Self::Stop => "SIGSTOP",
            Self::Kill => "SIGKILL",
        }
    }
}

impl fmt::Display for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Platform process enumeration and identity inspection.
pub trait ProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>>;
    fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError>;
    /// Best effort. An empty environment must be reported as `Unreadable`, never as `Absent`.
    fn run_marker(&self, id: ProcId) -> RunMarker;
    /// True if the process has one of these pipes open. Works for Apple's own binaries.
    fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError>;
    /// Executable path and arguments, for agent matching.
    fn command(&self, id: ProcId) -> Option<CommandLine>;
}

/// Per-process physical memory probe.
pub trait MemoryProbe {
    fn name(&self) -> &'static str;
    fn sample(&self, id: ProcId) -> Result<MemorySample, ProbeError>;
}

/// Verified process signalling.
pub trait ProcessControl {
    fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()>;
    /// Must verify identity before sending.
    fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError>;
}

/// Memory pressure reading for a scope.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PressureReading {
    /// macOS level.
    Level(PressureLevel),
    /// Linux PSI avg10 values, in percent.
    Psi { some: f32, full: f32 },
}

/// Discrete memory pressure level (section 3.4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    Normal,
    Warning,
    Critical,
}

/// Swap totals and usage for a memory scope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SwapReading {
    pub total: u64,
    pub used: u64,
}

/// Kind of memory domain reported by `SystemProbe`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScopeKind {
    Host,
    /// Linux only: a cgroup v2 directory with a finite memory limit.
    Cgroup(PathBuf),
}

/// One memory domain. A failed or missing sensor is `None` and is named in `degraded`.
#[derive(Clone, PartialEq, Debug)]
pub struct MemoryScope {
    pub kind: ScopeKind,
    pub total: u64,
    /// Always `None` on macOS, which has no comparable value.
    pub available: Option<u64>,
    pub pressure: Option<PressureReading>,
    pub swap: Option<SwapReading>,
    pub degraded: Vec<&'static str>,
}

/// System-wide memory, cgroup, and disk readings.
pub trait SystemProbe {
    /// The host is always first. Linux adds each finite cgroup v2 limit that applies.
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>>;
    /// The smallest total of all scopes. Default sizes are derived from it.
    fn total_memory(&self) -> io::Result<u64>;
    fn disk_free(&self, path: &Path) -> io::Result<u64>;
}

/// How a process references a path inside a scanned root.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HandleKind {
    Cwd,
    Root,
    Exe,
    OpenFd,
    Mapping,
}

/// One observed reference from a process into a scanned root.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HandleUse {
    pub proc: ProcInfo,
    pub path: PathBuf,
    pub kind: HandleKind,
    pub file_id: Option<FileId>,
}

/// Result of scanning process handles across all roots.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct HandleReport {
    pub uses: Vec<HandleUse>,
    pub unreadable: Vec<ProcInfo>,
}

/// Open-handle and working-directory probe for `prune`.
pub trait HandleProbe {
    /// One pass over all processes, matched against all roots.
    fn users_of(&self, roots: &[PathBuf]) -> io::Result<HandleReport>;
}

/// Monotonic and wall-clock time source for testable state machines.
pub trait Clock {
    fn monotonic(&self) -> Duration;
    fn utc(&self) -> SystemTime;
    fn sleep(&self, duration: Duration);
}

/// Stable file identity (device + inode).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct FileId {
    pub device: u64,
    pub inode: u64,
}

/// File type returned by `lstat_at`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
    Other,
}

/// Result of a stat that did not follow a symlink.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EntryStat {
    pub id: FileId,
    pub kind: FileKind,
    pub mode: u32,
    pub uid: u32,
    pub size: u64,
    pub allocated_bytes: u64,
    pub links: u64,
    pub mtime_ns: i128,
}

/// Error returned by `SafeFs::read_regular_file_capped`.
#[derive(Debug)]
pub enum ReadError {
    NotFound,
    /// A symlink, FIFO, socket, device or directory.
    NotRegular,
    TooLarge,
    Other(io::Error),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("file not found"),
            Self::NotRegular => f.write_str("entry is not a regular file"),
            Self::TooLarge => f.write_str("file exceeds size cap"),
            Self::Other(err) => write!(f, "read error: {err}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Other(err) => Some(err),
            Self::NotFound | Self::NotRegular | Self::TooLarge => None,
        }
    }
}

/// Resolved path and ancestor `FileId` chain for safe path comparisons (section 3.5.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedPath {
    pub path: PathBuf,
    /// The path itself first, if it exists, then each ancestor up to the root.
    pub ids: Vec<FileId>,
}

/// Descriptor-relative, symlink-safe filesystem interface (section 4.7).
pub trait SafeFs {
    type Dir;

    fn open_root(&self, path: &Path) -> io::Result<Self::Dir>;
    fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir>;
    fn identity(&self, dir: &Self::Dir) -> io::Result<FileId>;
    /// Names only, without `.` and `..`. The caller stops when it has seen enough.
    fn read_dir(
        &self,
        dir: &Self::Dir,
        visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>,
    ) -> io::Result<()>;
    fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat>;
    fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf>;
    fn read_regular_file_capped(
        &self,
        dir: &Self::Dir,
        name: &OsStr,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ReadError>;
    /// Resolved path and the `FileId` of the path and each ancestor (section 3.5.3).
    fn resolve(&self, path: &Path) -> io::Result<ResolvedPath>;
    /// Mount points at or below the directory. Empty on macOS, where the device number is enough.
    fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>>;
    fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()>;
    fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()>;
    fn remove_tree(&self, parent: &Self::Dir, name: &OsStr, expected: FileId) -> io::Result<()>;
}

/// Git object hash (40-hex SHA-1 or 64-hex SHA-256).
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct ObjectId(pub String);

impl ObjectId {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Verified repository and worktree identity (section 3.5.6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RepoIdentity {
    pub worktree_root: PathBuf,
    pub worktree_id: FileId,
    pub git_dir: PathBuf,
    pub git_dir_id: FileId,
    pub common_dir: PathBuf,
    pub common_dir_id: FileId,
    pub is_linked_worktree: bool,
    pub is_partial_clone: bool,
}

/// Metadata for a registered Git worktree (sections 3.5.5, 3.5.6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WorktreeInfo {
    pub path: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub head: Option<ObjectId>,
    pub branch: Option<String>,
    pub is_main: bool,
    pub is_bare: bool,
    pub is_detached: bool,
    pub is_locked: bool,
    pub lock_reason: Option<String>,
    pub is_prunable: bool,
}

/// Cleanliness and safety facts for a Git worktree (sections 3.5.5, 3.5.8).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct StatusReport {
    pub head: Option<ObjectId>,
    pub branch: Option<String>,
    pub is_unborn: bool,
    pub staged_count: usize,
    pub modified_count: usize,
    pub conflicted_count: usize,
    pub untracked_count: usize,
    pub ignored_paths: Vec<PathBuf>,
    pub assume_unchanged_paths: Vec<PathBuf>,
    pub skip_worktree_present_paths: Vec<PathBuf>,
    pub sparse_checkout_enabled: bool,
    pub initialized_submodules: Vec<PathBuf>,
    pub operation_in_progress: Option<String>,
    pub reflog_tips: Vec<ObjectId>,
    pub worktree_refs: Vec<(String, ObjectId)>,
}

/// Errors produced while verifying or querying a Git repository (section 3.5.6).
#[derive(Debug)]
pub enum GitError {
    UnsupportedGitVersion {
        found: String,
        required: &'static str,
    },
    IdentityCheckFailed(String),
    UnsafeConfig(String),
    Timeout,
    CommandFailed {
        status: Option<i32>,
        stderr: String,
    },
    ParseError(String),
    Io(io::Error),
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedGitVersion { found, required } => {
                write!(f, "git version {found} is older than required {required}")
            }
            Self::IdentityCheckFailed(msg) => write!(f, "repository identity check failed: {msg}"),
            Self::UnsafeConfig(msg) => write!(f, "unsafe repository configuration: {msg}"),
            Self::Timeout => f.write_str("git command timed out"),
            Self::CommandFailed { status, stderr } => {
                write!(f, "git command failed (status {status:?}): {stderr}")
            }
            Self::ParseError(msg) => write!(f, "failed to parse git output: {msg}"),
            Self::Io(err) => write!(f, "git io error: {err}"),
        }
    }
}

impl std::error::Error for GitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

/// Safe Git inspection and worktree removal interface (section 4.2).
pub trait GitInspector {
    /// Verifies the links between directory, `.git` and common directory (section 3.5.6).
    /// Every other method requires a successful call for the same repository first.
    fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError>;
    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError>;
    fn status(&self, worktree: &Path) -> Result<StatusReport, GitError>;
    fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError>;
    fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError>;
    /// Tips reachable only from the worktree's reflog or per-worktree refs.
    fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError>;
    fn create_rescue_ref(&self, repo: &Path, name: &str, tip: &ObjectId) -> Result<(), GitError>;
    fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError>;
}

/// Lets the reaper ask which directories active runs and waiters use.
pub trait LiveRuns {
    fn working_directories(&self) -> io::Result<Vec<PathBuf>>;
}

/// Slot utilization counts reported to `check` (section 3.4, milestone 2/6).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct SlotCounts {
    pub active: usize,
    pub total: usize,
    pub waiting: usize,
}

/// Read-only view of slot queue utilization.
pub trait SlotProbe {
    fn slot_counts(&self, configured_slots: usize) -> io::Result<SlotCounts>;
}

/// Directory entry tracked inside a prune journal record (section 3.5.7).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct JournalDirEntry {
    pub original_path: PathBuf,
    pub trash_path: Option<PathBuf>,
    pub id: FileId,
}

/// State of a prune journal record (section 3.5.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JournalRecordKind {
    Renaming,
    Deleting,
    Worktree,
    Done,
    Aborted,
    Restored,
    RestoreBlocked,
    Failed,
}

impl JournalRecordKind {
    /// Returns true if this record closes an item in the journal.
    #[must_use]
    pub const fn is_final(self) -> bool {
        matches!(
            self,
            Self::Done | Self::Aborted | Self::Restored | Self::RestoreBlocked | Self::Failed
        )
    }
}

/// Append-only journal entry for `prune --apply` and crash recovery (sections 3.5.7, 3.5.8).
///
/// Records are keyed by `(apply_id, item_id)`. For multi-directory items, each
/// `JournalRecordKind::Renaming` record must be cumulative, listing all directories moved
/// so far together with the directory about to be moved, and `JournalRecordKind::Deleting`
/// lists every directory in the item.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct JournalRecord {
    pub apply_id: String,
    pub item_id: String,
    pub kind: JournalRecordKind,
    pub timestamp_utc: String,
    pub directories: Vec<JournalDirEntry>,
    pub worktree_branch: Option<String>,
    pub worktree_git_dir: Option<PathBuf>,
    pub message: Option<String>,
}

/// Durable, append-only prune journal. Returns only after the record is synced.
pub trait Journal {
    /// Appends `record` durably and returns only after syncing the journal file.
    ///
    /// Callers writing a multi-directory item must include all directories moved so far
    /// plus the directory about to be moved in every `Renaming` record so the latest
    /// non-final record for `(apply_id, item_id)` is always self-contained for recovery.
    fn append(&mut self, record: &JournalRecord) -> io::Result<()>;

    /// Returns the latest non-final record for each `(apply_id, item_id)` pair that has
    /// no closing final record (`!record.kind.is_final()`).
    ///
    /// Because each `Renaming` record is cumulative (and `Deleting` lists every directory
    /// in the item), the returned records contain every directory needed for full
    /// multi-directory crash recovery.
    fn unfinished(&self) -> io::Result<Vec<JournalRecord>>;
}
