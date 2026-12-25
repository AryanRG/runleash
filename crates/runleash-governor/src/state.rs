//! State directory layout, phase transitions, run records, and retention (sections 3.3.3, 3.7.3).

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use runleash_core::config::ReceiptsConfig;
use runleash_core::reason::{RunOutcome, RunReason, RunWarning};
use runleash_core::schema::RUN_SCHEMA_V1;
use runleash_core::schema::run::{
    DiskReceipt, LogReceipt, ReapProcessEntry, ReapReceipt, RunLimitsDoc, RunReceipt,
};
use runleash_core::traits::{
    FileId, FileKind, ProcId, ProcessControl, ProcessTable, SafeFs, Signal,
};
use runleash_core::tree::boot_id_matches;
use runleash_sys::unix::flock::{
    FileLock, current_euid, ensure_private_file, is_locked_by_other, open_regular_readonly,
    verify_and_chmod_private_dir,
};
use serde::{Deserialize, Serialize};

use crate::guardian::{PersistedRunRecord, reap_for_recovery};
use crate::receipt::{
    encode_json_path, format_utc_rfc3339, normalize_memory_receipt, push_warning_unique,
    remove_reserve, write_receipt_no_replace,
};
use crate::tmpdir::remove_run_tmp_dir;

/// Exact number of zero-padded decimal digits in a ticket filename (`u64` max is 20 digits).
pub const TICKET_FILENAME_DIGITS: usize = 20;

/// Maximum byte size accepted when reading `ticket.counter`.
const MAX_TICKET_COUNTER_BYTES: usize = 64;

/// Maximum byte size accepted when reading state JSON records (`ticket` or `run.json`).
pub(crate) const MAX_STATE_JSON_BYTES: usize = 1024 * 1024;

/// Private directory permission mode (`0o700`).
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Private file permission mode (`0o600`).
const PRIVATE_FILE_MODE: u32 = 0o600;

/// Maximum retry attempts when creating/verifying a private state directory concurrently.
const MAX_ENSURE_DIR_ATTEMPTS: usize = 8;

/// Phase of a run record. Phases move forward only: `Running -> Reaping -> Finished`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum RunPhase {
    Running,
    Reaping,
    Finished,
}

impl RunPhase {
    /// Empty marker filename stored inside `runs/<run_id>/`.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Running => "phase.running",
            Self::Reaping => "phase.reaping",
            Self::Finished => "phase.finished",
        }
    }

    /// Lowercase phase name for diagnostics and JSON status documents.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Reaping => "reaping",
            Self::Finished => "finished",
        }
    }

    /// Returns `true` if moving from `self` to `next` is a valid forward transition.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Running, Self::Reaping | Self::Finished) | (Self::Reaping, Self::Finished)
        )
    }
}

/// Encodes a filesystem path into a lossy UTF-8 string plus raw OS bytes when non-UTF-8.
#[must_use]
pub fn encode_path(path: &Path) -> (String, Option<Vec<u8>>) {
    match path.to_str() {
        Some(s) => (s.to_owned(), None),
        None => (
            path.to_string_lossy().into_owned(),
            Some(path.as_os_str().as_bytes().to_vec()),
        ),
    }
}

/// Decodes a path stored via [`encode_path`], preferring exact raw OS bytes when present.
#[must_use]
pub fn decode_path(lossy: &str, raw_bytes: Option<&[u8]>) -> PathBuf {
    match raw_bytes {
        Some(bytes) => PathBuf::from(OsString::from_vec(bytes.to_vec())),
        None => PathBuf::from(lossy),
    }
}

/// JSON metadata stored in `queue/<20-digit-ticket>.json` while a waiter holds its lock.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TicketRecord {
    pub ticket: u64,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub pid: u32,
    #[serde(default)]
    pub label: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub queued_at_ms: u64,
}

impl TicketRecord {
    /// Creates a ticket record for a queued waiter.
    #[must_use]
    pub fn new(
        ticket: u64,
        run_id: String,
        pid: u32,
        label: String,
        cwd: &Path,
        queued_at_ms: u64,
    ) -> Self {
        let (cwd_lossy, cwd_bytes) = encode_path(cwd);
        Self {
            ticket,
            run_id,
            pid,
            label,
            cwd: cwd_lossy,
            cwd_bytes,
            queued_at_ms,
        }
    }

    /// Returns the exact working directory path of the queued waiter.
    #[must_use]
    pub fn cwd_path(&self) -> PathBuf {
        decode_path(&self.cwd, self.cwd_bytes.as_deref())
    }
}

/// JSON metadata stored in `runs/<run_id>/run.json` for an active or finished run.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RunRecord {
    pub run_id: String,
    #[serde(default)]
    pub label: String,
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub slot: Option<usize>,
    /// Configured slot ceiling at admission. Older records only contain the slot index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot_count: Option<usize>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub queued_at: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub boot_id: Option<String>,
    #[serde(default)]
    pub keep_tmp: bool,
    #[serde(default)]
    pub tmp_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tmp_dir_bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub memory_cap_bytes: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_now_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

impl RunRecord {
    /// Creates a minimal run record for an active run.
    #[must_use]
    pub fn new(run_id: String, label: String, cwd: &Path, slot: Option<usize>) -> Self {
        let (cwd_lossy, cwd_bytes) = encode_path(cwd);
        Self {
            run_id,
            label,
            cwd: cwd_lossy,
            cwd_bytes,
            slot,
            slot_count: None,
            pid: Some(std::process::id()),
            queued_at: None,
            started_at: None,
            boot_id: None,
            keep_tmp: false,
            tmp_dir: None,
            tmp_dir_bytes: None,
            memory_cap_bytes: None,
            timeout_ms: None,
            memory_now_bytes: None,
            elapsed_ms: None,
        }
    }

    /// Returns the exact working directory path of the run.
    #[must_use]
    pub fn cwd_path(&self) -> PathBuf {
        decode_path(&self.cwd, self.cwd_bytes.as_deref())
    }
}

/// Formats a ticket number as a 20-digit zero-padded JSON filename
/// (for example `00000000000000000042.json`).
#[must_use]
pub fn format_ticket_filename(ticket: u64) -> String {
    format!("{ticket:0width$}.json", width = TICKET_FILENAME_DIGITS)
}

/// Parses a ticket filename strictly matching 20 ASCII decimal digits followed by `.json`.
///
/// Any other filename (wrong digit count, non-digits, `u64` overflow, `.corrupt`, etc.)
/// returns `None`.
#[must_use]
pub fn parse_ticket_filename(name: &OsStr) -> Option<u64> {
    let text = name.to_str()?;
    let stem = text.strip_suffix(".json")?;
    if stem.len() != TICKET_FILENAME_DIGITS || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse::<u64>().ok()
}

/// Separates queue directory entry names into valid numeric tickets sorted in
/// ascending `u64` order and non-matching filenames to ignore and report.
#[must_use]
pub fn sort_ticket_entries(
    entries: impl IntoIterator<Item = OsString>,
) -> (Vec<(u64, OsString)>, Vec<OsString>) {
    let mut valid = Vec::new();
    let mut ignored = Vec::new();
    for name in entries {
        if let Some(num) = parse_ticket_filename(&name) {
            valid.push((num, name));
        } else {
            ignored.push(name);
        }
    }
    valid.sort_by_key(|(num, _)| *num);
    ignored.sort();
    (valid, ignored)
}

/// Computes the next ticket number: `max(counter, highest_in_queue) + 1`.
///
/// Returns `None` only on `u64::MAX` overflow.
#[must_use]
pub fn compute_next_ticket(counter: u64, queue_tickets: &[u64]) -> Option<u64> {
    let highest = queue_tickets.iter().copied().fold(counter, u64::max);
    highest.checked_add(1)
}

/// Formats the canonical lock filename for slot `slot_index` (`slot-<n>.lock`).
#[must_use]
pub fn format_slot_filename(slot_index: usize) -> String {
    format!("slot-{slot_index}.lock")
}

/// Parses a slot lock filename (`slot-<n>.lock` or `<n>.lock`) into its slot index.
#[must_use]
pub fn parse_slot_filename(name: &OsStr) -> Option<usize> {
    let text = name.to_str()?;
    let stem = text.strip_suffix(".lock")?;
    let digits = stem.strip_prefix("slot-").unwrap_or(stem);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

/// Generates a random hex suffix for temporary state files.
fn random_hex_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes)
        .map_err(|err| io::Error::other(format!("getrandom failed: {err}")))?;
    let mut hex = String::with_capacity(16);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Atomically writes `bytes` to `path` via a unique sibling temporary file
/// (`O_CREAT | O_EXCL | O_CLOEXEC`, mode `0o600`) and `rename(2)`.
///
/// Used for ephemeral same-boot coordination files (`run.json`, `ticket.counter`,
/// `retention.stamp`) where `rename(2)` provides atomic visibility across process
/// crashes (`SIGKILL`) without per-update disk flushes. Durable files that must
/// survive power loss or disk-full conditions (`reserve`, `receipt.json`, prune
/// journals) call `sync_all()` explicitly per sections 3.5.7 and 5.5.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target path `{}` has no parent directory", path.display()),
        )
    })?;
    let base_name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| "state".into());

    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..16 {
        let suffix = random_hex_suffix()?;
        let candidate = parent.join(format!(".tmp.{base_name}.{suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    let (Some(tmp_path), Some(mut file)) = (tmp_path, file) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("failed to create unique temp file for `{}`", path.display()),
        ));
    };

    let write_res = file.write_all(bytes);

    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Renames a corrupt state file to `<path>.corrupt` so it does not stall the queue
/// (sections 3.3.3 and 5.3).
///
/// Returns `Ok(None)` if `path` disappeared before it could be renamed.
pub fn quarantine_corrupt(path: &Path) -> io::Result<Option<PathBuf>> {
    let mut target_os = path.as_os_str().to_os_string();
    target_os.push(".corrupt");
    let target = PathBuf::from(target_os);
    match fs::rename(path, &target) {
        Ok(()) => Ok(Some(target)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Returns `true` if `run_id` is a safe single path component (non-empty, not `.` or `..`,
/// not a reserved `.tmp.*` or `*.corrupt` name, and containing no `/` or NUL byte).
#[must_use]
pub fn is_valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id != "."
        && run_id != ".."
        && !run_id.starts_with(".tmp.")
        && !run_id.ends_with(".corrupt")
        && !run_id.bytes().any(|b| b == b'/' || b == 0)
}

/// Strips trailing `/` bytes from `path` while preserving `"/"`.
fn strip_trailing_slashes(path: PathBuf) -> PathBuf {
    let bytes = path.as_os_str().as_bytes();
    let mut end = bytes.len();
    while end > 1 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    if end == bytes.len() {
        path
    } else {
        PathBuf::from(OsString::from_vec(bytes[..end].to_vec()))
    }
}

/// Reads a regular file up to `max_bytes`, rejecting symlinks, non-regular files,
/// and oversized files without following symlinks or blocking on FIFOs.
pub fn read_regular_capped(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = open_regular_readonly(path)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "`{}` exceeds maximum state file size ({max_bytes} bytes)",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Reads and deserializes a [`TicketRecord`] from `path`.
pub fn read_ticket_record(path: &Path) -> io::Result<TicketRecord> {
    let bytes = read_regular_capped(path, MAX_STATE_JSON_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt ticket record `{}`: {err}", path.display()),
        )
    })
}

/// Apply the reader's cap before the atomic rename. Keep the previous recovery
/// record intact even when mandatory metadata alone cannot fit.
pub(crate) fn write_run_json(run_dir: &Path, record: &impl Serialize) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(record)
        .map_err(|err| io::Error::other(format!("serialize run record: {err}")))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_STATE_JSON_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "run.json exceeds the recovery reader limit",
        ));
    }
    atomic_write_file(&run_dir.join("run.json"), &bytes)
}

/// Reads and deserializes a [`RunRecord`] from `path`.
pub fn read_run_record(path: &Path) -> io::Result<RunRecord> {
    let bytes = read_regular_capped(path, MAX_STATE_JSON_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("corrupt run record `{}`: {err}", path.display()),
        )
    })
}

/// Creates the initial `phase.running` marker file inside `run_dir` with mode `0o600`.
pub fn write_initial_phase(run_dir: &Path) -> io::Result<()> {
    let path = run_dir.join(RunPhase::Running.file_name());
    let _file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(&path)?;
    Ok(())
}

/// Advances the phase marker inside `run_dir` from `from` to `to` via `rename(2)`.
///
/// Rejects backward or same-phase transitions with `InvalidInput`.
pub fn transition_phase(run_dir: &Path, from: RunPhase, to: RunPhase) -> io::Result<()> {
    if !from.can_transition_to(to) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid run phase transition: {} -> {}",
                from.as_str(),
                to.as_str()
            ),
        ));
    }
    let src = run_dir.join(from.file_name());
    let dst = run_dir.join(to.file_name());
    fs::rename(&src, &dst)
}

/// Reads the phase of `run_dir` in strict forward order: `running`, then `reaping`,
/// then `finished` (section 3.3.3).
///
/// If all three files are absent on the first pass, repeats the forward check once
/// before returning `Ok(None)`.
pub fn read_phase_in_dir(run_dir: &Path) -> io::Result<Option<RunPhase>> {
    const ORDER: [RunPhase; 3] = [RunPhase::Running, RunPhase::Reaping, RunPhase::Finished];

    for _attempt in 0..2 {
        for phase in ORDER {
            let path = run_dir.join(phase.file_name());
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_file() => return Ok(Some(phase)),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("phase marker `{}` is not a regular file", path.display()),
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
        }
    }

    Ok(None)
}

/// Paths inside the `runleash` state directory.
#[derive(Clone, Debug)]
pub struct StateLayout {
    pub root: PathBuf,
}

impl StateLayout {
    /// Creates a [`StateLayout`], stripping any trailing slashes from `root`
    /// (preserving `"/"`) so symlinked paths cannot bypass `O_NOFOLLOW` or `lstat`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root: strip_trailing_slashes(root),
        }
    }

    #[must_use]
    pub fn admission_lock_path(&self) -> PathBuf {
        self.root.join("admission.lock")
    }

    #[must_use]
    pub fn ticket_counter_path(&self) -> PathBuf {
        self.root.join("ticket.counter")
    }

    #[must_use]
    pub fn retention_stamp_path(&self) -> PathBuf {
        self.root.join("retention.last")
    }

    #[must_use]
    pub fn queue_dir(&self) -> PathBuf {
        self.root.join("queue")
    }

    #[must_use]
    pub fn slots_dir(&self) -> PathBuf {
        self.root.join("slots")
    }

    #[must_use]
    pub fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    #[must_use]
    pub fn slot_lock_path(&self, slot_index: usize) -> PathBuf {
        self.slots_dir().join(format_slot_filename(slot_index))
    }

    #[must_use]
    pub fn ticket_path(&self, ticket: u64) -> PathBuf {
        self.queue_dir().join(format_ticket_filename(ticket))
    }

    /// Returns `runs/<run_id>` if `run_id` is a valid single path component,
    /// or `None` if `run_id` is empty, `.`, `..`, or contains `/` or NUL.
    #[must_use]
    pub fn try_run_dir(&self, run_id: &str) -> Option<PathBuf> {
        is_valid_run_id(run_id).then(|| self.runs_dir().join(run_id))
    }

    /// Returns `runs/<run_id>/run.lock` if `run_id` is valid, or `None`.
    #[must_use]
    pub fn try_run_lock_path(&self, run_id: &str) -> Option<PathBuf> {
        self.try_run_dir(run_id).map(|dir| dir.join("run.lock"))
    }

    /// Returns `runs/<run_id>/run.json` if `run_id` is valid, or `None`.
    #[must_use]
    pub fn try_run_record_path(&self, run_id: &str) -> Option<PathBuf> {
        self.try_run_dir(run_id).map(|dir| dir.join("run.json"))
    }

    /// Creates `<root>`, `admission.lock`, `slots/`, `queue/`, and `runs/` with
    /// private modes (`0o700` for directories, `0o600` for `admission.lock`),
    /// verifying via descriptors that each entry is real (not a symlink) and
    /// owned by the current effective user ID (sections 3.7.3 and 5.9).
    ///
    /// `admission.lock` is created before `slots/`, `queue/`, and `runs/` so
    /// read-only observers serialize against `admission.lock` as soon as any
    /// queue or slot directory exists on disk.
    pub fn ensure_private_dirs(&self) -> io::Result<()> {
        if let Some(parent) = self.root.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let euid = current_euid();
        ensure_private_dir(&self.root, euid)?;
        ensure_private_file(&self.admission_lock_path(), euid)?;
        for dir in [self.slots_dir(), self.queue_dir(), self.runs_dir()] {
            ensure_private_dir(&dir, euid)?;
        }
        Ok(())
    }

    /// Reads `ticket.counter`, treating a missing or corrupt counter as `0`.
    ///
    /// If `ticket.counter` exists and is corrupt, renames it to `ticket.counter.corrupt`
    /// and returns a warning describing the quarantine (section 3.3.3).
    pub fn read_ticket_counter(&self) -> io::Result<(u64, Vec<String>)> {
        let path = self.ticket_counter_path();
        let bytes = match read_regular_capped(&path, MAX_TICKET_COUNTER_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, Vec::new())),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                let warnings = quarantine_counter_with_warning(&path);
                return Ok((0, warnings));
            }
            Err(err) => return Err(err),
        };

        let parsed = std::str::from_utf8(&bytes).ok().and_then(|text| {
            let trimmed = text.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            trimmed.parse::<u64>().ok()
        });

        match parsed {
            Some(value) => Ok((value, Vec::new())),
            None => {
                let warnings = quarantine_counter_with_warning(&path);
                Ok((0, warnings))
            }
        }
    }

    /// Atomically updates `ticket.counter` with `value`.
    pub fn write_ticket_counter(&self, value: u64) -> io::Result<()> {
        atomic_write_file(&self.ticket_counter_path(), format!("{value}\n").as_bytes())
    }

    /// Atomically writes `run.json` inside `run_dir`.
    pub fn write_run_record(&self, run_dir: &Path, record: &RunRecord) -> io::Result<()> {
        write_run_json(run_dir, record)
    }

    /// Reads the phase of `run_dir` in strict forward order: `running`, `reaping`, `finished`.
    pub fn read_phase(&self, run_dir: &Path) -> io::Result<Option<RunPhase>> {
        read_phase_in_dir(run_dir)
    }
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, with optional fractional
/// seconds) into a [`SystemTime`].
#[must_use]
pub fn parse_utc_rfc3339(text: &str) -> Option<SystemTime> {
    let trimmed = text.trim();
    let without_z = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))?;
    let (date_part, time_part) = without_z
        .split_once('T')
        .or_else(|| without_z.split_once('t'))?;
    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: u32 = date_iter.next()?.parse().ok()?;
    let day: u32 = date_iter.next()?.parse().ok()?;
    if date_iter.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hms, frac_nanos) = match time_part.split_once('.') {
        Some((hms, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let mut nanos: u32 = 0;
            let mut scale: u32 = 100_000_000;
            for b in frac.bytes().take(9) {
                nanos = nanos.saturating_add(u32::from(b - b'0').saturating_mul(scale));
                scale /= 10;
            }
            (hms, nanos)
        }
        None => (time_part, 0),
    };

    let mut time_iter = hms.split(':');
    let hour: u64 = time_iter.next()?.parse().ok()?;
    let minute: u64 = time_iter.next()?.parse().ok()?;
    let second: u64 = time_iter.next()?.parse().ok()?;
    if time_iter.next().is_some() || hour >= 24 || minute >= 60 || second > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    let total_secs = u64::try_from(days)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second.min(59))?;
    UNIX_EPOCH.checked_add(Duration::new(total_secs, frac_nanos))
}

/// Inverse of Howard Hinnant's civil-from-days algorithm (Y/M/D -> days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => return None,
    };
    if day < 1 || day > max_day {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = u64::try_from(y - era * 400).ok()?;
    let m = u64::from(month);
    let d = u64::from(day);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let doe_i64 = i64::try_from(doe).ok()?;
    Some(era * 146_097 + doe_i64 - 719_468)
}

/// A stale run record claimed under `admission.lock` by locking its `run.lock` and
/// advancing its phase to `reaping` (section 5.3).
///
/// The caller releases `admission.lock` BEFORE performing slow reaping and cleanup on
/// this record.
#[derive(Debug)]
pub struct ClaimedStaleRun {
    pub run_id: String,
    pub run_dir: PathBuf,
    pub run_lock: FileLock,
}

/// Result of cleaning up one claimed stale run record (section 5.3).
#[derive(Clone, Debug, Default)]
pub struct StaleCleanupReport {
    pub signals_sent: Vec<Signal>,
    pub survivors: Vec<ReapProcessEntry>,
    pub skipped_signalling_earlier_boot: bool,
    pub tmp_removed: bool,
    pub receipt_written: bool,
    pub warnings: Vec<String>,
}

/// Cleans up a stale run record claimed under `admission.lock` (section 5.3).
///
/// Must be called AFTER `admission.lock` has been released. Runs:
/// 1. Reads `run.json` (quarantining corrupt `run.json` to `run.json.corrupt`).
/// 2. Checks `boot_id`: records from an earlier boot skip signalling and only clean files.
/// 3. For same-boot records, runs the section 4.5 recovery tracker and full reap sequence
///    until a fresh scan finds nothing (never signalling unverified session members, R3).
/// 4. Removes the temp directory via `SafeFs` after verifying `(dev, ino)` unless `keep_tmp`.
/// 5. Publishes a `supervisor_lost` receipt with no-replace rename if none exists.
/// 6. Sets phase to `finished` (even if survivors remain so the queue never stalls) and
///    releases `claimed.run_lock`.
pub fn cleanup_claimed_stale_run<F: SafeFs>(
    claimed: ClaimedStaleRun,
    table: &dyn ProcessTable,
    control: &dyn ProcessControl,
    safe_fs: &F,
    current_boot: Option<&str>,
) -> StaleCleanupReport {
    let ClaimedStaleRun {
        run_id,
        run_dir,
        run_lock,
    } = claimed;
    let mut report = StaleCleanupReport::default();

    let record = match PersistedRunRecord::read_from_dir(&run_dir) {
        Ok(rec) => rec,
        Err(err) => {
            let run_json_path = run_dir.join("run.json");
            if err.kind() == io::ErrorKind::InvalidData {
                match quarantine_corrupt(&run_json_path) {
                    Ok(Some(dest)) => report.warnings.push(format!(
                        "corrupt run record `{}` quarantined to `{}`",
                        run_json_path.display(),
                        dest.display()
                    )),
                    Ok(None) => {}
                    Err(qerr) => report.warnings.push(format!(
                        "corrupt run record `{}` could not be quarantined: {qerr}",
                        run_json_path.display()
                    )),
                }
            } else {
                report.warnings.push(format!(
                    "stale run `{run_id}` has unreadable run.json: {err}"
                ));
            }
            remove_reserve(&run_dir);
            finalize_phase_finished(&run_dir);
            drop(run_lock);
            return report;
        }
    };

    let mut receipt_warnings = record.warnings.clone();
    let same_boot = boot_id_matches(record.base.boot_id.as_deref(), current_boot);

    let (signals_sent, survivors) = if !same_boot {
        report.skipped_signalling_earlier_boot = true;
        (Vec::new(), Vec::new())
    } else {
        let leader = record.leader.filter(|l| l.pid > 1);
        let mut stored_identities: HashSet<ProcId> = HashSet::new();
        for &id in &record.tracked {
            if id.pid > 1 && id.start.is_some() {
                stored_identities.insert(id);
            }
        }
        if let Some(l) = leader {
            if l.start.is_some() {
                stored_identities.insert(l);
            }
        }

        let my_pid = i32::try_from(std::process::id()).unwrap_or(0);
        let mut excluded_pids = HashSet::new();
        if my_pid > 1 {
            excluded_pids.insert(my_pid);
        }
        if record.supervisor_pid > 1 {
            excluded_pids.insert(record.supervisor_pid);
        }
        if let Some(gpid) = record.guardian_pid {
            if gpid > 1 {
                excluded_pids.insert(gpid);
            }
        }

        reap_for_recovery(
            table,
            control,
            leader,
            &stored_identities,
            &record.output_pipes,
            Some(OsStr::new(&record.base.run_id)),
            &excluded_pids,
            true,
            Duration::from_millis(record.grace_interrupt_ms),
            Duration::from_millis(record.grace_terminate_ms),
            Duration::from_millis(record.grace_kill_ms),
            &mut receipt_warnings,
        )
    };

    // Remove temp directory via SafeFs after verifying stored (dev, ino), unless keep_tmp.
    let tmp_path_opt = record.tmp_dir_path();
    let (tmp_removed, kept_tmp_path, kept_tmp_path_b64) = if record.base.keep_tmp {
        let (p, b64) = tmp_path_opt
            .as_deref()
            .map(encode_json_path)
            .map_or((None, None), |(s, b)| (Some(s), b));
        (false, p, b64)
    } else if let (Some(tmp_path), Some(expected_id)) = (&tmp_path_opt, record.tmp_file_id) {
        match remove_run_tmp_dir(safe_fs, tmp_path, expected_id) {
            Ok(()) => (true, None, None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (true, None, None),
            Err(_) => {
                push_warning_unique(&mut receipt_warnings, RunWarning::CleanupFailed);
                (false, None, None)
            }
        }
    } else if tmp_path_opt.is_some() {
        push_warning_unique(&mut receipt_warnings, RunWarning::CleanupFailed);
        (false, None, None)
    } else {
        (true, None, None)
    };

    remove_reserve(&run_dir);

    let receipt = build_supervisor_lost_receipt(
        &run_dir,
        &record,
        signals_sent.clone(),
        survivors.clone(),
        (tmp_removed, kept_tmp_path, kept_tmp_path_b64),
        receipt_warnings,
    );
    let receipt_path = run_dir.join("receipt.json");
    match write_receipt_no_replace(safe_fs, &receipt_path, &receipt) {
        Ok(outcome) => {
            report.receipt_written = outcome == crate::receipt::ReceiptWriteOutcome::Written;
        }
        Err(err) => {
            report.warnings.push(format!(
                "failed to write supervisor_lost receipt for stale run `{run_id}`: {err}"
            ));
        }
    }

    finalize_phase_finished(&run_dir);

    report.signals_sent = signals_sent;
    report.survivors = survivors;
    report.tmp_removed = tmp_removed;

    drop(run_lock);
    report
}

fn finalize_phase_finished(run_dir: &Path) {
    if transition_phase(run_dir, RunPhase::Reaping, RunPhase::Finished).is_ok() {
        return;
    }
    if transition_phase(run_dir, RunPhase::Running, RunPhase::Finished).is_ok() {
        return;
    }
    if matches!(read_phase_in_dir(run_dir), Ok(Some(RunPhase::Finished))) {
        return;
    }
    let path = run_dir.join(RunPhase::Finished.file_name());
    if let Ok(file) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(&path)
    {
        let _ = file.sync_all();
    }
}

pub(crate) fn build_supervisor_lost_receipt(
    run_dir: &Path,
    record: &PersistedRunRecord,
    signals: Vec<Signal>,
    survivors: Vec<ReapProcessEntry>,
    (tmp_removed, tmp_path, tmp_path_b64): (bool, Option<String>, Option<String>),
    warnings: Vec<RunWarning>,
) -> RunReceipt {
    let now = SystemTime::now();
    let now_rfc3339 = format_utc_rfc3339(now);
    let cwd_path = record.base.cwd_path();
    let (cwd, cwd_b64) = encode_json_path(&cwd_path);

    let limits = record.limits.clone().unwrap_or(RunLimitsDoc {
        memory_bytes: record.base.memory_cap_bytes.unwrap_or(0),
        timeout_ms: record.base.timeout_ms,
        disk_floor_bytes: 0,
        log_cap_bytes: 0,
    });

    // A later cleaner can run days after the last sample. Prefer the supervisor's
    // monotonic duration and estimate from wall time only before the first sample.
    let elapsed_ms = record
        .base
        .elapsed_ms
        .filter(|&ms| ms > 0)
        .or_else(|| {
            record
                .base
                .started_at
                .as_deref()
                .and_then(parse_utc_rfc3339)
                .and_then(|start| now.duration_since(start).ok())
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        })
        .unwrap_or(0);

    let memory = record.memory.clone().map(normalize_memory_receipt);
    let disk = record
        .disk_min_free_bytes
        .map(|min_free_bytes| DiskReceipt { min_free_bytes });
    let log = record.log_path.as_ref().map(|path| LogReceipt {
        path: path.clone(),
        path_b64: record.log_path_b64.clone(),
        // The log can advance after the latest periodic snapshot. Use only the
        // regular file in this run directory, never a path supplied by JSON.
        bytes: open_regular_readonly(&run_dir.join("output.log"))
            .and_then(|file| file.metadata())
            .map_or(record.log_bytes, |meta| meta.len()),
        truncated: record.log_truncated,
    });

    RunReceipt {
        schema: RUN_SCHEMA_V1.to_owned(),
        run_id: record.base.run_id.clone(),
        runleash_version: if record.runleash_version.is_empty() {
            env!("CARGO_PKG_VERSION").to_owned()
        } else {
            record.runleash_version.clone()
        },
        label: record.base.label.clone(),
        command: record.command.clone(),
        cwd,
        cwd_b64,
        outcome: RunOutcome::SupervisorLost,
        reason: Some(RunReason::SupervisorLost),
        exit_code: None,
        workload: None,
        queued_at: record
            .base
            .queued_at
            .clone()
            .unwrap_or_else(|| now_rfc3339.clone()),
        started_at: record.base.started_at.clone(),
        finished_at: now_rfc3339,
        queue_ms: record.queue_ms,
        elapsed_ms,
        slot: record.base.slot,
        limits,
        memory,
        disk,
        log,
        reap: Some(ReapReceipt {
            signals,
            lingering: Vec::new(),
            survivors,
            tmp_removed,
            tmp_path,
            tmp_path_b64,
        }),
        warnings,
    }
}

/// Minimum interval between automatic receipt/log retention passes (section 5.3: 1 hour).
pub const RETENTION_INTERVAL: Duration = Duration::from_secs(3_600);

/// Maximum byte size accepted when reading `retention.last`.
const MAX_RETENTION_STAMP_BYTES: usize = 64;

/// Summary of one receipt and log retention pass (section 5.3).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RetentionSummary {
    pub skipped_throttled: bool,
    pub runs_removed: usize,
    pub logs_removed: usize,
    pub warnings: Vec<String>,
}

/// Runs receipt and log retention at most once per hour, tracked via `<state>/retention.last`
/// (section 5.3).
///
/// Active and non-finished runs are never deleted. Expired run directories are deleted
/// oldest-first via [`SafeFs::remove_tree`].
pub fn run_retention_if_due<F: SafeFs>(
    layout: &StateLayout,
    policy: &ReceiptsConfig,
    safe_fs: &F,
    now: SystemTime,
) -> io::Result<RetentionSummary> {
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stamp_path = layout.retention_stamp_path();
    let mut warnings = Vec::new();

    match read_regular_capped(&stamp_path, MAX_RETENTION_STAMP_BYTES) {
        Ok(bytes) => {
            let parsed = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok());
            match parsed {
                Some(last_secs) => {
                    if now_secs >= last_secs
                        && now_secs.saturating_sub(last_secs) < RETENTION_INTERVAL.as_secs()
                    {
                        return Ok(RetentionSummary {
                            skipped_throttled: true,
                            ..RetentionSummary::default()
                        });
                    }
                }
                None => {
                    if let Ok(Some(dest)) = quarantine_corrupt(&stamp_path) {
                        warnings.push(format!(
                            "corrupt retention stamp `{}` quarantined to `{}`",
                            stamp_path.display(),
                            dest.display()
                        ));
                    }
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            if let Ok(Some(dest)) = quarantine_corrupt(&stamp_path) {
                warnings.push(format!(
                    "corrupt retention stamp `{}` quarantined to `{}`",
                    stamp_path.display(),
                    dest.display()
                ));
            }
        }
        Err(err) => return Err(err),
    }

    let mut summary = run_retention_now(layout, policy, safe_fs, now)?;
    summary.warnings.extend(warnings);
    let _ = atomic_write_file(&stamp_path, format!("{now_secs}\n").as_bytes());
    Ok(summary)
}

/// Normalizes `MetadataExt::dev()` to match `UnixSafeFs::identity`'s `FileId.device`.
///
/// On macOS, `dev_t` is a signed 32-bit `i32` which `MetadataExt::dev()` sign-extends
/// to `u64`, whereas `UnixSafeFs::identity` zero-extends through `u32` (matching libproc
/// `vst_dev`). Masking to the low 32 bits ensures synthetic or FUSE volumes with bit 31
/// set match `FileId.device` cleanly without cast warnings.
#[cfg(target_os = "macos")]
#[inline]
const fn normalize_metadata_dev(raw: u64) -> u64 {
    raw & 0xFFFF_FFFF
}

/// Normalizes `MetadataExt::dev()` to match `UnixSafeFs::identity`'s `FileId.device`.
#[cfg(not(target_os = "macos"))]
#[inline]
const fn normalize_metadata_dev(raw: u64) -> u64 {
    raw
}

/// Opens `<state>/runs` via `SafeFs` after verifying that `<state>` and `<state>/runs`
/// are real directories (never symlinks) owned by the current effective UID, with stable
/// `FileId` checks across open.
pub(crate) fn open_verified_runs_dir<F: SafeFs>(
    layout: &StateLayout,
    safe_fs: &F,
) -> io::Result<Option<F::Dir>> {
    let root_meta = match fs::symlink_metadata(&layout.root) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !root_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "state directory `{}` is not a real directory",
                layout.root.display()
            ),
        ));
    }
    let euid = current_euid();
    if root_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "state directory `{}` is owned by uid {}, expected {euid}",
                layout.root.display(),
                root_meta.uid()
            ),
        ));
    }
    let expected_root_id = FileId {
        device: normalize_metadata_dev(root_meta.dev()),
        inode: root_meta.ino(),
    };

    let root_fd = match safe_fs.open_root(&layout.root) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if safe_fs.identity(&root_fd)? != expected_root_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "state directory `{}` changed during open",
                layout.root.display()
            ),
        ));
    }

    let runs_stat = match safe_fs.lstat_at(&root_fd, OsStr::new("runs")) {
        Ok(st) => st,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if runs_stat.kind != FileKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "runs directory `{}` is not a real directory",
                layout.runs_dir().display()
            ),
        ));
    }
    if runs_stat.uid != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "runs directory `{}` is owned by uid {}, expected {euid}",
                layout.runs_dir().display(),
                runs_stat.uid
            ),
        ));
    }

    let runs_fd = match safe_fs.open_dir_beneath(&root_fd, Path::new("runs")) {
        Ok(fd) => fd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if safe_fs.identity(&runs_fd)? != runs_stat.id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "runs directory `{}` changed during open",
                layout.runs_dir().display()
            ),
        ));
    }

    Ok(Some(runs_fd))
}

/// Removes `runs/<run_id>` via descriptor-based [`SafeFs::remove_tree`], never following
/// symlinks and never deleting by path string.
pub(crate) fn remove_run_dir_safe<F: SafeFs>(
    layout: &StateLayout,
    safe_fs: &F,
    run_id: &str,
) -> io::Result<()> {
    if !is_valid_run_id(run_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid run_id `{run_id}`"),
        ));
    }
    let Some(runs_fd) = open_verified_runs_dir(layout, safe_fs)? else {
        return Ok(());
    };
    let name = OsStr::new(run_id);
    let st = match safe_fs.lstat_at(&runs_fd, name) {
        Ok(st) => st,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if st.kind != FileKind::Directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("run entry `{run_id}` is not a directory"),
        ));
    }
    match safe_fs.remove_tree(&runs_fd, name, st.id) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Immediately enforces `[receipts]` retention (`keep_days`, `keep_runs`, `max_total_logs`)
/// oldest-first on finished, unlocked runs (section 5.3).
pub fn run_retention_now<F: SafeFs>(
    layout: &StateLayout,
    policy: &ReceiptsConfig,
    safe_fs: &F,
    now: SystemTime,
) -> io::Result<RetentionSummary> {
    let runs_dir = layout.runs_dir();
    let Some(runs_fd) = open_verified_runs_dir(layout, safe_fs)? else {
        return Ok(RetentionSummary::default());
    };

    let mut entry_names: Vec<OsString> = Vec::new();
    safe_fs.read_dir(&runs_fd, &mut |name| {
        entry_names.push(name.to_os_string());
        std::ops::ControlFlow::Continue(())
    })?;

    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    struct RetentionCandidate {
        run_id: String,
        name: OsString,
        file_id: FileId,
        finished_secs: u64,
        log_bytes: u64,
    }

    let mut candidates: Vec<RetentionCandidate> = Vec::new();
    let mut active_log_bytes: u64 = 0;

    for name in entry_names {
        let lossy = name.to_string_lossy();
        if lossy.starts_with(".tmp.") || lossy.ends_with(".corrupt") {
            continue;
        }
        let Ok(st) = safe_fs.lstat_at(&runs_fd, &name) else {
            continue;
        };
        if st.kind != FileKind::Directory {
            continue;
        }
        let run_dir = runs_dir.join(&name);

        let log_bytes = safe_fs
            .open_dir_beneath(&runs_fd, Path::new(&name))
            .ok()
            .and_then(|dir_fd| safe_fs.lstat_at(&dir_fd, OsStr::new("output.log")).ok())
            .filter(|log_st| log_st.kind == FileKind::Regular)
            .map_or(0, |log_st| log_st.size);

        // Active, reaping, or still-locked runs are NEVER deleted (section 5.3).
        let is_finished = matches!(read_phase_in_dir(&run_dir), Ok(Some(RunPhase::Finished)));
        let lock_held = is_locked_by_other(&run_dir.join("run.lock")).unwrap_or(true);
        if !is_finished || lock_held {
            active_log_bytes = active_log_bytes.saturating_add(log_bytes);
            continue;
        }

        let finished_secs = finished_timestamp_secs(&run_dir).unwrap_or(0);
        candidates.push(RetentionCandidate {
            run_id: lossy.into_owned(),
            name,
            file_id: st.id,
            finished_secs,
            log_bytes,
        });
    }

    // Oldest first; tie-break by lexicographical ULID run_id.
    candidates.sort_by(|a, b| {
        a.finished_secs
            .cmp(&b.finished_secs)
            .then_with(|| a.run_id.cmp(&b.run_id))
    });

    let mut summary = RetentionSummary::default();
    let cutoff_secs = now_secs.saturating_sub(u64::from(policy.keep_days).saturating_mul(86_400));

    let mut kept: Vec<RetentionCandidate> = Vec::with_capacity(candidates.len());

    // Pass 1: Delete finished runs older than `keep_days`.
    for cand in candidates {
        if cand.finished_secs < cutoff_secs {
            if safe_fs
                .remove_tree(&runs_fd, &cand.name, cand.file_id)
                .is_ok()
            {
                summary.runs_removed += 1;
            }
        } else {
            kept.push(cand);
        }
    }

    // Pass 2: Enforce `keep_runs` (oldest first).
    let mut excess = kept.len().saturating_sub(policy.keep_runs);
    let mut remaining: Vec<RetentionCandidate> = Vec::with_capacity(kept.len() - excess);
    for cand in kept {
        if excess > 0
            && safe_fs
                .remove_tree(&runs_fd, &cand.name, cand.file_id)
                .is_ok()
        {
            summary.runs_removed += 1;
            excess -= 1;
            continue;
        }
        remaining.push(cand);
    }

    // Pass 3: Enforce `max_total_logs_bytes` by removing oldest finished run directories
    // holding logs via descriptor-based `SafeFs::remove_tree` (never deleting by path string).
    let mut total_log_bytes: u64 = active_log_bytes;
    for cand in &remaining {
        total_log_bytes = total_log_bytes.saturating_add(cand.log_bytes);
    }

    for cand in &mut remaining {
        if total_log_bytes <= policy.max_total_logs_bytes {
            break;
        }
        if cand.log_bytes == 0 {
            continue;
        }
        if safe_fs
            .remove_tree(&runs_fd, &cand.name, cand.file_id)
            .is_ok()
        {
            total_log_bytes = total_log_bytes.saturating_sub(cand.log_bytes);
            cand.log_bytes = 0;
            summary.runs_removed += 1;
            summary.logs_removed += 1;
        }
    }

    Ok(summary)
}

fn finished_timestamp_secs(run_dir: &Path) -> Option<u64> {
    if let Ok(bytes) = read_regular_capped(&run_dir.join("receipt.json"), MAX_STATE_JSON_BYTES) {
        if let Ok(receipt) = serde_json::from_slice::<RunReceipt>(&bytes) {
            if let Some(t) = parse_utc_rfc3339(&receipt.finished_at) {
                if let Ok(d) = t.duration_since(UNIX_EPOCH) {
                    return Some(d.as_secs());
                }
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(run_dir.join(RunPhase::Finished.file_name())) {
        if let Ok(modified) = meta.modified() {
            if let Ok(d) = modified.duration_since(UNIX_EPOCH) {
                return Some(d.as_secs());
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(run_dir) {
        if let Ok(modified) = meta.modified() {
            if let Ok(d) = modified.duration_since(UNIX_EPOCH) {
                return Some(d.as_secs());
            }
        }
    }
    None
}

fn quarantine_counter_with_warning(path: &Path) -> Vec<String> {
    match quarantine_corrupt(path) {
        Ok(Some(dest)) => vec![format!(
            "corrupt ticket counter `{}` quarantined to `{}`",
            path.display(),
            dest.display()
        )],
        Ok(None) => Vec::new(),
        Err(err) => vec![format!(
            "corrupt ticket counter `{}` could not be quarantined: {err}",
            path.display()
        )],
    }
}

fn ensure_private_dir(dir: &Path, expected_uid: u32) -> io::Result<()> {
    for _ in 0..MAX_ENSURE_DIR_ATTEMPTS {
        match verify_and_chmod_private_dir(dir, expected_uid) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
                    Ok(()) => {
                        // Verify via descriptor and enforce 0o700 regardless of process umask
                        // or inherited setgid bits, avoiding path-based chmod TOCTOU.
                        match verify_and_chmod_private_dir(dir, expected_uid) {
                            Ok(()) => return Ok(()),
                            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                            Err(err) => return Err(err),
                        }
                    }
                    Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                        // Concurrent creation race: loop to verify ownership and type.
                        continue;
                    }
                    Err(create_err) => return Err(create_err),
                }
            }
            Err(err) => return Err(err),
        }
    }

    Err(io::Error::other(format!(
        "state directory `{}` kept changing during initialization",
        dir.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use proptest::prelude::*;
    use tempfile::TempDir;

    #[test]
    fn ensure_private_dirs_creates_0700_layout_and_rejects_symlinks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("nested").join("state");
        let layout = StateLayout::new(root.clone());
        layout.ensure_private_dirs().unwrap();

        for dir in [
            root.clone(),
            layout.slots_dir(),
            layout.queue_dir(),
            layout.runs_dir(),
        ] {
            let meta = fs::symlink_metadata(&dir).unwrap();
            assert!(meta.file_type().is_dir());
            assert_eq!(meta.mode() & 0o777, 0o700);
        }

        // admission.lock must be created eagerly with mode 0o600.
        let lock_meta = fs::symlink_metadata(layout.admission_lock_path()).unwrap();
        assert!(lock_meta.file_type().is_file());
        assert_eq!(lock_meta.mode() & 0o777, 0o600);

        // Loose permissions on an existing directory must be tightened back to 0o700.
        fs::set_permissions(layout.queue_dir(), fs::Permissions::from_mode(0o755)).unwrap();
        layout.ensure_private_dirs().unwrap();
        let tightened = fs::symlink_metadata(layout.queue_dir()).unwrap();
        assert_eq!(tightened.mode() & 0o7777, 0o700);

        // Replacing queue with a symlink must be refused.
        let outside = TempDir::new().unwrap();
        fs::remove_dir(layout.queue_dir()).unwrap();
        std::os::unix::fs::symlink(outside.path(), layout.queue_dir()).unwrap();
        let err = layout.ensure_private_dirs().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn trailing_slash_symlink_state_dir_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let real_target = tmp.path().join("real-target");
        fs::create_dir(&real_target).unwrap();
        fs::set_permissions(&real_target, fs::Permissions::from_mode(0o755)).unwrap();

        let link = tmp.path().join("symlink-state");
        std::os::unix::fs::symlink(&real_target, &link).unwrap();

        // Trailing slashes must be stripped while preserving "/".
        assert_eq!(StateLayout::new(PathBuf::from("/")).root, Path::new("/"));
        assert_eq!(StateLayout::new(PathBuf::from("///")).root, Path::new("/"));

        for raw in [
            PathBuf::from(format!("{}/", link.display())),
            PathBuf::from(format!("{}///", link.display())),
        ] {
            let layout = StateLayout::new(raw);
            assert_eq!(layout.root, link);
            let err = layout.ensure_private_dirs().unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }

        // Symlink target's permissions must remain untouched (no chmod through symlink).
        let target_mode = fs::symlink_metadata(&real_target).unwrap().mode() & 0o777;
        assert_eq!(target_mode, 0o755);
        assert!(!real_target.join("slots").exists());
        assert!(!real_target.join("admission.lock").exists());
    }

    #[test]
    fn run_id_validation_rejects_traversal_and_special_names() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));

        for invalid in [
            "/tmp/attacker",
            "../other",
            ".",
            "..",
            "",
            "a/b",
            "a\0b",
            "/",
        ] {
            assert!(
                !is_valid_run_id(invalid),
                "expected invalid run_id `{invalid:?}`"
            );
            assert!(layout.try_run_dir(invalid).is_none());
            assert!(layout.try_run_lock_path(invalid).is_none());
            assert!(layout.try_run_record_path(invalid).is_none());
        }

        for valid in ["run-01", "abc_123.xyz", "..."] {
            assert!(is_valid_run_id(valid), "expected valid run_id `{valid:?}`");
            assert_eq!(
                layout.try_run_dir(valid),
                Some(layout.runs_dir().join(valid))
            );
            assert_eq!(
                layout.try_run_lock_path(valid),
                Some(layout.runs_dir().join(valid).join("run.lock"))
            );
            assert_eq!(
                layout.try_run_record_path(valid),
                Some(layout.runs_dir().join(valid).join("run.json"))
            );
        }
    }

    #[test]
    fn read_regular_capped_rejects_symlinks_dirs_and_oversized_files() {
        let tmp = TempDir::new().unwrap();
        let reg = tmp.path().join("ok.txt");
        fs::write(&reg, b"12345").unwrap();
        assert_eq!(read_regular_capped(&reg, 5).unwrap(), b"12345");
        assert_eq!(
            read_regular_capped(&reg, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert_eq!(
            read_regular_capped(&link, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let dir = tmp.path().join("subdir");
        fs::create_dir(&dir).unwrap();
        assert_eq!(
            read_regular_capped(&dir, 64).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn corrupt_ticket_counter_is_quarantined_and_counts_as_zero() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        // Missing counter -> 0, no warnings.
        let (val, warnings) = layout.read_ticket_counter().unwrap();
        assert_eq!(val, 0);
        assert!(warnings.is_empty());

        // Valid counter -> parsed value.
        layout.write_ticket_counter(501).unwrap();
        let (val, warnings) = layout.read_ticket_counter().unwrap();
        assert_eq!(val, 501);
        assert!(warnings.is_empty());

        // Corrupt counter -> renamed to .corrupt, warning emitted, value is 0.
        fs::write(layout.ticket_counter_path(), "not-a-number\n").unwrap();
        let (val, warnings) = layout.read_ticket_counter().unwrap();
        assert_eq!(val, 0);
        assert_eq!(warnings.len(), 1);
        assert!(!layout.ticket_counter_path().exists());
        let corrupt = layout.root.join("ticket.counter.corrupt");
        assert!(corrupt.exists());
        assert_eq!(fs::read_to_string(corrupt).unwrap(), "not-a-number\n");
    }

    #[test]
    fn phase_transitions_are_forward_only_and_concurrent_reader_never_misses_phase() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let run_dir = layout.try_run_dir("run-phase-basic").unwrap();
        fs::create_dir(&run_dir).unwrap();
        assert_eq!(layout.read_phase(&run_dir).unwrap(), None);

        write_initial_phase(&run_dir).unwrap();
        assert_eq!(
            layout.read_phase(&run_dir).unwrap(),
            Some(RunPhase::Running)
        );

        // Backward/invalid transitions fail cleanly.
        assert!(transition_phase(&run_dir, RunPhase::Reaping, RunPhase::Running).is_err());
        assert!(transition_phase(&run_dir, RunPhase::Finished, RunPhase::Reaping).is_err());
        assert!(transition_phase(&run_dir, RunPhase::Running, RunPhase::Running).is_err());

        transition_phase(&run_dir, RunPhase::Running, RunPhase::Reaping).unwrap();
        assert_eq!(
            layout.read_phase(&run_dir).unwrap(),
            Some(RunPhase::Reaping)
        );

        transition_phase(&run_dir, RunPhase::Reaping, RunPhase::Finished).unwrap();
        assert_eq!(
            layout.read_phase(&run_dir).unwrap(),
            Some(RunPhase::Finished)
        );

        // Concurrent forward-order test across 10,000 phase changes (section 7.2).
        // Each iteration creates a fresh run dir with phase.running, transitions
        // running -> reaping -> finished while a reader thread continuously probes.
        let rounds = 10_000usize;
        let active_dir = Arc::new(std::sync::Mutex::new(None::<PathBuf>));
        let done = Arc::new(AtomicBool::new(false));
        let reader_dir = Arc::clone(&active_dir);
        let reader_done = Arc::clone(&done);

        let reader = thread::spawn(move || {
            let mut reads = 0usize;
            while !reader_done.load(Ordering::Acquire) {
                let maybe = reader_dir.lock().unwrap().clone();
                if let Some(dir) = maybe {
                    let phase = read_phase_in_dir(&dir).unwrap();
                    assert!(
                        phase.is_some(),
                        "forward phase reader observed missing phase in {}",
                        dir.display()
                    );
                    reads += 1;
                }
            }
            reads
        });

        // Perform 5,000 full 2-step transitions = 10,000 phase renames.
        // Directories are kept alive until `reader.join()` so the reader races
        // purely against forward `rename(2)` transitions and never against deletion.
        for i in 0..(rounds / 2) {
            let dir = layout.try_run_dir(&format!("r-{i}")).unwrap();
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join(RunPhase::Running.file_name()), b"").unwrap();
            *active_dir.lock().unwrap() = Some(dir.clone());
            transition_phase(&dir, RunPhase::Running, RunPhase::Reaping).unwrap();
            transition_phase(&dir, RunPhase::Reaping, RunPhase::Finished).unwrap();
            *active_dir.lock().unwrap() = None;
        }

        done.store(true, Ordering::Release);
        let reads = reader.join().unwrap();
        assert!(reads > 0, "reader thread should perform concurrent reads");
    }

    #[test]
    fn slot_and_ticket_filename_parsers_reject_malformed_names() {
        assert_eq!(
            parse_ticket_filename(OsStr::new("00000000000000000002.json")),
            Some(2)
        );
        assert_eq!(
            parse_ticket_filename(OsStr::new("00000000000000000010.json")),
            Some(10)
        );
        assert_eq!(
            parse_ticket_filename(OsStr::new("18446744073709551615.json")),
            Some(u64::MAX)
        );
        // Overflow beyond u64::MAX (20 digits).
        assert_eq!(
            parse_ticket_filename(OsStr::new("18446744073709551616.json")),
            None
        );
        // Wrong length or non-digits.
        assert_eq!(parse_ticket_filename(OsStr::new("2.json")), None);
        assert_eq!(
            parse_ticket_filename(OsStr::new("000000000000000000002.json")),
            None
        );
        assert_eq!(
            parse_ticket_filename(OsStr::new("00000000000000000002.json.corrupt")),
            None
        );
        assert_eq!(parse_ticket_filename(OsStr::new("readme.txt")), None);

        assert_eq!(parse_slot_filename(OsStr::new("slot-0.lock")), Some(0));
        assert_eq!(parse_slot_filename(OsStr::new("slot-12.lock")), Some(12));
        assert_eq!(parse_slot_filename(OsStr::new("0.lock")), Some(0));
        assert_eq!(parse_slot_filename(OsStr::new("slot-.lock")), None);
        assert_eq!(parse_slot_filename(OsStr::new("other.txt")), None);
    }

    proptest! {
        #[test]
        fn prop_ticket_formatting_and_numeric_ordering(
            nums in prop::collection::vec(
                prop_oneof![
                    0u64..1000u64,
                    (u64::MAX - 100)..=u64::MAX,
                    any::<u64>(),
                ],
                0..64,
            ),
            junk in prop::collection::vec("[a-zA-Z0-9._-]{1,30}", 0..16),
        ) {
            let mut entries: Vec<OsString> = nums
                .iter()
                .map(|&n| {
                    let formatted = format_ticket_filename(n);
                    prop_assert_eq!(formatted.len(), TICKET_FILENAME_DIGITS + 5);
                    prop_assert_eq!(parse_ticket_filename(OsStr::new(&formatted)), Some(n));
                    Ok(OsString::from(formatted))
                })
                .collect::<Result<Vec<_>, _>>()?;

            let mut expected_ignored = 0usize;
            for name in junk {
                let os = OsString::from(name);
                if parse_ticket_filename(&os).is_none() {
                    expected_ignored += 1;
                }
                entries.push(os);
            }

            let (sorted, ignored) = sort_ticket_entries(entries);
            prop_assert_eq!(ignored.len(), expected_ignored);

            // Valid tickets must be in non-decreasing numeric u64 order.
            for pair in sorted.windows(2) {
                prop_assert!(pair[0].0 <= pair[1].0);
            }
            // Specifically check that every input number appears in the output.
            let mut sorted_nums: Vec<u64> = sorted.iter().map(|(n, _)| *n).collect();
            sorted_nums.sort_unstable();
            let mut expected_nums = nums.clone();
            expected_nums.sort_unstable();
            // Any junk that happened to be a valid 20-digit ticket adds to sorted_nums.
            prop_assert!(sorted_nums.len() >= expected_nums.len());
            for n in &expected_nums {
                prop_assert!(sorted_nums.contains(n));
            }
        }

        #[test]
        fn prop_compute_next_ticket_strictly_greater_than_counter_and_queue(
            counter in 0u64..(u64::MAX - 1),
            queue_tickets in prop::collection::vec(0u64..(u64::MAX - 1), 0..32),
        ) {
            let next = compute_next_ticket(counter, &queue_tickets).unwrap();
            prop_assert!(next > counter);
            for &t in &queue_tickets {
                prop_assert!(next > t);
            }
        }
    }

    type RecordedSignal = (Option<i32>, Option<ProcId>, Signal);

    #[derive(Default)]
    struct FakeCleanupOs {
        procs: std::sync::Mutex<Vec<runleash_core::traits::ProcInfo>>,
        signals: std::sync::Mutex<Vec<RecordedSignal>>,
        kill_on_signal: bool,
    }

    impl ProcessTable for FakeCleanupOs {
        fn snapshot(&self) -> io::Result<Vec<runleash_core::traits::ProcInfo>> {
            Ok(self.procs.lock().unwrap().clone())
        }

        fn lookup(
            &self,
            pid: i32,
        ) -> Result<runleash_core::traits::ProcInfo, runleash_core::traits::ProbeError> {
            self.procs
                .lock()
                .unwrap()
                .iter()
                .find(|p| p.id.pid == pid)
                .cloned()
                .ok_or(runleash_core::traits::ProbeError::Gone)
        }

        fn run_marker(&self, _id: ProcId) -> runleash_core::traits::RunMarker {
            runleash_core::traits::RunMarker::Unreadable
        }

        fn holds_pipe(
            &self,
            _id: ProcId,
            _pipes: &[runleash_core::traits::PipeId],
        ) -> Result<bool, runleash_core::traits::ProbeError> {
            Ok(false)
        }

        fn command(&self, _id: ProcId) -> Option<runleash_core::traits::CommandLine> {
            None
        }
    }

    impl ProcessControl for FakeCleanupOs {
        fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
            self.signals
                .lock()
                .unwrap()
                .push((Some(pgid), None, signal));
            if self.kill_on_signal {
                self.procs.lock().unwrap().retain(|p| p.pgid != pgid);
            }
            Ok(())
        }

        fn signal_process(
            &self,
            id: ProcId,
            signal: Signal,
        ) -> Result<(), runleash_core::traits::ProbeError> {
            self.signals.lock().unwrap().push((None, Some(id), signal));
            if self.kill_on_signal {
                self.procs.lock().unwrap().retain(|p| p.id != id);
            }
            Ok(())
        }
    }

    fn make_test_persisted(
        run_id: &str,
        boot: Option<&str>,
        leader: Option<ProcId>,
        tmp_dir: Option<(&Path, runleash_core::traits::FileId)>,
        keep_tmp: bool,
    ) -> PersistedRunRecord {
        let mut base = RunRecord::new(
            run_id.to_owned(),
            "job".to_owned(),
            Path::new("/tmp"),
            Some(0),
        );
        base.boot_id = boot.map(str::to_owned);
        base.keep_tmp = keep_tmp;
        if let Some((p, _)) = tmp_dir {
            let (lossy, raw) = encode_path(p);
            base.tmp_dir = Some(lossy);
            base.tmp_dir_bytes = raw;
        }
        PersistedRunRecord {
            base,
            runleash_version: "0.1.0".to_owned(),
            command: vec!["sleep".to_owned(), "60".to_owned()],
            supervisor_pid: 100,
            guardian_pid: Some(101),
            tmp_file_id: tmp_dir.map(|(_, id)| id),
            tmp_in_memory: false,
            output_pipes: Vec::new(),
            grace_interrupt_ms: 10,
            grace_terminate_ms: 10,
            grace_kill_ms: 20,
            limits: None,
            queue_ms: 0,
            leader,
            tracked: leader.into_iter().collect(),
            memory: None,
            disk_min_free_bytes: None,
            log_path: None,
            log_path_b64: None,
            log_bytes: 0,
            log_truncated: false,
            warnings: Vec::new(),
        }
    }

    #[test]
    fn r2_run_record_never_replaces_recoverable_state_with_oversized_json() {
        let dir = TempDir::new().unwrap();
        let mut record = make_test_persisted("bounded", None, None, None, false);
        record.tracked = (2..=4097)
            .map(|pid| ProcId {
                pid,
                start: Some(u64::MAX),
            })
            .collect();
        record.write_to_dir(dir.path()).unwrap();
        let saved = PersistedRunRecord::read_from_dir(dir.path()).unwrap();
        assert_eq!(saved.tracked, record.tracked);
        record.command.push("x".repeat(MAX_STATE_JSON_BYTES));
        record.write_to_dir(dir.path()).unwrap();
        let compact = PersistedRunRecord::read_from_dir(dir.path()).unwrap();
        assert_eq!(compact.tracked, saved.tracked);
        assert_eq!(compact.command, vec!["sleep"]);

        record.base.cwd = "x".repeat(MAX_STATE_JSON_BYTES);
        assert!(record.write_to_dir(dir.path()).is_err());
        let retained = PersistedRunRecord::read_from_dir(dir.path()).unwrap();
        assert_eq!(retained, compact);
    }

    #[test]
    fn parse_utc_rfc3339_round_trips_and_rejects_invalid_strings() {
        for secs in [
            0u64,
            1_768_471_200,
            1_709_251_199,
            1_709_251_200,
            1_893_456_000,
        ] {
            let t = UNIX_EPOCH + Duration::from_secs(secs);
            let s = format_utc_rfc3339(t);
            assert_eq!(parse_utc_rfc3339(&s), Some(t), "failed for {s}");
        }
        // Fractional seconds accepted.
        assert!(parse_utc_rfc3339("2026-01-15T10:00:00.123Z").is_some());
        // Invalid dates rejected.
        assert!(parse_utc_rfc3339("2025-02-29T00:00:00Z").is_none());
        assert!(parse_utc_rfc3339("not-a-timestamp").is_none());
        assert!(parse_utc_rfc3339("2026-13-01T00:00:00Z").is_none());
    }

    #[test]
    fn earlier_boot_stale_record_skips_signalling_and_cleans_files() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let run_tmp = tmp.path().join("rl-oldboot1");
        fs::create_dir(&run_tmp).unwrap();
        let run_tmp_meta = fs::symlink_metadata(&run_tmp).unwrap();
        let run_tmp_id = runleash_core::traits::FileId {
            device: normalize_metadata_dev(run_tmp_meta.dev()),
            inode: run_tmp_meta.ino(),
        };

        let run_dir = layout.try_run_dir("01OLDBOOT").unwrap();
        fs::create_dir(&run_dir).unwrap();
        fs::write(run_dir.join(RunPhase::Reaping.file_name()), b"").unwrap();
        let leader = ProcId {
            pid: 5555,
            start: Some(12345),
        };
        let mut persisted = make_test_persisted(
            "01OLDBOOT",
            Some("boot-previous"),
            Some(leader),
            Some((&run_tmp, run_tmp_id)),
            false,
        );
        // Recovery may happen on a later boot, long after the workload stopped.
        persisted.base.started_at = Some("2000-01-01T00:00:00Z".to_owned());
        persisted.base.elapsed_ms = Some(1234);
        persisted.log_path = Some("output.log".to_owned());
        persisted.log_bytes = 2;
        persisted.write_to_dir(&run_dir).unwrap();
        fs::write(run_dir.join("output.log"), b"latest").unwrap();

        let run_lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .unwrap();
        let fake_os = FakeCleanupOs {
            procs: std::sync::Mutex::new(vec![runleash_core::traits::ProcInfo {
                id: leader,
                ppid: 1,
                pgid: 5555,
                sid: 5555,
                uid: 1000,
                name: OsString::from("unrelated"),
                zombie: false,
            }]),
            signals: std::sync::Mutex::new(Vec::new()),
            kill_on_signal: true,
        };

        let report = cleanup_claimed_stale_run(
            ClaimedStaleRun {
                run_id: "01OLDBOOT".to_owned(),
                run_dir: run_dir.clone(),
                run_lock,
            },
            &fake_os,
            &fake_os,
            &runleash_sys::unix::safe_fs::UnixSafeFs,
            Some("boot-current"),
        );

        assert!(report.skipped_signalling_earlier_boot);
        assert!(
            fake_os.signals.lock().unwrap().is_empty(),
            "earlier-boot record must NEVER send any signal"
        );
        assert!(report.tmp_removed);
        assert!(!run_tmp.exists());
        assert!(report.receipt_written);
        assert_eq!(
            read_phase_in_dir(&run_dir).unwrap(),
            Some(RunPhase::Finished)
        );

        let receipt: RunReceipt =
            serde_json::from_slice(&fs::read(run_dir.join("receipt.json")).unwrap()).unwrap();
        assert_eq!(receipt.outcome, RunOutcome::SupervisorLost);
        assert_eq!(receipt.reason, Some(RunReason::SupervisorLost));
        assert_eq!(receipt.elapsed_ms, 1234);
        assert_eq!(receipt.log.unwrap().bytes, 6);
    }

    #[test]
    fn unverified_session_survivors_are_never_signalled_and_phase_still_finishes() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let run_dir = layout.try_run_dir("01UNVERIFIED").unwrap();
        fs::create_dir(&run_dir).unwrap();
        fs::write(run_dir.join(RunPhase::Reaping.file_name()), b"").unwrap();
        let dead_leader = ProcId {
            pid: 6000,
            start: Some(100),
        };
        let persisted = make_test_persisted(
            "01UNVERIFIED",
            Some("boot-1"),
            Some(dead_leader),
            None,
            false,
        );
        persisted.write_to_dir(&run_dir).unwrap();

        let run_lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .unwrap();
        // Leader exited; another unknown process sits in session 6000 with unreadable env and
        // no open output pipe -> session is Unconfirmed, must NOT be signalled (R3)!
        let fake_os = FakeCleanupOs {
            procs: std::sync::Mutex::new(vec![runleash_core::traits::ProcInfo {
                id: ProcId {
                    pid: 6005,
                    start: Some(999),
                },
                ppid: 1,
                pgid: 6000,
                sid: 6000,
                uid: 1000,
                name: OsString::from("sleep"),
                zombie: false,
            }]),
            signals: std::sync::Mutex::new(Vec::new()),
            kill_on_signal: true,
        };

        let report = cleanup_claimed_stale_run(
            ClaimedStaleRun {
                run_id: "01UNVERIFIED".to_owned(),
                run_dir: run_dir.clone(),
                run_lock,
            },
            &fake_os,
            &fake_os,
            &runleash_sys::unix::safe_fs::UnixSafeFs,
            Some("boot-1"),
        );

        assert!(
            fake_os.signals.lock().unwrap().is_empty(),
            "R3 violated: unverified session member was signalled"
        );
        assert_eq!(report.survivors.len(), 1);
        assert_eq!(report.survivors[0].pid, 6005);
        assert_eq!(report.survivors[0].status.as_deref(), Some("unverified"));
        assert_eq!(
            read_phase_in_dir(&run_dir).unwrap(),
            Some(RunPhase::Finished)
        );

        let receipt: RunReceipt =
            serde_json::from_slice(&fs::read(run_dir.join("receipt.json")).unwrap()).unwrap();
        assert!(receipt.warnings.contains(&RunWarning::SessionUnconfirmed));
    }

    #[test]
    fn corrupt_run_json_during_stale_cleanup_is_quarantined_and_finishes() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let run_dir = layout.try_run_dir("01CORRUPT").unwrap();
        fs::create_dir(&run_dir).unwrap();
        fs::write(run_dir.join(RunPhase::Reaping.file_name()), b"").unwrap();
        fs::write(run_dir.join("run.json"), b"{not valid json").unwrap();
        let run_lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .unwrap();
        let fake_os = FakeCleanupOs::default();

        let report = cleanup_claimed_stale_run(
            ClaimedStaleRun {
                run_id: "01CORRUPT".to_owned(),
                run_dir: run_dir.clone(),
                run_lock,
            },
            &fake_os,
            &fake_os,
            &runleash_sys::unix::safe_fs::UnixSafeFs,
            Some("boot-1"),
        );

        assert!(run_dir.join("run.json.corrupt").exists());
        assert!(!run_dir.join("run.json").exists());
        assert!(!report.warnings.is_empty());
        assert_eq!(
            read_phase_in_dir(&run_dir).unwrap(),
            Some(RunPhase::Finished)
        );
    }

    fn write_finished_run_fixture(
        layout: &StateLayout,
        run_id: &str,
        finished_secs: u64,
        log_size: usize,
    ) {
        let dir = layout.try_run_dir(run_id).unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(RunPhase::Finished.file_name()), b"").unwrap();
        fs::write(dir.join("run.lock"), b"").unwrap();
        if log_size > 0 {
            fs::write(dir.join("output.log"), vec![b'x'; log_size]).unwrap();
        }
        let ts = format_utc_rfc3339(UNIX_EPOCH + Duration::from_secs(finished_secs));
        let receipt = crate::receipt::build_not_started_receipt(
            run_id.to_owned(),
            "0.1.0".to_owned(),
            run_id.to_owned(),
            vec!["true".to_owned()],
            Path::new("/tmp"),
            RunReason::QueueTimeout,
            75,
            ts.clone(),
            ts,
            0,
            RunLimitsDoc {
                memory_bytes: 1024,
                timeout_ms: None,
                disk_floor_bytes: 0,
                log_cap_bytes: 0,
            },
            Vec::new(),
        );
        fs::write(
            dir.join("receipt.json"),
            serde_json::to_vec(&receipt).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn retention_enforces_keep_days_keep_runs_max_logs_hourly_throttle_and_preserves_active() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let now_secs = 1_768_471_200u64; // 2026-01-15T10:00:00Z
        let now = UNIX_EPOCH + Duration::from_secs(now_secs);

        // 1. Old finished run (20 days old -> removed by keep_days = 14).
        write_finished_run_fixture(&layout, "01OLD20D", now_secs - 20 * 86_400, 100);
        // 2. Three recent finished runs (within 14d), oldest first, 500 bytes log each.
        write_finished_run_fixture(&layout, "02REC01", now_secs - 3 * 86_400, 500);
        write_finished_run_fixture(&layout, "03REC02", now_secs - 2 * 86_400, 500);
        write_finished_run_fixture(&layout, "04REC03", now_secs - 86_400, 500);

        // 3. Active run (phase.running + locked run.lock + huge log) -> MUST NEVER BE TOUCHED!
        let active_dir = layout.try_run_dir("00ACTIVE").unwrap();
        fs::create_dir(&active_dir).unwrap();
        write_initial_phase(&active_dir).unwrap();
        fs::write(active_dir.join("output.log"), vec![b'a'; 2000]).unwrap();
        let _active_lock = FileLock::try_lock_exclusive(&active_dir.join("run.lock"))
            .unwrap()
            .unwrap();

        let policy = ReceiptsConfig {
            keep_runs: 2,
            keep_days: 14,
            max_total_logs_bytes: 2_600, // active (2000) + 1 recent (500) <= 2600; 2 recent (3000) > 2600
            record_args: true,
        };

        let safe_fs = runleash_sys::unix::safe_fs::UnixSafeFs;
        let summary = run_retention_if_due(&layout, &policy, &safe_fs, now).unwrap();
        assert!(!summary.skipped_throttled);
        // 01OLD20D removed by keep_days, 02REC01 removed by keep_runs=2, and 03REC02 removed by
        // max_total_logs_bytes (active 2000B + 03REC02 500B + 04REC03 500B = 3000B > 2600B) via
        // descriptor-based SafeFs::remove_tree -> 3 runs removed, 1 log-budget removal.
        assert_eq!(summary.runs_removed, 3);
        assert_eq!(summary.logs_removed, 1);

        assert!(!layout.try_run_dir("01OLD20D").unwrap().exists());
        assert!(!layout.try_run_dir("02REC01").unwrap().exists());
        assert!(!layout.try_run_dir("03REC02").unwrap().exists());
        assert!(
            layout
                .try_run_dir("04REC03")
                .unwrap()
                .join("output.log")
                .exists()
        );
        // Active run untouched!
        assert!(active_dir.exists());
        assert!(active_dir.join("output.log").exists());

        // Second call within 1 hour is throttled!
        let throttled =
            run_retention_if_due(&layout, &policy, &safe_fs, now + Duration::from_secs(1_800))
                .unwrap();
        assert!(throttled.skipped_throttled);
        assert_eq!(throttled.runs_removed, 0);

        // Call after 1 hour runs again!
        let later =
            run_retention_if_due(&layout, &policy, &safe_fs, now + Duration::from_secs(3_600))
                .unwrap();
        assert!(!later.skipped_throttled);

        // Corrupt retention.last is quarantined to .corrupt and retention still runs.
        fs::write(layout.retention_stamp_path(), b"corrupt-stamp\n").unwrap();
        let after_corrupt =
            run_retention_if_due(&layout, &policy, &safe_fs, now + Duration::from_secs(3_610))
                .unwrap();
        assert!(!after_corrupt.skipped_throttled);
        assert!(layout.root.join("retention.last.corrupt").exists());
    }

    #[test]
    fn retention_refuses_symlinked_runs_dir_and_symlinked_state_root() {
        let tmp = TempDir::new().unwrap();
        let real_target = tmp.path().join("victim-runs");
        fs::create_dir(&real_target).unwrap();
        let victim_run = real_target.join("01VICTIM");
        fs::create_dir(&victim_run).unwrap();
        fs::write(victim_run.join(RunPhase::Finished.file_name()), b"").unwrap();
        fs::write(victim_run.join("run.lock"), b"").unwrap();
        fs::write(victim_run.join("output.log"), vec![b'z'; 512]).unwrap();

        let state_root = tmp.path().join("state");
        fs::create_dir(&state_root).unwrap();
        std::os::unix::fs::symlink(&real_target, state_root.join("runs")).unwrap();

        let layout = StateLayout::new(state_root.clone());
        let policy = ReceiptsConfig {
            keep_runs: 0,
            keep_days: 0,
            max_total_logs_bytes: 0,
            record_args: true,
        };
        let safe_fs = runleash_sys::unix::safe_fs::UnixSafeFs;
        let now = UNIX_EPOCH + Duration::from_secs(1_768_471_200);

        let err = run_retention_now(&layout, &policy, &safe_fs, now).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            victim_run.join("output.log").exists(),
            "retention must never traverse symlinked runs directory"
        );

        // Also verify symlinked state root is refused.
        let link_root = tmp.path().join("state-link");
        std::os::unix::fs::symlink(&state_root, &link_root).unwrap();
        let link_layout = StateLayout::new(link_root);
        let root_err = run_retention_now(&link_layout, &policy, &safe_fs, now).unwrap_err();
        assert_eq!(root_err.kind(), io::ErrorKind::InvalidInput);
        assert!(victim_run.join("output.log").exists());
    }

    #[test]
    fn stale_cleanup_reports_cleanup_failed_when_tmp_dir_lacks_file_id() {
        let tmp = TempDir::new().unwrap();
        let layout = StateLayout::new(tmp.path().join("state"));
        layout.ensure_private_dirs().unwrap();

        let run_tmp = tmp.path().join("rl-missing-id");
        fs::create_dir(&run_tmp).unwrap();

        let run_dir = layout.try_run_dir("01NOTMPID").unwrap();
        fs::create_dir(&run_dir).unwrap();
        fs::write(run_dir.join(RunPhase::Reaping.file_name()), b"").unwrap();
        let mut persisted = make_test_persisted("01NOTMPID", Some("boot-1"), None, None, false);
        let (lossy, raw) = encode_path(&run_tmp);
        persisted.base.tmp_dir = Some(lossy);
        persisted.base.tmp_dir_bytes = raw;
        persisted.tmp_file_id = None;
        persisted.write_to_dir(&run_dir).unwrap();

        let run_lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .unwrap();
        let fake_os = FakeCleanupOs::default();
        let report = cleanup_claimed_stale_run(
            ClaimedStaleRun {
                run_id: "01NOTMPID".to_owned(),
                run_dir: run_dir.clone(),
                run_lock,
            },
            &fake_os,
            &fake_os,
            &runleash_sys::unix::safe_fs::UnixSafeFs,
            Some("boot-1"),
        );

        assert!(!report.tmp_removed);
        assert!(
            run_tmp.exists(),
            "tmp dir without stored FileId must not be deleted"
        );
        let receipt: RunReceipt =
            serde_json::from_slice(&fs::read(run_dir.join("receipt.json")).unwrap()).unwrap();
        assert!(receipt.warnings.contains(&RunWarning::CleanupFailed));
        assert_eq!(receipt.reap.as_ref().map(|r| r.tmp_removed), Some(false));
    }

    #[test]
    fn normalize_metadata_dev_matches_safe_fs_identity() {
        let tmp = TempDir::new().unwrap();
        let meta = fs::symlink_metadata(tmp.path()).unwrap();
        let safe_fs = runleash_sys::unix::safe_fs::UnixSafeFs;
        let dir = safe_fs.open_root(tmp.path()).unwrap();
        let id = safe_fs.identity(&dir).unwrap();
        assert_eq!(normalize_metadata_dev(meta.dev()), id.device);

        // Verify high-bit dev_t handling (macOS sign-extended i32 -> zero-extended u32,
        // Linux full 64-bit dev_t preserved).
        let sign_extended_high_bit = 0xFFFF_FFFF_8000_0001_u64;
        #[cfg(target_os = "macos")]
        assert_eq!(
            normalize_metadata_dev(sign_extended_high_bit),
            0x0000_0000_8000_0001_u64
        );
        #[cfg(not(target_os = "macos"))]
        assert_eq!(
            normalize_metadata_dev(sign_extended_high_bit),
            sign_extended_high_bit
        );
    }
}
