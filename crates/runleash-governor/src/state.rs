//! State directory layout, phase transitions, run records, and retention (sections 3.3.3, 3.7.3).

use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use runleash_sys::unix::flock::current_euid;
use serde::{Deserialize, Serialize};

/// Exact number of zero-padded decimal digits in a ticket filename (`u64` max is 20 digits).
pub const TICKET_FILENAME_DIGITS: usize = 20;

/// Maximum byte size accepted when reading `ticket.counter`.
const MAX_TICKET_COUNTER_BYTES: usize = 64;

/// Maximum byte size accepted when reading state JSON records (`ticket` or `run.json`).
const MAX_STATE_JSON_BYTES: usize = 1024 * 1024;

/// Private directory permission mode (`0o700`).
const PRIVATE_DIR_MODE: u32 = 0o700;

/// Private file permission mode (`0o600`).
const PRIVATE_FILE_MODE: u32 = 0o600;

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
            pid: Some(std::process::id()),
            queued_at: None,
            started_at: None,
            boot_id: None,
            keep_tmp: false,
            tmp_dir: None,
            tmp_dir_bytes: None,
            memory_cap_bytes: None,
            timeout_ms: None,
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
/// (`O_CREAT | O_EXCL | O_CLOEXEC`, mode `0o600`), `fsync`, and `rename`.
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

    let write_res = (|| -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Best-effort parent directory sync for durability.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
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

/// Reads a regular file up to `max_bytes`, rejecting symlinks, non-regular files,
/// and oversized files.
pub fn read_regular_capped(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    let file = File::open(path)?;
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
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_FILE_MODE)
        .open(&path)?;
    file.sync_all()?;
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
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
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

    #[must_use]
    pub fn run_dir(&self, run_id: &str) -> PathBuf {
        self.runs_dir().join(run_id)
    }

    #[must_use]
    pub fn run_lock_path(&self, run_id: &str) -> PathBuf {
        self.run_dir(run_id).join("run.lock")
    }

    #[must_use]
    pub fn run_record_path(&self, run_id: &str) -> PathBuf {
        self.run_dir(run_id).join("run.json")
    }

    /// Creates `<root>`, `slots/`, `queue/`, and `runs/` with mode `0o700`,
    /// verifying that each directory is a real directory (not a symlink) owned by
    /// the current effective user ID (sections 3.7.3 and 5.9).
    pub fn ensure_private_dirs(&self) -> io::Result<()> {
        if let Some(parent) = self.root.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let euid = current_euid();
        for dir in [
            self.root.clone(),
            self.slots_dir(),
            self.queue_dir(),
            self.runs_dir(),
        ] {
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
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, Vec::new())),
            Err(err) => return Err(err),
        };

        if !meta.file_type().is_file() {
            let mut warnings = Vec::new();
            if let Ok(Some(quarantined)) = quarantine_corrupt(&path) {
                warnings.push(format!(
                    "corrupt ticket counter quarantined to `{}`",
                    quarantined.display()
                ));
            } else {
                warnings.push(format!(
                    "ignoring non-regular ticket counter at `{}`",
                    path.display()
                ));
            }
            return Ok((0, warnings));
        }

        let bytes = match read_regular_capped(&path, MAX_TICKET_COUNTER_BYTES) {
            Ok(bytes) => bytes,
            Err(_) => {
                let warnings = quarantine_counter_with_warning(&path);
                return Ok((0, warnings));
            }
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
        let mut bytes = serde_json::to_vec_pretty(record)
            .map_err(|err| io::Error::other(format!("serialize run record: {err}")))?;
        bytes.push(b'\n');
        atomic_write_file(&run_dir.join("run.json"), &bytes)
    }

    /// Reads the phase of `run_dir` in strict forward order: `running`, `reaping`, `finished`.
    pub fn read_phase(&self, run_dir: &Path) -> io::Result<Option<RunPhase>> {
        read_phase_in_dir(run_dir)
    }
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
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "state path `{}` exists and is not a directory",
                        dir.display()
                    ),
                ));
            }
            if meta.uid() != expected_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "state directory `{}` is owned by uid {}, expected {}",
                        dir.display(),
                        meta.uid(),
                        expected_uid
                    ),
                ));
            }
            if (meta.mode() & 0o777) != PRIVATE_DIR_MODE {
                fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    // Concurrent creation race: verify ownership and type.
                    return ensure_private_dir(dir, expected_uid);
                }
                Err(create_err) => return Err(create_err),
            }
            // Explicitly apply mode 0o700 regardless of process umask.
            fs::set_permissions(dir, fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

        // Replacing queue with a symlink must be refused.
        let outside = TempDir::new().unwrap();
        fs::remove_dir(layout.queue_dir()).unwrap();
        std::os::unix::fs::symlink(outside.path(), layout.queue_dir()).unwrap();
        let err = layout.ensure_private_dirs().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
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

        let run_dir = layout.run_dir("run-phase-basic");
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
            let dir = layout.run_dir(&format!("r-{i}"));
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
}
