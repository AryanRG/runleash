//! Disk-full-safe `runleash.run/v1` receipt writing, reserve file management, ULID-style
//! run IDs, and RFC 3339 timestamps (sections 3.1, 3.3.9, 4.6, and 5.5).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use runleash_core::reason::{RunOutcome, RunReason, RunWarning};
use runleash_core::schema::RUN_SCHEMA_V1;
use runleash_core::schema::run::{MemoryReceipt, RunLimitsDoc, RunReceipt};
use runleash_core::traits::SafeFs;
use runleash_sys::unix::safe_fs::UnixSafeFs;

/// Filename of the preallocated 64 KiB reserve inside each run directory (section 5.5).
pub const RESERVE_FILE_NAME: &str = "reserve";

/// Size of the non-zero preallocated reserve file (section 5.5: 64 KiB).
pub const RESERVE_BYTES: usize = 64 * 1024;

/// Stderr prefix for the single-line JSON fallback receipt when storage fails (section 5.5).
pub const STDERR_RECEIPT_PREFIX: &str = "runleash-receipt: ";

/// Crockford Base32 alphabet for sortable 26-character ULID-style run IDs.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Outcome of an atomic no-replace receipt publish.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReceiptWriteOutcome {
    Written,
    AlreadyExists,
}

/// Generates a 26-character sortable Crockford Base32 run ID (48-bit UTC ms timestamp +
/// 80 bits of CSPRNG randomness). Always satisfies `state::is_valid_run_id`.
pub fn generate_run_id() -> io::Result<String> {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let mut rand_bytes = [0u8; 10];
    getrandom::fill(&mut rand_bytes)
        .map_err(|err| io::Error::other(format!("getrandom failed: {err}")))?;

    let mut raw = [0u8; 16];
    raw[0] = ((millis >> 40) & 0xff) as u8;
    raw[1] = ((millis >> 32) & 0xff) as u8;
    raw[2] = ((millis >> 24) & 0xff) as u8;
    raw[3] = ((millis >> 16) & 0xff) as u8;
    raw[4] = ((millis >> 8) & 0xff) as u8;
    raw[5] = (millis & 0xff) as u8;
    raw[6..16].copy_from_slice(&rand_bytes);

    let val = u128::from_be_bytes(raw);
    let mut out = String::with_capacity(26);
    for shift in (0..26).rev() {
        let idx = ((val >> (shift * 5)) & 0x1f) as usize;
        out.push(char::from(CROCKFORD[idx]));
    }
    Ok(out)
}

/// Formats `time` as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, section 3.1).
#[must_use]
pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> Y/M/D).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Encodes raw bytes using standard Base64 (RFC 4648) for `*_b64` non-UTF-8 path fields.
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(n & 0x3f) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Encodes a path into `(lossy_utf8, optional_b64)` per section 3.1.
#[must_use]
pub fn encode_json_path(path: &Path) -> (String, Option<String>) {
    match path.to_str() {
        Some(s) => (s.to_owned(), None),
        None => (
            path.to_string_lossy().into_owned(),
            Some(encode_base64(path.as_os_str().as_bytes())),
        ),
    }
}

/// Deduplicates warnings while preserving first-seen order.
pub fn push_warning_unique(warnings: &mut Vec<RunWarning>, warning: RunWarning) {
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

/// Normalizes a `MemoryReceipt` so that `samples == 0` always reports `null` peaks and an
/// empty `top_at_peak` list (section 3.3.9).
#[must_use]
pub fn normalize_memory_receipt(mut mem: MemoryReceipt) -> MemoryReceipt {
    if mem.samples == 0 {
        mem.peak_enforced_bytes = None;
        mem.peak_sum_bytes = None;
        mem.peak_process_bytes = None;
        mem.top_at_peak.clear();
    }
    mem
}

/// Preallocates the 64 KiB non-zero reserve file inside `run_dir` and syncs it (section 5.5).
pub fn create_reserve(run_dir: &Path) -> io::Result<()> {
    let reserve_path = run_dir.join(RESERVE_FILE_NAME);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&reserve_path)?;
    // Real non-zero content guarantees blocks are actually allocated on disk/tmpfs.
    let block = [0x52u8; 8 * 1024];
    let mut written = 0usize;
    while written < RESERVE_BYTES {
        let len = (RESERVE_BYTES - written).min(block.len());
        file.write_all(&block[..len])?;
        written += len;
    }
    file.sync_all()?;
    if let Ok(dir) = fs::File::open(run_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Deletes the preallocated reserve file right before writing the final receipt (section 5.5).
pub fn remove_reserve(run_dir: &Path) {
    let _ = fs::remove_file(run_dir.join(RESERVE_FILE_NAME));
}

/// Validates a `--receipt PATH` destination before queueing (sections 3.3.1 and 5.5):
/// parent directory must already exist and `path` must not exist.
pub fn validate_receipt_copy_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("`--receipt` path must not be empty".to_owned());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "`--receipt` parent `{}` is not a directory",
                parent.to_string_lossy()
            ));
        }
        Err(err) => {
            return Err(format!(
                "`--receipt` parent directory `{}` does not exist or is not accessible: {err}",
                parent.to_string_lossy()
            ));
        }
    }
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(format!(
            "`--receipt` path `{}` already exists",
            path.to_string_lossy()
        )),
        Err(err) => Err(format!(
            "cannot inspect `--receipt` path `{}`: {err}",
            path.to_string_lossy()
        )),
    }
}

/// Writes a `runleash.run/v1` receipt atomically (mode `0600`) with strict no-replace
/// semantics via `SafeFs::rename_exclusive` (sections 3.3.9, 4.6, and 5.5).
pub fn write_receipt_no_replace<F: SafeFs>(
    fs_impl: &F,
    path: &Path,
    receipt: &RunReceipt,
) -> io::Result<ReceiptWriteOutcome> {
    let absolute = std::path::absolute(path)?;
    let parent = absolute
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "receipt path has no parent"))?;
    let target_name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("receipt path `{}` has no file name", path.display()),
        )
    })?;

    let mut bytes = serde_json::to_vec_pretty(receipt)
        .map_err(|err| io::Error::other(format!("serialize receipt: {err}")))?;
    bytes.push(b'\n');

    let mut tmp_path = None;
    let mut tmp_name = None;
    let mut file = None;
    for _ in 0..16 {
        let suffix = random_hex_suffix()?;
        let candidate_name = format!(".tmp.receipt.{suffix}");
        let candidate_path = parent.join(&candidate_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate_path)
        {
            Ok(f) => {
                tmp_path = Some(candidate_path);
                tmp_name = Some(candidate_name);
                file = Some(f);
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }

    let (Some(tmp_path), Some(tmp_name), Some(mut file)) = (tmp_path, tmp_name, file) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("failed to create temp receipt for `{}`", path.display()),
        ));
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let parent_dir = match fs_impl.open_root(parent) {
        Ok(dir) => dir,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    match fs_impl.rename_exclusive(&parent_dir, tmp_name.as_ref(), target_name) {
        Ok(()) => {
            let _ = fs_impl.sync_dir(&parent_dir);
            Ok(ReceiptWriteOutcome::Written)
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            Ok(ReceiptWriteOutcome::AlreadyExists)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            Err(err)
        }
    }
}

/// Writes a `runleash.run/v1` receipt atomically with no-replace semantics, returning
/// `AlreadyExists` if `path` already exists.
pub fn write_receipt(path: &Path, receipt: &RunReceipt) -> io::Result<()> {
    match write_receipt_no_replace(&UnixSafeFs, path, receipt)? {
        ReceiptWriteOutcome::Written => Ok(()),
        ReceiptWriteOutcome::AlreadyExists => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("receipt `{}` already exists", path.display()),
        )),
    }
}

/// Formats the single-line stderr fallback receipt emitted when storing `receipt.json` fails
/// (sections 5.5 and R5).
pub fn format_stderr_fallback_receipt(receipt: &RunReceipt) -> io::Result<String> {
    let json = serde_json::to_string(receipt)
        .map_err(|err| io::Error::other(format!("serialize fallback receipt: {err}")))?;
    Ok(format!("{STDERR_RECEIPT_PREFIX}{json}"))
}

/// Builds a `not_started` receipt with all required null fields per section 3.3.9.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn build_not_started_receipt(
    run_id: String,
    runleash_version: String,
    label: String,
    command: Vec<String>,
    cwd: &Path,
    reason: RunReason,
    exit_code: i32,
    queued_at: String,
    finished_at: String,
    queue_ms: u64,
    limits: RunLimitsDoc,
    warnings: Vec<RunWarning>,
) -> RunReceipt {
    let (cwd_lossy, cwd_b64) = encode_json_path(cwd);
    RunReceipt {
        schema: RUN_SCHEMA_V1.to_owned(),
        run_id,
        runleash_version,
        label,
        command,
        cwd: cwd_lossy,
        cwd_b64,
        outcome: RunOutcome::NotStarted,
        reason: Some(reason),
        exit_code: Some(exit_code),
        workload: None,
        queued_at,
        started_at: None,
        finished_at,
        queue_ms,
        elapsed_ms: 0,
        slot: None,
        limits,
        memory: None,
        disk: None,
        log: None,
        reap: None,
        warnings,
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn utc_rfc3339_and_base64_and_run_id_format_correctly() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + std::time::Duration::from_secs(1_768_471_200);
        assert_eq!(format_utc_rfc3339(t), "2026-01-15T10:00:00Z");

        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(
            encode_base64(b"/tmp/rl-01JFW3N0/"),
            "L3RtcC9ybC0wMUpGVzNOMC8="
        );

        let id = generate_run_id().unwrap();
        assert_eq!(id.len(), 26);
        assert!(crate::state::is_valid_run_id(&id));
    }

    #[test]
    fn write_receipt_no_replace_sets_0600_and_preserves_existing_receipt() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("receipt.json");
        let limits = RunLimitsDoc {
            memory_bytes: 1024,
            timeout_ms: Some(1000),
            disk_floor_bytes: 0,
            log_cap_bytes: 1024,
        };
        let first = build_not_started_receipt(
            "01FIRST".to_owned(),
            "0.1.0".to_owned(),
            "first".to_owned(),
            vec!["true".to_owned()],
            Path::new("/tmp"),
            RunReason::QueueTimeout,
            75,
            "2026-01-15T10:00:00Z".to_owned(),
            "2026-01-15T10:00:01Z".to_owned(),
            1000,
            limits.clone(),
            Vec::new(),
        );
        let second = build_not_started_receipt(
            "01SECOND".to_owned(),
            "0.1.0".to_owned(),
            "second".to_owned(),
            vec!["true".to_owned()],
            Path::new("/tmp"),
            RunReason::SupervisorLost,
            125,
            "2026-01-15T10:00:00Z".to_owned(),
            "2026-01-15T10:00:02Z".to_owned(),
            2000,
            limits,
            Vec::new(),
        );

        assert_eq!(
            write_receipt_no_replace(&UnixSafeFs, &path, &first).unwrap(),
            ReceiptWriteOutcome::Written
        );
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Second write must NOT overwrite the first receipt.
        assert_eq!(
            write_receipt_no_replace(&UnixSafeFs, &path, &second).unwrap(),
            ReceiptWriteOutcome::AlreadyExists
        );
        let stored: RunReceipt = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(stored.run_id, "01FIRST");
    }

    #[test]
    fn reserve_creates_64kib_non_zero_file_and_cleans_up() {
        let dir = TempDir::new().unwrap();
        create_reserve(dir.path()).unwrap();
        let data = fs::read(dir.path().join(RESERVE_FILE_NAME)).unwrap();
        assert_eq!(data.len(), RESERVE_BYTES);
        assert!(data.iter().all(|&b| b != 0));
        remove_reserve(dir.path());
        assert!(!dir.path().join(RESERVE_FILE_NAME).exists());
    }

    #[test]
    fn normalize_memory_receipt_nulls_peaks_when_zero_samples() {
        let mem = normalize_memory_receipt(MemoryReceipt {
            peak_enforced_bytes: Some(123),
            peak_sum_bytes: Some(123),
            peak_process_bytes: Some(123),
            samples: 0,
            probe: "linux-pss-anon-shmem-swap".to_owned(),
            degraded: false,
            top_at_peak: vec![runleash_core::schema::run::ProcessMemoryEntry {
                pid: 10,
                name: "x".to_owned(),
                bytes: 123,
            }],
        });
        assert_eq!(mem.peak_enforced_bytes, None);
        assert_eq!(mem.peak_sum_bytes, None);
        assert_eq!(mem.peak_process_bytes, None);
        assert!(mem.top_at_peak.is_empty());
    }
}
