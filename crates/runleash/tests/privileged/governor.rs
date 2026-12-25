//! Privileged Linux governor tests (section 7.2, `#[ignore = "needs mounts or sudo"]`).
//!
//! Run via `./scripts/run-privileged-tests.sh` in the privileged CI job.
//! Every test cleans up mounts and root children in a Drop guard.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use runleash_testkit::env::TestEnv;
use serde_json::Value;
use tempfile::TempDir;

struct TmpfsMountGuard {
    mount_point: PathBuf,
}

impl Drop for TmpfsMountGuard {
    fn drop(&mut self) {
        let _ = Command::new("sudo")
            .args(["-n", "umount", "-l"])
            .arg(&self.mount_point)
            .status();
    }
}

#[allow(clippy::expect_used)]
fn require_sudo() {
    let status = Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .expect("invoke sudo -n true");
    assert!(
        status.success(),
        "privileged tests require passwordless sudo -n: {status:?}"
    );
}

#[allow(clippy::expect_used)]
fn validate_run_schema(doc: &Value) {
    let schema_json: Value = serde_json::from_str(include_str!("../../../../schemas/run.v1.json"))
        .expect("parse schemas/run.v1.json");
    let validator = jsonschema::validator_for(&schema_json).expect("compile run.v1.json");
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(
        errors.is_empty(),
        "run receipt failed schema validation: {errors:?}\ndoc: {doc}"
    );
}

#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_sudo_smoke_check() {
    require_sudo();
}

/// Section 7.2 & R5: Receipt on a 1 MiB full `tmpfs` (`--disk-floor 0`).
///
/// The workload fills the 1 MiB state filesystem completely while running. When the run
/// ends, the supervisor frees the 64 KiB reserve (or falls back to printing
/// `runleash-receipt: <json>` on stderr) and sets `phase.finished` regardless.
#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_r5_receipt_on_full_1mib_tmpfs() {
    require_sudo();

    let mount_root = TempDir::new().expect("create mount dir");
    let uid = runleash_sys::unix::flock::current_euid();
    let opts = format!("size=1m,mode=0700,uid={uid}");
    let status = Command::new("sudo")
        .args(["-n", "mount", "-t", "tmpfs", "-o", &opts, "tmpfs"])
        .arg(mount_root.path())
        .status()
        .expect("mount 1m tmpfs");
    assert!(status.success(), "mount tmpfs failed: {status:?}");
    let _guard = TmpfsMountGuard {
        mount_point: mount_root.path().to_path_buf(),
    };

    let state_dir = mount_root.path().join("state");
    let filler_path = mount_root.path().join("filler.bin");
    let env = TestEnv::with_config(
        r#"
[slots]
count = 1
[policy]
min_disk_floor = "0"
"#,
    )
    .expect("create env");

    // Workload fills the remaining free space on the 1 MiB tmpfs until ENOSPC, then exits 0.
    let fill_script = format!(
        "dd if=/dev/urandom of='{}' bs=4096 count=512 2>/dev/null || true; exit 0",
        filler_path.display()
    );

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .env("RUNLEASH_STATE_DIR", &state_dir)
        .args(["run", "--disk-floor", "0", "--shell", "--", &fill_script])
        .output()
        .expect("run on full tmpfs");

    assert_eq!(
        out.status.code(),
        Some(0),
        "workload exit code must be preserved on full disk, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Find the run directory under state_dir/runs/.
    let runs_dir = state_dir.join("runs");
    let run_dir = fs::read_dir(&runs_dir)
        .expect("read runs dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .expect("expected a run directory on tmpfs");

    // Phase must be `finished` whether or not receipt.json fit on disk (section 5.5).
    assert!(
        run_dir.join("phase.finished").exists(),
        "phase.finished must exist even on full tmpfs"
    );

    let receipt_path = run_dir.join("receipt.json");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let receipt_doc: Value = if receipt_path.exists() {
        serde_json::from_slice(&fs::read(&receipt_path).expect("read receipt.json"))
            .expect("parse on-disk receipt")
    } else {
        let line = stderr
            .lines()
            .find_map(|l| l.strip_prefix("runleash-receipt: "))
            .unwrap_or_else(|| {
                panic!("expected receipt.json or `runleash-receipt: ` on stderr, got:\n{stderr}")
            });
        serde_json::from_str(line).expect("parse stderr fallback receipt")
    };
    validate_run_schema(&receipt_doc);
    assert_eq!(receipt_doc["outcome"], "success");
    assert_eq!(receipt_doc["exit_code"], 0);

    let _ = fs::remove_file(&filler_path);
}

struct RootChildCleanupGuard {
    pid_file: PathBuf,
}

impl Drop for RootChildCleanupGuard {
    fn drop(&mut self) {
        if let Ok(text) = fs::read_to_string(&self.pid_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                if pid > 1 {
                    let _ = Command::new("sudo")
                        .args(["-n", "kill", "-KILL", &pid.to_string()])
                        .status();
                }
            }
        }
    }
}

/// Section 7.2 & 5.2: Root-owned child started via `sudo -n` inside a workload cannot be
/// sampled or signalled by the normal user; `runleash` must report `MEMORY_PROBE` or
/// `REAP_INCOMPLETE` (exit 125), NEVER a silent success.
#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_root_owned_child_via_sudo_never_silent_success() {
    require_sudo();

    let env = TestEnv::with_config(
        r#"
[slots]
count = 1
[run]
sample_interval = "100ms"
[run.grace]
interrupt = "200ms"
terminate = "200ms"
kill = "500ms"
[policy]
min_disk_floor = "0"
"#,
    )
    .expect("create env");

    let workdir = TempDir::new().expect("create workdir");
    let pid_file = workdir.path().join("root-sleep.pid");
    let _cleanup = RootChildCleanupGuard {
        pid_file: pid_file.clone(),
    };

    // Have sudo -n spawn a detached root-owned background sleep and exit so a real
    // root-owned process (RUID=0, EUID=0) remains that the non-root supervisor cannot signal.
    // Ignore SIGHUP so sudo's PTY teardown (when Defaults use_pty is enabled) does not kill it.
    let script = format!(
        "sudo -n /bin/sh -c 'trap \"\" HUP; /bin/sleep 10 </dev/null >/dev/null 2>&1 & echo $! > \"{}\"' && exit 0",
        pid_file.display()
    );

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .args([
            "run",
            "--disk-floor",
            "0",
            "--json",
            "--shell",
            "--",
            &script,
        ])
        .output()
        .expect("run workload with sudo child");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let doc: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON: {e}\nstdout: {stdout}\nstderr: {stderr}"));
    validate_run_schema(&doc);

    assert_eq!(
        out.status.code(),
        Some(125),
        "root-owned child must never be a silent success; doc={doc}\nstderr={stderr}"
    );
    assert_eq!(doc["outcome"], "internal_error");
    let reason = doc["reason"].as_str().unwrap_or("");
    assert!(
        matches!(reason, "MEMORY_PROBE" | "REAP_INCOMPLETE"),
        "expected MEMORY_PROBE or REAP_INCOMPLETE, got {reason:?}\ndoc={doc}"
    );
    let _ = Path::new(&pid_file);
}
