//! CLI contracts for run setup and receipt output.

use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use runleash_sys::unix::flock::FileLock;
use runleash_sys::unix::spawn::{cloexec_pipe, set_nonblocking};
use runleash_testkit::env::TestEnv;
use serde_json::Value;

fn runleash(env: &TestEnv) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.current_dir(env.root_dir());
    cmd
}

#[test]
fn validate_rejects_a_file_as_tmp_root_without_creating_state() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::with_config("[run]\ntmp_root = 'runleash.toml'")?;
    let out = runleash(&env)
        .args(["config", "validate", "--json"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(doc["valid"], false);
    assert!(doc["errors"].to_string().contains("run.tmp_root"));
    assert!(!env.state_dir().exists());
    Ok(())
}

#[test]
fn live_nested_run_ignores_limits_but_validates_env() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new()?;
    let outer = env.state_dir().join("runs/outer");
    fs::create_dir_all(&outer)?;
    fs::write(outer.join("phase.running"), b"")?;
    let _lock = FileLock::try_lock_exclusive_create_new(&outer.join("run.lock"))?;
    let inner = |pair: &str| {
        runleash(&env)
            .env("RUNLEASH_RUN_ID", "outer")
            .args(["run", "--timeout", "3h", "--env", pair, "--"])
            .args(["/bin/sh", "-c", "exit 0"])
            .output()
    };
    let out = inner("VALID=yes")?;
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--timeout"));
    let invalid = inner("missing-value")?;
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("KEY=VALUE"));
    Ok(())
}

#[test]
fn json_receipt_write_failure_is_reported() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new()?;
    let (reader, writer) = cloexec_pipe()?;
    drop(reader);
    let out = runleash(&env)
        .args(["run", "--queue-timeout", "0", "--json", "--"])
        .args(["/bin/sh", "-c", "exit 0"])
        .stdout(Stdio::from(writer))
        .output()?;
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("failed to write JSON receipt"));
    Ok(())
}

#[test]
fn full_stderr_cannot_delay_exit_after_cleanup() -> Result<(), Box<dyn Error>> {
    let config = "[run]\ndisk_floor = '0'\n[policy]\nmin_disk_floor = '0'";
    let env = TestEnv::with_config(config)?;
    let (reader, writer) = cloexec_pipe()?;
    let mut writer = File::from(writer);
    set_nonblocking(&writer, true)?;
    // Fill even the last partial page, then restore blocking mode for the child.
    for block in [&[0u8; 4096][..], &[0u8][..]] {
        loop {
            match writer.write(block) {
                Ok(0) => return Err("pipe stopped accepting data".into()),
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }
    set_nonblocking(&writer, false)?;

    let receipt = env.root_dir().join("receipt.json");
    let mut child = runleash(&env)
        .args(["run", "--output", "log", "--timeout", "300ms"])
        .arg("--receipt")
        .arg(&receipt)
        .args(["--", "/bin/sleep", "10"])
        .stderr(Stdio::from(writer))
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            drop(reader);
            let _ = child.kill();
            let _ = child.wait();
            return Err("run did not exit with a full stderr pipe".into());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(reader);
    assert_eq!(status.code(), Some(124));
    let doc: Value = serde_json::from_slice(&fs::read(receipt)?)?;
    assert_eq!(doc["reason"], "TIMEOUT");
    Ok(())
}
