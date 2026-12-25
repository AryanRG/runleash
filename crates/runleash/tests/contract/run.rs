//! CLI contracts for run setup and receipt output.

use std::error::Error;
use std::fs;
use std::process::{Command, Stdio};

use runleash_sys::unix::flock::FileLock;
use runleash_sys::unix::spawn::cloexec_pipe;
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
            .args(["run", "--timeout", "3h", "--env", pair, "--", "/bin/true"])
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
        .args(["run", "--queue-timeout", "0", "--json", "--", "/bin/true"])
        .stdout(Stdio::from(writer))
        .output()?;
    assert_eq!(out.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&out.stderr).contains("failed to write JSON receipt"));
    Ok(())
}
