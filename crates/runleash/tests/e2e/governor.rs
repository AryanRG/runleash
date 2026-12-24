//! End-to-end governor tests (expanded in Milestones 1, 2, 6, 7, and 8).

use std::process::Command;

use runleash_testkit::env::TestEnv;

#[test]
fn stub_run_and_status_exit_125_with_isolated_env() {
    let env = TestEnv::new().expect("create isolated test env");
    // Write an invalid config into fake home to confirm TestEnv keeps it isolated.
    env.write_fake_home_config("invalid = [toml")
        .expect("write fake home config");

    let mut run_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut run_cmd);
    let out = run_cmd
        .args(["run", "--", "true"])
        .output()
        .expect("run runleash");
    assert_eq!(out.status.code(), Some(125));
    assert!(out.stdout.is_empty());

    let mut status_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut status_cmd);
    let status_out = status_cmd.arg("status").output().expect("run status");
    assert_eq!(status_out.status.code(), Some(125));
}
