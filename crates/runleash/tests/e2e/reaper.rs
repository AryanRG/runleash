//! End-to-end reaper tests (expanded in Milestones 9 and 10).
//!
//! Note: the `git-baseline` CI job filters `e2e` with `reaper`, so this module
//! always contains at least one active test.

use std::process::Command;

use runleash_testkit::env::TestEnv;

#[test]
fn reaper_prune_stub_exits_125_and_respects_help() {
    let env = TestEnv::new().expect("create isolated test env");

    let mut help_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut help_cmd);
    let help_out = help_cmd
        .args(["prune", "--help"])
        .output()
        .expect("run prune --help");
    assert_eq!(help_out.status.code(), Some(0));

    let mut prune_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut prune_cmd);
    let prune_out = prune_cmd
        .args(["prune", env.root_dir().to_str().expect("utf-8 root")])
        .output()
        .expect("run prune stub");
    assert_eq!(prune_out.status.code(), Some(125));
}
