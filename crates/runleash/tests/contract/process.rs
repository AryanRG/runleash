//! Process and memory probe contract tests (expanded in Milestone 3).

use std::process::Command;

#[test]
fn leash_fixture_binary_is_built_and_runnable() {
    let status = Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
        .args(["exit", "0"])
        .status()
        .expect("run leash-fixture exit 0");
    assert_eq!(status.code(), Some(0));

    let nonzero = Command::new(env!("CARGO_BIN_EXE_leash-fixture"))
        .args(["exit", "42"])
        .status()
        .expect("run leash-fixture exit 42");
    assert_eq!(nonzero.code(), Some(42));
}
