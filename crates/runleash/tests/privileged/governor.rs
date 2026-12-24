//! Privileged governor tests (expanded in Milestone 7).

use std::process::Command;

#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_sudo_smoke_check() {
    let status = Command::new("sudo")
        .args(["-n", "true"])
        .status()
        .expect("invoke sudo -n true");
    assert!(
        status.success(),
        "privileged tests require passwordless sudo -n: {status:?}"
    );
}
