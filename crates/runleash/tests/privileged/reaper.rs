//! Privileged reaper bind-mount tests (expanded in Milestones 4 and 10).

use std::process::Command;

#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_mount_tool_available() {
    let status = Command::new("sudo")
        .args(["-n", "mount", "--version"])
        .status()
        .expect("invoke sudo -n mount --version");
    assert!(
        status.success(),
        "privileged reaper tests require sudo -n mount: {status:?}"
    );
}
