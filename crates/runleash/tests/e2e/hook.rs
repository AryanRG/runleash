//! End-to-end hook tests covering invariants H1 and H2 (sections 3.8.6 and 7.2).

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use runleash_testkit::env::TestEnv;

#[test]
fn h1_bad_arguments_never_exit_2_and_produce_empty_stdout() {
    let env = TestEnv::new().expect("create isolated test env");

    let cases: &[&[&str]] = &[
        &["--bad", "hook", "pre-tool-use"],
        &["hook", "pre-tool-usee"],
        &["hook"],
        &["hook", "pre-tool-use", "--unknown-flag"],
        &["hook", "pre-tool-use", "--agent", "unknown"],
    ];

    for args in cases {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
        env.apply_to_command(&mut cmd);
        let out = cmd
            .args(*args)
            .stdin(Stdio::null())
            .output()
            .expect("spawn runleash hook");
        assert_eq!(
            out.status.code(),
            Some(0),
            "H1 violated for args {args:?}: status={:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "H1 violated for args {args:?}: expected empty stdout, got {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn h1_normal_commands_containing_hook_word_do_not_take_hook_path() {
    let env = TestEnv::new().expect("create isolated test env");

    let mut run_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut run_cmd);
    let run_out = run_cmd
        .args(["run", "--label", "hook", "--", "true"])
        .stdin(Stdio::null())
        .output()
        .expect("run command with --label hook");
    assert_eq!(
        run_out.status.code(),
        Some(125),
        "expected normal `run` stub exit 125, not hook path exit 0"
    );

    let mut prune_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut prune_cmd);
    let prune_out = prune_cmd
        .args(["prune", "hook"])
        .stdin(Stdio::null())
        .output()
        .expect("run prune hook");
    assert_eq!(
        prune_out.status.code(),
        Some(125),
        "expected normal `prune` stub exit 125, not hook path exit 0"
    );
}

#[test]
fn h2_malformed_stdin_exits_0_with_empty_stdout() {
    let env = TestEnv::new().expect("create isolated test env");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let mut child = cmd
        .args(["hook", "pre-tool-use", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook");

    {
        use std::io::Write;
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(b"{not valid json!!!").expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait hook");
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[test]
fn h2_open_stalled_stdin_triggers_1s_watchdog_exit_0() {
    let env = TestEnv::new().expect("create isolated test env");

    let start = Instant::now();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let mut child = cmd
        .args(["hook", "pre-tool-use", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook");

    // Hold stdin open without writing or closing so the hook blocks reading stdin.
    let _held_stdin = child.stdin.take().expect("piped stdin");

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll hook child") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "hook watchdog did not terminate blocked process within deadline"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    let elapsed = start.elapsed();
    assert_eq!(status.code(), Some(0), "watchdog must exit with 0");
    assert!(
        elapsed >= Duration::from_millis(850) && elapsed <= Duration::from_millis(2500),
        "watchdog elapsed time out of expected window: {elapsed:?}"
    );

    drop(_held_stdin);
    let out = child.wait_with_output().expect("collect output");
    assert!(out.stdout.is_empty());
}

#[test]
fn h2_panic_inside_hook_is_caught_and_exits_0() {
    let env = TestEnv::new().expect("create isolated test env");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .env("RUNLEASH_TEST_HOOK_PANIC", "1")
        .args(["hook", "pre-tool-use", "--agent", "codex"])
        .stdin(Stdio::null())
        .output()
        .expect("spawn panicking hook");

    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("runleash:"),
        "expected diagnostic on stderr, got: {stderr}"
    );
}
