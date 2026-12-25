//! End-to-end hook tests covering invariants H1 and H2, protocols, state-dir checks,
//! and `hook print-config` (sections 3.8 and 7.2).

use std::error::Error;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use runleash_testkit::env::TestEnv;
use serde_json::{Value, json};
use tempfile::TempDir;

fn run_hook_with_stdin(env: &TestEnv, args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.current_dir(env.root_dir());
    run_hook_command(&mut cmd, args, stdin_bytes)
}

#[allow(clippy::expect_used)]
fn run_hook_command(cmd: &mut Command, args: &[&str], stdin_bytes: &[u8]) -> Output {
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn runleash hook");

    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let _ = stdin.write_all(stdin_bytes);
    }

    child.wait_with_output().expect("wait runleash hook")
}

#[allow(clippy::expect_used)]
fn bash_pre_tool_use_payload(command: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "session_id": "abc123",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {
            "command": command,
            "description": "Run command",
            "timeout": 120000,
            "run_in_background": false
        },
        "tool_use_id": "toolu_01ABC"
    }))
    .expect("serialize payload")
}

#[test]
fn h1_bad_arguments_never_exit_2_and_produce_empty_stdout() {
    let env = TestEnv::new().expect("create isolated test env");

    let cases: &[&[&str]] = &[
        &["--bad", "hook", "pre-tool-use"],
        &["--color", "hook", "pre-tool-use", "--agent", "claude"],
        &["--config", "hook", "pre-tool-use", "--agent", "codex"],
        &["--agent", "claude", "hook", "pre-tool-use"],
        &["--confg", "/x.toml", "hook", "pre-tool-use"],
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
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "H1 violated for args {args:?}: status={:?}, stderr={stderr}",
            out.status,
        );
        assert!(
            out.stdout.is_empty(),
            "H1 violated for args {args:?}: expected empty stdout, got {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            stderr.lines().count() <= 1,
            "H2 violated for args {args:?}: expected at most 1 stderr line, got {} lines: {stderr:?}",
            stderr.lines().count(),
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
        Some(0),
        "expected normal `run --label hook -- true` to succeed, stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    // Proves `--label hook` invoked `run` (which creates a run receipt with label "hook")
    // rather than taking the fail-open `hook` path (which never creates state_dir/runs).
    let runs_dir = env.state_dir().join("runs");
    let run_dir = fs::read_dir(&runs_dir)
        .expect("normal `run` must create state_dir/runs")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.is_dir())
        .expect("expected a run directory created by `run --label hook`");
    let receipt: Value =
        serde_json::from_slice(&fs::read(run_dir.join("receipt.json")).expect("read run receipt"))
            .expect("parse run receipt");
    assert_eq!(receipt["schema"], "runleash.run/v1");
    assert_eq!(receipt["label"], "hook");
    assert_eq!(receipt["outcome"], "success");

    let mut prune_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut prune_cmd);
    let prune_out = prune_cmd
        .args(["prune", "hook"])
        .stdin(Stdio::null())
        .output()
        .expect("run prune hook");
    assert_eq!(
        prune_out.status.code(),
        Some(2),
        "expected normal `prune` usage exit 2 for nonexistent root `hook`, not hook path exit 0"
    );
}

#[test]
fn h2_malformed_stdin_exits_0_with_empty_stdout() {
    let env = TestEnv::new().expect("create isolated test env");

    let bad_inputs: &[&[u8]] = &[
        b"{not valid json!!!",
        b"",
        b"null",
        b"[1, 2, 3]",
        b"\xff\xfe\xfd",
        br#"{"hook_event_name": 123, "tool_name": true}"#,
    ];

    for payload in bad_inputs {
        let out = run_hook_with_stdin(
            &env,
            &["hook", "pre-tool-use", "--agent", "claude"],
            payload,
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stdout.is_empty());
        assert!(
            stderr.lines().count() <= 1,
            "H2 violated: expected at most 1 stderr line, got: {stderr:?}"
        );
    }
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
        elapsed >= Duration::from_millis(850) && elapsed <= Duration::from_millis(1500),
        "watchdog elapsed time out of expected window: {elapsed:?}"
    );

    drop(_held_stdin);
    let out = child.wait_with_output().expect("collect output");
    assert!(out.stdout.is_empty());
}

#[test]
fn h2_blocking_config_path_triggers_watchdog_exit_0() {
    let env = TestEnv::new().expect("create isolated test env");
    let fifo_path = env.root_dir().join("blocking-config.toml");

    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("create blocking config FIFO");
    assert!(mkfifo_status.success(), "mkfifo failed");

    let payload = bash_pre_tool_use_payload("cargo test");
    let start = Instant::now();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.env("RUNLEASH_CONFIG", &fifo_path);
    let mut child = cmd
        .args(["hook", "pre-tool-use", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook with blocking config FIFO");

    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(&payload).expect("write payload");
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll hook child") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "hook watchdog did not terminate process blocked reading config FIFO"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    let elapsed = start.elapsed();
    assert_eq!(status.code(), Some(0), "watchdog must exit with 0");
    assert!(
        elapsed >= Duration::from_millis(850) && elapsed <= Duration::from_millis(1500),
        "watchdog elapsed time out of expected window: {elapsed:?}"
    );

    let out = child.wait_with_output().expect("collect output");
    assert!(out.stdout.is_empty());
}

#[test]
fn h2_prefilled_stderr_pipe_with_bad_args_triggers_watchdog_exit_0() {
    let env = TestEnv::new().expect("create isolated test env");

    let (read_fd, write_fd) = runleash_sys::unix::spawn::cloexec_pipe().expect("create pipe");
    runleash_sys::unix::spawn::set_nonblocking(&write_fd, true).expect("set nonblocking");

    // Fill the pipe completely (4 KiB chunks then 1-byte writes) so any stderr write blocks.
    let mut write_file = File::from(write_fd);
    let chunk = [b'x'; 4096];
    let mut filled_bytes: usize = 0;
    let mut hit_would_block = false;
    while filled_bytes < 16 * 1024 * 1024 {
        match write_file.write(&chunk) {
            Ok(0) => break,
            Ok(n) => filled_bytes += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                hit_would_block = true;
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => panic!("unexpected error filling stderr pipe: {err}"),
        }
    }
    assert!(
        hit_would_block && filled_bytes > 0,
        "failed to fill pipe buffer (filled_bytes={filled_bytes})"
    );
    while filled_bytes < 16 * 1024 * 1024 {
        match write_file.write(b"y") {
            Ok(0) => break,
            Ok(n) => filled_bytes += n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => panic!("unexpected error topping off stderr pipe: {err}"),
        }
    }

    let write_fd = OwnedFd::from(write_file);
    runleash_sys::unix::spawn::set_nonblocking(&write_fd, false).expect("clear nonblocking");

    let start = Instant::now();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let mut child = cmd
        .args(["--bad", "hook", "pre-tool-use"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(write_fd))
        .spawn()
        .expect("spawn hook with full stderr pipe");

    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll hook child") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "hook watchdog did not terminate process blocked on full stderr pipe"
        );
        std::thread::sleep(Duration::from_millis(25));
    };

    let elapsed = start.elapsed();
    assert_eq!(status.code(), Some(0), "watchdog must exit with 0");
    assert!(
        elapsed >= Duration::from_millis(850) && elapsed <= Duration::from_millis(1500),
        "watchdog elapsed time out of expected window: {elapsed:?}"
    );

    drop(read_fd);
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
        .env("RUST_BACKTRACE", "1")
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
    assert!(
        stderr.lines().count() <= 1,
        "H2 violated on panic: expected at most 1 stderr line, got {} lines: {stderr:?}",
        stderr.lines().count(),
    );
}

#[test]
fn h1_steer_protocol_exact_match_and_first_run_state_dir_not_created() {
    let env = TestEnv::new().expect("create isolated test env");
    assert!(
        !env.state_dir().exists(),
        "TestEnv must start with uncreated state_dir"
    );

    let payload = serde_json::to_vec(&json!({
        "session_id": "abc123",
        "cwd": env.root_dir(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "unknown_extra_field": {"k": "v"},
        "tool_input": {
            "command": "npm test",
            "description": "Run test suite",
            "timeout": 120000,
            "run_in_background": false,
            "unknown_input_field": 42
        },
        "tool_use_id": "toolu_01ABC"
    }))
    .expect("serialize payload");

    let expected = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "Heavy command. Run it through the shared queue instead: runleash run --shell -- 'npm test'. It may wait for a slot, so use a long tool timeout or run it in the background. Do not start it twice."
        }
    });

    for agent in ["claude", "codex"] {
        let out = run_hook_with_stdin(&env, &["hook", "pre-tool-use", "--agent", agent], &payload);
        assert_eq!(out.status.code(), Some(0));
        let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid JSON stdout");
        assert_eq!(parsed, expected, "protocol mismatch for agent {agent}");
        assert!(
            !env.state_dir().exists(),
            "hook steer mode must NOT create state_dir on first run"
        );
    }
}

#[test]
fn h2_steering_uses_event_project_and_run_environment() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new()?;
    let project = env.fake_home_dir().join("runleash.toml");
    let payload = serde_json::to_vec(&json!({
        "cwd": env.fake_home_dir(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "pytest" }
    }))?;
    let invoke = |timeout: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
        env.apply_to_command(&mut cmd);
        cmd.current_dir(env.root_dir());
        cmd.env("RUNLEASH_TIMEOUT", timeout);
        let args = ["hook", "pre-tool-use", "--agent", "claude"];
        run_hook_command(&mut cmd, &args, &payload)
    };

    fs::write(&project, "[run")?;
    let bad_project = invoke("5m");
    assert!(bad_project.status.success() && bad_project.stdout.is_empty());

    fs::write(&project, "[run]\ntmp_root = 'runleash.toml'")?;
    let bad_tmp = invoke("5m");
    assert!(bad_tmp.status.success() && bad_tmp.stdout.is_empty());

    fs::write(&project, "[run]\ntimeout = '30m'")?;
    let bad_env = invoke("0");
    assert!(bad_env.status.success() && bad_env.stdout.is_empty());

    let valid = invoke("5m");
    assert!(valid.status.success());
    let doc: Value = serde_json::from_slice(&valid.stdout)?;
    assert_eq!(doc["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(!env.state_dir().exists());
    Ok(())
}

#[test]
fn h2_config_and_hook_require_a_writable_searchable_tmp_root() -> Result<(), Box<dyn Error>> {
    // Keep the canonical path short enough for the socket check on both platforms.
    let tmp = tempfile::Builder::new().prefix("rl").tempdir_in("/tmp")?;
    let config = format!("[run]\ntmp_root = '{}'", tmp.path().display());
    let env = TestEnv::with_config(&config)?;
    let mut validate = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut validate);
    validate.current_dir(env.root_dir());
    validate.args(["config", "validate", "--json"]);
    let args = ["hook", "pre-tool-use", "--agent", "claude"];
    let payload = bash_pre_tool_use_payload("pytest");

    for (mode, usable) in [(0o555, false), (0o600, false), (0o700, true)] {
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode))?;
        let out = validate.output()?;
        let doc: Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(out.status.success(), usable, "mode {mode:o}: {doc}");
        assert_eq!(doc["valid"], usable);
        if !usable {
            assert!(doc["errors"].to_string().contains("run.tmp_root"));
        }
        let hook = run_hook_with_stdin(&env, &args, &payload);
        assert!(hook.status.success());
        assert_eq!(hook.stdout.is_empty(), !usable, "mode {mode:o}");
    }
    assert!(!env.state_dir().exists());
    assert_eq!(fs::read_dir(tmp.path())?.count(), 0);
    Ok(())
}

#[test]
fn h2_suggested_wrapper_preserves_config_selection() -> Result<(), Box<dyn Error>> {
    let env = TestEnv::new()?;
    fs::write(env.root_dir().join("runleash.toml"), "[run")?;
    let global = "team's settings.toml";
    let policy = "[hook]\nextra_heavy = ['just test']";
    fs::write(env.root_dir().join(global), policy)?;
    let args = [
        "--config",
        global,
        "--no-project-config",
        "hook",
        "pre-tool-use",
        "--agent",
        "claude",
    ];
    let out = run_hook_with_stdin(&env, &args, &bash_pre_tool_use_payload("just test"));
    assert!(out.status.success());
    let doc: Value = serde_json::from_slice(&out.stdout)?;
    let reason = doc["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .ok_or("missing steering reason")?;
    let prefix = r"runleash --config='team'\''s settings.toml' --no-project-config";
    let expected = format!("{prefix} run --shell -- 'just test'");
    assert!(reason.contains(&expected), "{reason}");
    Ok(())
}

#[test]
fn h1_missing_state_dir_below_read_only_parent_is_silent() {
    let env = TestEnv::new().expect("create isolated test env");
    let ro_parent = env.root_dir().join("ro-parent");
    fs::create_dir_all(&ro_parent).expect("create ro parent");
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).expect("chmod 0555");

    let blocked_state = ro_parent.join("state");
    let payload = bash_pre_tool_use_payload("cargo test");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.env("RUNLEASH_STATE_DIR", &blocked_state);
    let mut child = cmd
        .args(["hook", "pre-tool-use", "--agent", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook");
    {
        let mut stdin = child.stdin.take().expect("piped stdin");
        stdin.write_all(&payload).expect("write payload");
    }
    let out = child.wait_with_output().expect("wait hook");

    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).expect("restore perms");

    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stdout.is_empty(),
        "hook must stay silent when state_dir ancestor is read-only, got: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!blocked_state.exists());
}

#[test]
fn h1_compound_and_light_and_wrapped_commands() {
    let env = TestEnv::new().expect("create isolated test env");

    for heavy in [
        "runleash check && cargo test",
        "runleash run -- npm run lint; npm test",
        "python3 -m pytest",
        "timeout -k 5 600 cargo test",
        "env -u X pytest",
        "nice -n 10 cargo test",
        "uv run --extra dev pytest",
    ] {
        let out = run_hook_with_stdin(
            &env,
            &["hook", "pre-tool-use", "--agent", "claude"],
            &bash_pre_tool_use_payload(heavy),
        );
        assert_eq!(out.status.code(), Some(0));
        let parsed: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("expected denial JSON for `{heavy}`: {e}"));
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
    }

    for light in [
        "make clean",
        "make help",
        "make fmt",
        "make -n test",
        "make dev",
        "command -v pytest",
        "python3 -m venv x",
        "runleash run --shell -- 'npm test'",
        "/opt/homebrew/bin/runleash run -- cargo test",
    ] {
        let out = run_hook_with_stdin(
            &env,
            &["hook", "pre-tool-use", "--agent", "claude"],
            &bash_pre_tool_use_payload(light),
        );
        assert_eq!(out.status.code(), Some(0));
        assert!(
            out.stdout.is_empty(),
            "expected silent stdout for light command `{light}`, got: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}

#[test]
fn h1_observe_off_extra_heavy_never_heavy_and_bad_config_fail_open() {
    // 1. Observe mode: Claude gets additionalContext, Codex is silent, both log locally.
    let observe_env = TestEnv::with_config(
        r#"
version = 1
[hook]
mode = "observe"
"#,
    )
    .expect("create observe env");

    let claude_out = run_hook_with_stdin(
        &observe_env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload("npm test"),
    );
    assert_eq!(claude_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&claude_out.stdout).expect("valid observe JSON");
    assert_eq!(
        parsed,
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": "runleash: this looks like a heavy command. Prefer: runleash run --shell -- 'npm test'"
            }
        })
    );

    let codex_out = run_hook_with_stdin(
        &observe_env,
        &["hook", "pre-tool-use", "--agent", "codex"],
        &bash_pre_tool_use_payload("cargo test"),
    );
    assert_eq!(codex_out.status.code(), Some(0));
    assert!(codex_out.stdout.is_empty());

    let log_path = observe_env.state_dir().join("hook/events.jsonl");
    let log_text =
        fs::read_to_string(&log_path).expect("observe mode must write hook/events.jsonl");
    assert_eq!(log_text.lines().count(), 2);

    // 2. Off mode: silent, no log created.
    let off_env = TestEnv::with_config(
        r#"
version = 1
[hook]
mode = "off"
"#,
    )
    .expect("create off env");
    let off_out = run_hook_with_stdin(
        &off_env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload("cargo test"),
    );
    assert_eq!(off_out.status.code(), Some(0));
    assert!(off_out.stdout.is_empty());
    assert!(!off_env.state_dir().exists());

    // 3. extra_heavy and never_heavy config support.
    let custom_env = TestEnv::with_config(
        r#"
version = 1
[hook]
mode = "steer"
extra_heavy = ["just test", "make e2e"]
never_heavy = ["cargo test"]
"#,
    )
    .expect("create custom env");

    let denied = run_hook_with_stdin(
        &custom_env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload("just test"),
    );
    assert_eq!(denied.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&denied.stdout).expect("extra_heavy must deny");
    assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");

    let allowed_by_never = run_hook_with_stdin(
        &custom_env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload("cargo test --workspace"),
    );
    assert_eq!(allowed_by_never.status.code(), Some(0));
    assert!(allowed_by_never.stdout.is_empty());

    // 4. Invalid config fails open: exit 0, empty stdout, at most 1 stderr line.
    let bad_cfg_env = TestEnv::with_config("this is not valid toml = = =").expect("create bad env");
    let bad_out = run_hook_with_stdin(
        &bad_cfg_env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload("cargo test"),
    );
    let stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert_eq!(bad_out.status.code(), Some(0));
    assert!(bad_out.stdout.is_empty());
    assert!(
        stderr.lines().count() <= 1,
        "expected at most 1 stderr line on bad config, got: {stderr:?}"
    );
}

#[test]
fn h2_oversized_stdin_and_output_over_8kib_stay_silent() {
    let env = TestEnv::new().expect("create isolated test env");

    // > 1 MiB stdin is ignored.
    let oversized_stdin = vec![b' '; 1024 * 1024 + 64];
    let out = run_hook_with_stdin(
        &env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &oversized_stdin,
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());

    // Output > 8 KiB stays silent (section 3.8.6 step 5).
    let long_cmd = format!("cargo test {}", "a".repeat(9000));
    let out = run_hook_with_stdin(
        &env,
        &["hook", "pre-tool-use", "--agent", "claude"],
        &bash_pre_tool_use_payload(&long_cmd),
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[test]
fn print_config_cellar_symlink_and_quoted_path_run_through_sh() {
    let env = TestEnv::new().expect("create isolated test env");
    let real_bin = Path::new(env!("CARGO_BIN_EXE_runleash"));

    // Part 1: Symlink into a Homebrew-style Cellar directory.
    let tmp = TempDir::new().expect("create temp dir");
    let prefix = tmp.path().join("homebrew");
    let cellar_dir = prefix.join("Cellar/runleash/0.1.0/bin");
    let stable_dir = prefix.join("bin");
    fs::create_dir_all(&cellar_dir).expect("create cellar dir");
    fs::create_dir_all(&stable_dir).expect("create stable bin dir");

    let cellar_bin = cellar_dir.join("runleash");
    fs::copy(real_bin, &cellar_bin).expect("copy binary into Cellar");
    let stable_link = stable_dir.join("runleash");
    symlink(&cellar_bin, &stable_link).expect("create stable symlink");

    // Invoking through the symlink prints the stable non-Cellar path without a warning.
    let mut cmd = Command::new(&stable_link);
    env.apply_to_command(&mut cmd);
    let out = cmd
        .args(["hook", "print-config", "--agent", "claude"])
        .output()
        .expect("run print-config via stable symlink");
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("Cellar"),
        "stable symlink must not emit Cellar warning: {stderr}"
    );
    assert!(stderr.contains("~/.claude/settings.json"));
    assert!(stderr.contains(&env.state_dir().to_string_lossy().to_string()));

    let parsed: Value = serde_json::from_slice(&out.stdout).expect("valid print-config JSON");
    let command_str = parsed["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .expect("command string");
    let expected_prefix = stable_link.to_string_lossy().to_string();
    assert!(
        command_str.contains(&expected_prefix),
        "expected stable path {expected_prefix} in command: {command_str}"
    );
    assert!(
        !command_str.contains("Cellar"),
        "Cellar path must not appear when stable symlink matches: {command_str}"
    );

    // Invoking directly via the Cellar path ALSO upgrades to `<prefix>/bin/runleash` (step 3).
    let mut direct_cmd = Command::new(&cellar_bin);
    env.apply_to_command(&mut direct_cmd);
    let direct_out = direct_cmd
        .args(["hook", "print-config", "--agent", "claude"])
        .output()
        .expect("run print-config via Cellar binary");
    assert_eq!(direct_out.status.code(), Some(0));
    let direct_json: Value = serde_json::from_slice(&direct_out.stdout).expect("valid JSON");
    let direct_command = direct_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .expect("command string");
    assert!(
        direct_command.contains(&expected_prefix) && !direct_command.contains("Cellar"),
        "step 3 must replace Cellar path with stable `<prefix>/bin/runleash`: {direct_command}"
    );

    // Execute the printed command via `/bin/sh -c` with a heavy PreToolUse event.
    let mut sh_cmd = Command::new("/bin/sh");
    env.apply_to_command(&mut sh_cmd);
    let mut sh_child = sh_cmd
        .args(["-c", command_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run printed command via sh -c");
    {
        let mut stdin = sh_child.stdin.take().expect("piped stdin");
        stdin
            .write_all(&bash_pre_tool_use_payload("cargo test"))
            .expect("write payload");
    }
    let sh_out = sh_child.wait_with_output().expect("wait sh -c");
    assert_eq!(sh_out.status.code(), Some(0));
    let deny_json: Value = serde_json::from_slice(&sh_out.stdout).expect("denial JSON via sh -c");
    assert_eq!(
        deny_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    // Removing the stable symlink forces Cellar fallback and triggers the upgrade warning.
    fs::remove_file(&stable_link).expect("remove stable symlink");
    let mut warn_cmd = Command::new(&cellar_bin);
    env.apply_to_command(&mut warn_cmd);
    let warn_out = warn_cmd
        .args(["hook", "print-config", "--agent", "claude"])
        .output()
        .expect("run print-config without stable symlink");
    assert_eq!(warn_out.status.code(), Some(0));
    let warn_stderr = String::from_utf8_lossy(&warn_out.stderr);
    assert!(
        warn_stderr.contains("Cellar") && warn_stderr.contains("upgrade"),
        "expected versioned-path warning on stderr, got: {warn_stderr}"
    );

    // Part 2: Binary in a path containing both a space and a single quote.
    let tricky_dir = tmp.path().join("my dir/it's here");
    fs::create_dir_all(&tricky_dir).expect("create tricky dir");
    let tricky_bin = tricky_dir.join("runleash");
    fs::copy(real_bin, &tricky_bin).expect("copy binary to tricky path");

    let mut tricky_cmd = Command::new(&tricky_bin);
    env.apply_to_command(&mut tricky_cmd);
    let tricky_out = tricky_cmd
        .args(["hook", "print-config", "--agent", "codex"])
        .output()
        .expect("run print-config from path with space and quote");
    assert_eq!(tricky_out.status.code(), Some(0));
    let tricky_stderr = String::from_utf8_lossy(&tricky_out.stderr);
    assert!(tricky_stderr.contains("~/.codex/hooks.json"));
    assert!(tricky_stderr.contains("/hooks"));
    assert!(tricky_stderr.contains("tmp_root:"));

    let tricky_json: Value = serde_json::from_slice(&tricky_out.stdout).expect("valid JSON");
    let tricky_command_str = tricky_json["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .expect("command string");
    assert!(
        tricky_command_str.starts_with('\''),
        "path with space and quote must be single-quoted: {tricky_command_str}"
    );

    // Run the quoted command through `/bin/sh -c` and prove it executes and denies!
    let mut sh_tricky = Command::new("/bin/sh");
    env.apply_to_command(&mut sh_tricky);
    let mut sh_tricky_child = sh_tricky
        .args(["-c", tricky_command_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run quoted command via sh -c");
    {
        let mut stdin = sh_tricky_child.stdin.take().expect("piped stdin");
        stdin
            .write_all(&bash_pre_tool_use_payload("npm test"))
            .expect("write payload");
    }
    let sh_tricky_out = sh_tricky_child.wait_with_output().expect("wait sh -c");
    assert_eq!(sh_tricky_out.status.code(), Some(0));
    let tricky_deny: Value =
        serde_json::from_slice(&sh_tricky_out.stdout).expect("denial JSON via quoted sh -c");
    assert_eq!(
        tricky_deny["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
}
