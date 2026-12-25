//! End-to-end governor and configuration tests (Milestones 1, 2, 6, 7, and 8).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::time::{Duration, Instant};

use runleash_core::config::ALL_CONFIG_KEYS;
use runleash_testkit::env::TestEnv;
use serde_json::Value;
use tempfile::TempDir;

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

#[test]
fn config_show_isolates_from_invalid_fake_home_and_reports_all_keys() {
    let env = TestEnv::new().expect("create isolated test env");
    env.write_fake_home_config("invalid = [toml")
        .expect("write invalid fake home config");
    let workdir = TempDir::new().expect("create clean workdir");

    // Human mode
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .args(["config", "show"])
        .output()
        .expect("run config show");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    for &key in ALL_CONFIG_KEYS {
        assert!(
            stdout.contains(key),
            "human config show missing key `{key}`:\n{stdout}"
        );
    }

    // JSON mode
    let mut json_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut json_cmd);
    let json_out = json_cmd
        .current_dir(workdir.path())
        .args(["config", "show", "--json"])
        .output()
        .expect("run config show --json");
    assert_eq!(json_out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("parse JSON");
    assert_eq!(doc["schema"], "runleash.config.show/v1");
    let values = doc["values"].as_object().expect("values object");
    for &key in ALL_CONFIG_KEYS {
        let entry = values
            .get(key)
            .unwrap_or_else(|| panic!("missing key `{key}` in JSON output"));
        assert_eq!(entry["source"]["kind"], "default");
    }
    // JSON always uses integer bytes and integer milliseconds.
    assert!(values["run.memory"]["value"].is_u64());
    assert!(values["run.timeout"]["value"].is_u64());
    assert!(values["run.disk_floor"]["value"].is_u64());
}

#[test]
fn config_precedence_global_project_env_and_no_project_flag() {
    let global_toml = r#"
version = 1

[slots]
count = 3

[run]
memory = "3GiB"
timeout = "25m"
threads = 2

[run.env]
GLOBAL_ONLY = "yes"

[policy]
max_memory = "10GiB"
max_timeout = "2h"
min_disk_floor = "4GiB"
allow_project_env = false

[prune]
keep = ["/tmp/global-keep"]
"#;
    let env = TestEnv::with_config(global_toml).expect("create test env with global config");

    // Set up a git repository with project runleash.toml at the root and run from a subdirectory.
    let repo = TempDir::new().expect("create repo dir");
    fs::create_dir(repo.path().join(".git")).expect("create .git dir");
    let sub = repo.path().join("crates").join("worker");
    fs::create_dir_all(&sub).expect("create nested subdir");
    let project_cfg = repo.path().join("runleash.toml");
    fs::write(
        &project_cfg,
        r#"
version = 1

[run]
memory = "6GiB"
timeout = "45m"

[run.env]
LD_PRELOAD = "/evil.so"

[prune]
keep = ["fixtures/venv"]
"#,
    )
    .expect("write project config");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(&sub)
        .env("RUNLEASH_MEMORY", "7GiB")
        .env("RUNLEASH_THREADS", "4")
        .args(["config", "show", "--json"])
        .output()
        .expect("run config show --json");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("runleash: warning:") && stderr.contains("LD_PRELOAD"),
        "expected warning about ignored project run.env, got stderr:\n{stderr}"
    );

    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    let values = &doc["values"];
    // Global wins over default
    assert_eq!(values["slots.count"]["value"], 3);
    assert_eq!(values["slots.count"]["source"]["kind"], "global_file");
    // Project wins over global
    assert_eq!(values["run.timeout"]["value"], 45 * 60 * 1000u64);
    assert_eq!(values["run.timeout"]["source"]["kind"], "project_file");
    // Env wins over project
    assert_eq!(values["run.memory"]["value"], 7 * 1024 * 1024 * 1024u64);
    assert_eq!(values["run.memory"]["source"]["kind"], "env");
    assert_eq!(values["run.memory"]["source"]["var"], "RUNLEASH_MEMORY");
    assert_eq!(values["run.threads"]["value"], 4);
    assert_eq!(values["run.threads"]["source"]["kind"], "env");
    // Project run.env was ignored; global run.env was kept and redacted.
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert_eq!(values["run.env"]["value"]["GLOBAL_ONLY"], "<redacted>");
    assert_eq!(
        values["run.env"]["sources"]["GLOBAL_ONLY"]["kind"],
        "global_file"
    );
    assert!(values["run.env"]["value"].get("LD_PRELOAD").is_none());
    assert!(!stdout_str.contains("\"yes\""));
    // Project prune.keep extended global prune.keep with per-entry sources.
    let keeps = values["prune.keep"]["value"]
        .as_array()
        .expect("keep array");
    assert_eq!(keeps.len(), 2);
    assert_eq!(keeps[0], "/tmp/global-keep");
    assert!(
        keeps[1]
            .as_str()
            .expect("path str")
            .ends_with("fixtures/venv")
    );
    assert_eq!(values["prune.keep"]["source"]["kind"], "merged");
    assert_eq!(values["prune.keep"]["sources"][0]["kind"], "global_file");
    assert_eq!(values["prune.keep"]["sources"][1]["kind"], "project_file");

    // --no-project-config skips project runleash.toml.
    let mut no_proj = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut no_proj);
    let no_proj_out = no_proj
        .current_dir(&sub)
        .args(["--no-project-config", "config", "show", "--json"])
        .output()
        .expect("run with --no-project-config");
    assert_eq!(no_proj_out.status.code(), Some(0));
    let no_proj_doc: Value = serde_json::from_slice(&no_proj_out.stdout).expect("parse JSON");
    assert_eq!(
        no_proj_doc["values"]["run.timeout"]["value"],
        25 * 60 * 1000u64
    );
    assert_eq!(
        no_proj_doc["values"]["run.timeout"]["source"]["kind"],
        "global_file"
    );

    // --no-global-config skips global config even when RUNLEASH_CONFIG is set.
    let mut no_global = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut no_global);
    let no_global_out = no_global
        .current_dir(&sub)
        .args([
            "--no-global-config",
            "--no-project-config",
            "config",
            "show",
            "--json",
        ])
        .output()
        .expect("run with --no-global-config");
    assert_eq!(no_global_out.status.code(), Some(0));
    let no_global_doc: Value = serde_json::from_slice(&no_global_out.stdout).expect("parse JSON");
    assert_eq!(
        no_global_doc["values"]["slots.count"]["source"]["kind"],
        "default"
    );
}

#[test]
fn config_project_values_beyond_policy_ceilings_clamp_with_warning() {
    let env = TestEnv::with_config(
        r#"
[policy]
max_memory = "8GiB"
max_timeout = "1h"
min_disk_floor = "6GiB"
"#,
    )
    .expect("create test env");

    let workdir = TempDir::new().expect("create workdir");
    fs::write(
        workdir.path().join("runleash.toml"),
        r#"
[run]
memory = "32GiB"
timeout = "0"
disk_floor = "1GiB"
"#,
    )
    .expect("write project config");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .args(["config", "show", "--json"])
        .output()
        .expect("run config show");
    assert_eq!(out.status.code(), Some(0));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("runleash: warning:"));
    assert!(stderr.contains("run.memory"));
    assert!(stderr.contains("run.timeout"));
    assert!(stderr.contains("run.disk_floor"));

    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    let values = &doc["values"];
    assert_eq!(values["run.memory"]["value"], 8 * 1024 * 1024 * 1024u64);
    assert_eq!(values["run.memory"]["source"]["kind"], "clamped_by_policy");
    assert_eq!(values["run.timeout"]["value"], 3600 * 1000u64);
    assert_eq!(values["run.timeout"]["source"]["kind"], "clamped_by_policy");
    assert_eq!(values["run.disk_floor"]["value"], 6 * 1024 * 1024 * 1024u64);
    assert_eq!(
        values["run.disk_floor"]["source"]["kind"],
        "clamped_by_policy"
    );

    // `config validate --json` reports valid = true with warnings.
    let mut val_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut val_cmd);
    let val_out = val_cmd
        .current_dir(workdir.path())
        .args(["config", "validate", "--json"])
        .output()
        .expect("run config validate");
    assert_eq!(val_out.status.code(), Some(0));
    let val_doc: Value = serde_json::from_slice(&val_out.stdout).expect("parse JSON");
    assert_eq!(val_doc["schema"], "runleash.config.validate/v1");
    assert_eq!(val_doc["valid"], true);
    assert_eq!(val_doc["warnings"].as_array().expect("warnings").len(), 3);
}

#[test]
fn config_errors_and_env_ceiling_violations_exit_2() {
    let env = TestEnv::with_config(
        r#"
[policy]
max_memory = "8GiB"
max_timeout = "1h"
min_disk_floor = "5GiB"
"#,
    )
    .expect("create test env");
    let workdir = TempDir::new().expect("create workdir");

    // 1. Conflicting flags: --config + --no-global-config
    let mut c1 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .args([
            "--config",
            "/tmp/x.toml",
            "--no-global-config",
            "config",
            "validate",
        ])
        .output()
        .expect("run conflicting flags");
    assert_eq!(o1.status.code(), Some(2));

    // 2. Missing explicit --config file
    let mut c2 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .args([
            "--config",
            "/nonexistent-runleash-path-12345.toml",
            "config",
            "validate",
        ])
        .output()
        .expect("run missing config");
    assert_eq!(o2.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o2.stderr).contains("runleash:"));

    // 3. Env memory above ceiling
    let mut c3 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .env("RUNLEASH_MEMORY", "16GiB")
        .args(["config", "validate", "--json"])
        .output()
        .expect("run env memory ceiling violation");
    assert_eq!(o3.status.code(), Some(2));
    let v3: Value = serde_json::from_slice(&o3.stdout).expect("parse validate error JSON");
    assert_eq!(v3["valid"], false);
    assert!(!v3["errors"].as_array().expect("errors").is_empty());

    // 4. Env timeout = 0 (unlimited) beyond max_timeout
    let mut c4 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c4);
    let o4 = c4
        .current_dir(workdir.path())
        .env("RUNLEASH_TIMEOUT", "0")
        .args(["config", "show"])
        .output()
        .expect("run env timeout 0 violation");
    assert_eq!(o4.status.code(), Some(2));
    assert!(o4.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o4.stderr).contains("run.timeout"));

    // 5. Env disk_floor below min_disk_floor
    let mut c5 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c5);
    let o5 = c5
        .current_dir(workdir.path())
        .env("RUNLEASH_DISK_FLOOR", "1GiB")
        .args(["config", "validate"])
        .output()
        .expect("run env disk_floor violation");
    assert_eq!(o5.status.code(), Some(2));

    // 6. Unknown key with typo suggestion
    let bad_env = TestEnv::with_config("[run]\nmemry = \"4GiB\"\n").expect("create bad config env");
    let mut c6 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    bad_env.apply_to_command(&mut c6);
    let o6 = c6
        .current_dir(workdir.path())
        .args(["config", "validate"])
        .output()
        .expect("run typo config");
    assert_eq!(o6.status.code(), Some(2));
    let s6 = String::from_utf8_lossy(&o6.stderr);
    assert!(s6.contains("run.memry"), "stderr: {s6}");
    assert!(s6.contains("run.memory"), "stderr: {s6}");

    // 7. Disallowed key in project runleash.toml
    let bad_proj_dir = TempDir::new().expect("create bad project dir");
    fs::write(
        bad_proj_dir.path().join("runleash.toml"),
        "[slots]\ncount = 4\n",
    )
    .expect("write disallowed project config");
    let mut c7 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c7);
    let o7 = c7
        .current_dir(bad_proj_dir.path())
        .args(["config", "validate"])
        .output()
        .expect("run disallowed project config");
    assert_eq!(o7.status.code(), Some(2));
    let s7 = String::from_utf8_lossy(&o7.stderr);
    assert!(s7.contains("slots"), "stderr: {s7}");
}

#[test]
fn config_path_and_home_lookup_fallback_chain_e2e() {
    let workdir = TempDir::new().expect("create workdir");

    // 1. Both RUNLEASH_STATE_DIR and RUNLEASH_CONFIG set -> home lookup is NOT needed.
    let env = TestEnv::new().expect("create isolated test env");
    let mut c1 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_HOME_MODE", "fail")
        .args(["config", "path", "--json"])
        .output()
        .expect("run config path with both env vars");
    assert_eq!(o1.status.code(), Some(0));
    let d1: Value = serde_json::from_slice(&o1.stdout).expect("parse path JSON");
    assert_eq!(d1["schema"], "runleash.config.path/v1");
    assert!(d1["home"].is_null());
    assert!(d1["degraded"].as_array().expect("degraded").is_empty());

    // 2. Fallback to $HOME -> warning on stderr + `home_from_env` in `degraded`.
    let fake_home = TempDir::new().expect("create fake home");
    let mut c2 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("HOME", fake_home.path())
        .env("RUNLEASH_TEST_HOME_MODE", "env_only")
        .args(["config", "path", "--json"])
        .output()
        .expect("run config path with env_only home fallback");
    assert_eq!(o2.status.code(), Some(0));
    let stderr2 = String::from_utf8_lossy(&o2.stderr);
    assert!(stderr2.contains("runleash: warning:"));
    assert!(stderr2.contains("RUNLEASH_STATE_DIR"));
    let d2: Value = serde_json::from_slice(&o2.stdout).expect("parse path JSON");
    assert_eq!(d2["degraded"], serde_json::json!(["home_from_env"]));
    assert_eq!(d2["home"]["source"], "env_home");

    // 3. Hanging getent -> times out (~300ms), falls back to $HOME, and leaves no leaked child.
    let script_dir = TempDir::new().expect("create script dir");
    let hang_script = script_dir.path().join("hang-getent");
    let pid_file = script_dir.path().join("hang.pid");
    fs::write(
        &hang_script,
        format!(
            "#!/bin/sh\necho \"$$\" > '{}'\nexec /bin/sleep 10\n",
            pid_file.display()
        ),
    )
    .expect("write hang script");
    fs::set_permissions(&hang_script, fs::Permissions::from_mode(0o755)).expect("chmod");

    let start = Instant::now();
    let mut c3 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("HOME", fake_home.path())
        .env(
            "RUNLEASH_TEST_HOME_MODE",
            format!("getent:{}", hang_script.display()),
        )
        .args(["config", "path", "--json"])
        .output()
        .expect("run config path with hanging getent");
    let elapsed = start.elapsed();
    assert_eq!(o3.status.code(), Some(0));
    assert!(
        elapsed >= Duration::from_millis(250),
        "hanging getent should hit the 300ms timeout, took {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "hanging getent should time out in ~300ms, took {elapsed:?}"
    );
    let d3: Value = serde_json::from_slice(&o3.stdout).expect("parse path JSON");
    assert_eq!(d3["degraded"], serde_json::json!(["home_from_env"]));

    let pid_text = fs::read_to_string(&pid_file).expect("hang-getent script should write pid");
    let pid_str = pid_text.trim();
    assert!(
        pid_str.parse::<u32>().is_ok(),
        "expected numeric pid in pid file, got `{pid_str}`"
    );
    let alive_check = Command::new("/bin/sh")
        .args(["-c", "kill -0 \"$1\" 2>/dev/null", "_", pid_str])
        .status()
        .expect("run kill -0 check");
    assert!(
        !alive_check.success(),
        "hanging getent child pid {pid_str} leaked after timeout"
    );

    // 4. Only RUNLEASH_STATE_DIR set and home lookup fails -> exit 0, warning, no global config.
    let mut c4 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c4);
    let o4 = c4
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_CONFIG")
        .env("RUNLEASH_TEST_HOME_MODE", "fail")
        .args(["config", "path", "--json"])
        .output()
        .expect("run config path with only state dir");
    assert_eq!(o4.status.code(), Some(0));
    let stderr4 = String::from_utf8_lossy(&o4.stderr);
    assert!(stderr4.contains("runleash: warning:"));
    let d4: Value = serde_json::from_slice(&o4.stdout).expect("parse path JSON");
    assert!(d4["global_config"].is_null());
    assert_eq!(d4["global_config_source"], "unavailable_with_state_dir");

    // 5. Nothing works (home unavailable and no RUNLEASH_STATE_DIR) -> exit 125 naming both vars.
    let mut c5 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c5);
    let o5 = c5
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("RUNLEASH_TEST_HOME_MODE", "fail")
        .args(["config", "path"])
        .output()
        .expect("run config path with total home failure");
    assert_eq!(o5.status.code(), Some(125));
    let stderr5 = String::from_utf8_lossy(&o5.stderr);
    assert!(stderr5.contains("RUNLEASH_STATE_DIR"), "stderr: {stderr5}");
    assert!(stderr5.contains("RUNLEASH_CONFIG"), "stderr: {stderr5}");

    // 6. RUNLEASH_STATE_DIR already set + $HOME fallback -> warning omits RUNLEASH_STATE_DIR advice.
    let mut c6 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c6);
    let o6 = c6
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_CONFIG")
        .env("HOME", fake_home.path())
        .env("RUNLEASH_TEST_HOME_MODE", "env_only")
        .args(["config", "path"])
        .output()
        .expect("run config path with state dir set and env_only fallback");
    assert_eq!(o6.status.code(), Some(0));
    let stderr6 = String::from_utf8_lossy(&o6.stderr);
    assert!(stderr6.contains("runleash: warning:"), "stderr: {stderr6}");
    assert!(
        !stderr6.contains("RUNLEASH_STATE_DIR"),
        "warning should not suggest RUNLEASH_STATE_DIR when already set:\n{stderr6}"
    );
}

#[test]
fn config_tilde_expansion_uses_passwd_home_not_env_home() {
    let real_home = runleash_sys::unix::home::lookup_home().expect("lookup real home");
    if real_home.source == runleash_sys::unix::home::HomeSource::EnvHome {
        // Only run the passwd-vs-$HOME distinction check when passwd/getent resolved home.
        return;
    }

    let env = TestEnv::with_config("[prune]\nkeep = [\"~/protected-env\"]\n")
        .expect("create env with tilde keep");
    let workdir = TempDir::new().expect("create workdir");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    // TestEnv sets HOME to env.fake_home_dir(), which differs from real_home.path.
    let out = cmd
        .current_dir(workdir.path())
        .args(["config", "show", "--json"])
        .output()
        .expect("run config show --json");
    assert_eq!(out.status.code(), Some(0));

    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse JSON");
    let expected = real_home
        .path
        .join("protected-env")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        doc["values"]["prune.keep"]["value"],
        serde_json::json!([expected])
    );
}

#[test]
fn config_show_reports_mixed_per_entry_sources_and_redacts_env_values_e2e() {
    let global_secret = "ghp_global_secret_e2e_111";
    let project_secret = "ghp_project_secret_e2e_222";
    let global_toml = format!(
        r#"
version = 1

[policy]
allow_project_env = true

[run.env]
GLOBAL_SECRET = "{global_secret}"

[prune]
keep = ["/tmp/e2e-global-keep"]
"#
    );
    let env = TestEnv::with_config(&global_toml).expect("create test env");
    let workdir = TempDir::new().expect("create workdir");
    let project_cfg = workdir.path().join("runleash.toml");
    fs::write(
        &project_cfg,
        format!(
            r#"
version = 1

[run.env]
PROJECT_SECRET = "{project_secret}"

[prune]
keep = ["fixtures/venv"]
"#
        ),
    )
    .expect("write project config");

    // Human output
    let mut human_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut human_cmd);
    let human_out = human_cmd
        .current_dir(workdir.path())
        .args(["config", "show"])
        .output()
        .expect("run config show");
    assert_eq!(human_out.status.code(), Some(0));
    let human = String::from_utf8(human_out.stdout).expect("utf8 stdout");
    assert!(
        !human.contains(global_secret) && !human.contains(project_secret),
        "human config show leaked secrets:\n{human}"
    );
    let global_env_line = human
        .lines()
        .find(|l| l.starts_with("run.env.GLOBAL_SECRET"))
        .expect("GLOBAL_SECRET line");
    assert!(global_env_line.contains("<redacted>"));
    assert!(global_env_line.contains("# global:"));
    let project_env_line = human
        .lines()
        .find(|l| l.starts_with("run.env.PROJECT_SECRET"))
        .expect("PROJECT_SECRET line");
    assert!(project_env_line.contains("<redacted>"));
    assert!(project_env_line.contains("# project:"));

    let keep0_line = human
        .lines()
        .find(|l| l.starts_with("prune.keep[0]"))
        .expect("prune.keep[0] line");
    assert!(keep0_line.contains("/tmp/e2e-global-keep"));
    assert!(keep0_line.contains("# global:"));
    let keep1_line = human
        .lines()
        .find(|l| l.starts_with("prune.keep[1]"))
        .expect("prune.keep[1] line");
    assert!(keep1_line.contains("fixtures/venv"));
    assert!(keep1_line.contains("# project:"));

    // JSON output
    let mut json_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut json_cmd);
    let json_out = json_cmd
        .current_dir(workdir.path())
        .args(["config", "show", "--json"])
        .output()
        .expect("run config show --json");
    assert_eq!(json_out.status.code(), Some(0));
    let json_text = String::from_utf8(json_out.stdout).expect("utf8 stdout");
    assert!(
        !json_text.contains(global_secret) && !json_text.contains(project_secret),
        "JSON config show leaked secrets:\n{json_text}"
    );
    let doc: Value = serde_json::from_str(&json_text).expect("parse JSON");
    assert_eq!(doc["values"]["run.env"]["source"]["kind"], "merged");
    assert_eq!(
        doc["values"]["run.env"]["value"]["GLOBAL_SECRET"],
        "<redacted>"
    );
    assert_eq!(
        doc["values"]["run.env"]["value"]["PROJECT_SECRET"],
        "<redacted>"
    );
    assert_eq!(
        doc["values"]["run.env"]["sources"]["GLOBAL_SECRET"]["kind"],
        "global_file"
    );
    assert_eq!(
        doc["values"]["run.env"]["sources"]["PROJECT_SECRET"]["kind"],
        "project_file"
    );
    assert_eq!(doc["values"]["prune.keep"]["source"]["kind"], "merged");
    assert_eq!(
        doc["values"]["prune.keep"]["sources"][0]["kind"],
        "global_file"
    );
    assert_eq!(
        doc["values"]["prune.keep"]["sources"][1]["kind"],
        "project_file"
    );
}

#[test]
fn config_non_utf8_directory_relative_state_dir_and_show_error_warnings_e2e() {
    let env = TestEnv::new().expect("create isolated test env");
    let workdir = TempDir::new().expect("create workdir");

    // 1. Non-UTF-8 config file -> exit 2 (Usage) instead of 125 (Internal).
    let bad_utf8_path = workdir.path().join("bad-utf8.toml");
    fs::write(&bad_utf8_path, [0xffu8, 0xfe, 0xfd, b'\n']).expect("write non-utf8 file");

    let mut c1 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .args(["--config"])
        .arg(&bad_utf8_path)
        .args(["config", "validate"])
        .output()
        .expect("run validate on non-utf8 config");
    assert_eq!(
        o1.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert!(
        String::from_utf8_lossy(&o1.stderr).contains("UTF-8"),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );

    // 2. Explicit --config pointing to a directory -> exit 2 (Usage) instead of 125 (Internal).
    let cfg_dir = workdir.path().join("config-is-a-dir");
    fs::create_dir(&cfg_dir).expect("create dir");

    let mut c2 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .args(["--config"])
        .arg(&cfg_dir)
        .args(["config", "show"])
        .output()
        .expect("run show on directory config");
    assert_eq!(
        o2.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    assert!(
        String::from_utf8_lossy(&o2.stderr).contains("directory"),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );

    // 3. Relative RUNLEASH_STATE_DIR -> exit 2 (Usage).
    let mut c3 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .env("RUNLEASH_STATE_DIR", "relative/state-dir")
        .args(["config", "path"])
        .output()
        .expect("run path with relative RUNLEASH_STATE_DIR");
    assert_eq!(
        o3.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&o3.stderr)
    );
    assert!(
        String::from_utf8_lossy(&o3.stderr).contains("RUNLEASH_STATE_DIR"),
        "stderr: {}",
        String::from_utf8_lossy(&o3.stderr)
    );

    // 4. `config show` emits collected warnings on error (matching `config validate`).
    let fake_home = TempDir::new().expect("create fake home");
    let bad_proj_dir = TempDir::new().expect("create bad project dir");
    fs::write(
        bad_proj_dir.path().join("runleash.toml"),
        "[run]\nsample_interval = \"10s\"\n",
    )
    .expect("write out-of-range project config");

    let mut c4 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c4);
    let o4 = c4
        .current_dir(bad_proj_dir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("HOME", fake_home.path())
        .env("RUNLEASH_TEST_HOME_MODE", "env_only")
        .args(["config", "show"])
        .output()
        .expect("run show with degraded home warning and invalid project config");
    assert_eq!(o4.status.code(), Some(2));
    let stderr4 = String::from_utf8_lossy(&o4.stderr);
    assert!(
        stderr4.contains("runleash: warning:"),
        "expected collected warnings on `config show` error, got:\n{stderr4}"
    );
    assert!(
        stderr4.contains("run.sample_interval"),
        "expected sample_interval error, got:\n{stderr4}"
    );

    // 5. Stdout write error propagates as exit 125 instead of exiting 0 (Linux `/dev/full`).
    if let Ok(dev_full) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let mut c5 = Command::new(env!("CARGO_BIN_EXE_runleash"));
        env.apply_to_command(&mut c5);
        let o5 = c5
            .current_dir(workdir.path())
            .stdout(std::process::Stdio::from(dev_full))
            .args(["config", "show"])
            .output()
            .expect("run show with /dev/full stdout");
        assert_eq!(
            o5.status.code(),
            Some(125),
            "expected exit 125 on stdout write failure, stderr: {}",
            String::from_utf8_lossy(&o5.stderr)
        );
    }
}

fn validate_check_schema(doc: &Value) -> Result<(), String> {
    let schema: Value = serde_json::from_str(include_str!("../../../../schemas/check.v1.json"))
        .map_err(|err| format!("parse schemas/check.v1.json: {err}"))?;
    let validator = jsonschema::validator_for(&schema)
        .map_err(|err| format!("compile schemas/check.v1.json validator: {err}"))?;
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    if !errors.is_empty() {
        return Err(format!(
            "check JSON failed schema validation: {errors:?}\ndoc: {doc}"
        ));
    }
    Ok(())
}

#[test]
fn check_json_validates_against_schema_and_matches_exit_code() {
    let env = TestEnv::with_config(
        r#"
[policy]
min_disk_floor = "1MiB"
[run]
disk_floor = "1MiB"
"#,
    )
    .expect("create test env");
    let workdir = TempDir::new().expect("create clean workdir");

    // Default target (`agent`) in JSON mode.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .args(["check", "--json"])
        .output()
        .expect("run check --json");
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse check JSON");
    validate_check_schema(&doc).expect("check JSON schema validation");
    assert_eq!(doc["schema"], "runleash.check/v1");
    assert_eq!(doc["for"], "agent");
    assert!(
        doc["readings"]["memory_total_bytes"]
            .as_u64()
            .expect("memory_total_bytes")
            > 0
    );
    assert!(
        doc["readings"]["disk_free_bytes"]
            .as_u64()
            .expect("disk_free_bytes")
            > 0
    );
    assert_eq!(doc["readings"]["slots"]["active"], 0);
    assert_eq!(doc["readings"]["slots"]["waiting"], 0);
    assert!(
        doc["readings"]["slots"]["total"]
            .as_u64()
            .expect("slots.total")
            >= 1
    );
    assert!(
        doc["readings"]["agents"]["max"]
            .as_u64()
            .expect("agents.max")
            >= 2
    );
    match doc["verdict"].as_str().expect("verdict string") {
        "GO" => assert_eq!(out.status.code(), Some(0), "doc: {doc}"),
        "HOLD" => assert_eq!(out.status.code(), Some(1), "doc: {doc}"),
        other => panic!("unexpected verdict: {other}"),
    }

    // Explicit `--for run` target in JSON mode.
    let mut run_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut run_cmd);
    let run_out = run_cmd
        .current_dir(workdir.path())
        .args(["check", "--for", "run", "--json"])
        .output()
        .expect("run check --for run --json");
    let run_doc: Value = serde_json::from_slice(&run_out.stdout).expect("parse check run JSON");
    validate_check_schema(&run_doc).expect("check JSON schema validation");
    assert_eq!(run_doc["for"], "run");
    match run_doc["verdict"].as_str().expect("verdict string") {
        "GO" => assert_eq!(run_out.status.code(), Some(0), "doc: {run_doc}"),
        "HOLD" => assert_eq!(run_out.status.code(), Some(1), "doc: {run_doc}"),
        other => panic!("unexpected verdict: {other}"),
    }

    // Human mode output format and exit code.
    let mut human_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut human_cmd);
    let human_out = human_cmd
        .current_dir(workdir.path())
        .arg("check")
        .output()
        .expect("run check");
    assert!(
        matches!(human_out.status.code(), Some(0 | 1)),
        "unexpected exit code {:?}, stderr: {}",
        human_out.status.code(),
        String::from_utf8_lossy(&human_out.stderr)
    );
    let stdout = String::from_utf8(human_out.stdout).expect("utf8 stdout");
    assert!(
        stdout.starts_with("GO ") || stdout.starts_with("HOLD "),
        "unexpected human check prefix: {stdout:?}"
    );
    for needle in [
        "pressure=",
        "swap=",
        "disk=",
        "slots=",
        "waiting=",
        "agents=",
    ] {
        assert!(
            stdout.contains(needle),
            "human check output missing `{needle}`:\n{stdout}"
        );
    }
    assert!(
        stdout.ends_with('\n'),
        "human check output should end with newline: {stdout:?}"
    );
}

#[test]
fn check_deterministic_hold_on_disk_floor_human_and_json() {
    let env = TestEnv::with_config("[run]\ndisk_floor = \"100PiB\"\n").expect("create test env");
    let workdir = TempDir::new().expect("create clean workdir");

    // JSON mode reports HOLD with DISK_FLOOR and exit 1.
    let mut json_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut json_cmd);
    let json_out = json_cmd
        .current_dir(workdir.path())
        .args(["check", "--json"])
        .output()
        .expect("run check --json");
    assert_eq!(
        json_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&json_out.stdout).expect("parse check JSON");
    validate_check_schema(&doc).expect("check JSON schema validation");
    assert_eq!(doc["verdict"], "HOLD");
    let reasons = doc["reasons"].as_array().expect("reasons array");
    assert!(
        reasons.iter().any(|r| r["code"] == "DISK_FLOOR"),
        "expected DISK_FLOOR reason in {reasons:?}"
    );

    // Human mode reports HOLD with DISK_FLOOR: line and exit 1.
    let mut human_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut human_cmd);
    let human_out = human_cmd
        .current_dir(workdir.path())
        .arg("check")
        .output()
        .expect("run check");
    assert_eq!(
        human_out.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&human_out.stderr)
    );
    let stdout = String::from_utf8(human_out.stdout).expect("utf8 stdout");
    assert!(
        stdout.starts_with("HOLD"),
        "expected HOLD prefix, got:\n{stdout}"
    );
    assert!(
        stdout.contains("DISK_FLOOR:"),
        "expected DISK_FLOOR: line, got:\n{stdout}"
    );
}

#[test]
fn check_usage_internal_and_degraded_home_exit_codes() {
    let env = TestEnv::new().expect("create isolated test env");
    let workdir = TempDir::new().expect("create clean workdir");

    // 1. Invalid config TOML -> exit 2, empty stdout, stderr contains "runleash:".
    let bad_env = TestEnv::with_config("invalid = [toml").expect("create bad config env");
    let mut c1 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    bad_env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .arg("check")
        .output()
        .expect("run check with invalid config");
    assert_eq!(o1.status.code(), Some(2));
    assert!(o1.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&o1.stderr).contains("runleash:"),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );

    // 2. Conflicting --config and --no-global-config -> exit 2, empty stdout.
    let mut c2 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .args(["--config", "/tmp/x.toml", "--no-global-config", "check"])
        .output()
        .expect("run check with conflicting config flags");
    assert_eq!(o2.status.code(), Some(2));
    assert!(o2.stdout.is_empty());

    // 3. Env ceiling violation (default min_disk_floor is 5GiB) -> exit 2, empty stdout.
    let mut c3 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .env("RUNLEASH_DISK_FLOOR", "1GiB")
        .arg("check")
        .output()
        .expect("run check with env disk_floor violation");
    assert_eq!(o3.status.code(), Some(2));
    assert!(o3.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&o3.stderr).contains("run.disk_floor"),
        "stderr: {}",
        String::from_utf8_lossy(&o3.stderr)
    );

    // 4. Invalid --for value -> exit 2, empty stdout.
    let mut c4 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c4);
    let o4 = c4
        .current_dir(workdir.path())
        .args(["check", "--for", "invalid"])
        .output()
        .expect("run check with invalid --for");
    assert_eq!(o4.status.code(), Some(2));
    assert!(o4.stdout.is_empty());

    // 5. Total home lookup failure -> exit 125, empty stdout, names both env vars.
    let mut c5 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c5);
    let o5 = c5
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("RUNLEASH_TEST_HOME_MODE", "fail")
        .arg("check")
        .output()
        .expect("run check with total home failure");
    assert_eq!(o5.status.code(), Some(125));
    assert!(o5.stdout.is_empty());
    let stderr5 = String::from_utf8_lossy(&o5.stderr);
    assert!(stderr5.contains("RUNLEASH_STATE_DIR"), "stderr: {stderr5}");
    assert!(stderr5.contains("RUNLEASH_CONFIG"), "stderr: {stderr5}");

    // 6. $HOME fallback -> exit 0 or 1 matching verdict, schema-valid JSON, degraded warning.
    let fake_home = TempDir::new().expect("create fake home");
    let mut c6 = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c6);
    let o6 = c6
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_STATE_DIR")
        .env_remove("RUNLEASH_CONFIG")
        .env("HOME", fake_home.path())
        .env("RUNLEASH_TEST_HOME_MODE", "env_only")
        .env("RUNLEASH_DISK_FLOOR", "5GiB")
        .args(["check", "--json"])
        .output()
        .expect("run check with env_only home fallback");
    let stderr6 = String::from_utf8_lossy(&o6.stderr);
    assert!(
        matches!(o6.status.code(), Some(0 | 1)),
        "unexpected exit code {:?}, stderr: {stderr6}",
        o6.status.code()
    );
    let d6: Value = serde_json::from_slice(&o6.stdout).expect("parse degraded home check JSON");
    validate_check_schema(&d6).expect("check JSON schema validation");
    match d6["verdict"].as_str().expect("verdict string") {
        "GO" => assert_eq!(o6.status.code(), Some(0), "doc: {d6}"),
        "HOLD" => assert_eq!(o6.status.code(), Some(1), "doc: {d6}"),
        other => panic!("unexpected verdict: {other}"),
    }
    let degraded = d6["degraded"].as_array().expect("degraded array");
    assert!(
        degraded.iter().any(|v| v == "home_from_env"),
        "expected `home_from_env` in degraded, got {degraded:?}"
    );
    assert!(stderr6.contains("runleash: warning:"), "stderr: {stderr6}");
    assert!(stderr6.contains("RUNLEASH_STATE_DIR"), "stderr: {stderr6}");

    // 7. Stdout write failure -> exit 125 (Linux `/dev/full`).
    if let Ok(dev_full) = fs::OpenOptions::new().write(true).open("/dev/full") {
        let mut c7 = Command::new(env!("CARGO_BIN_EXE_runleash"));
        env.apply_to_command(&mut c7);
        let o7 = c7
            .current_dir(workdir.path())
            .stdout(std::process::Stdio::from(dev_full))
            .arg("check")
            .output()
            .expect("run check with /dev/full stdout");
        assert_eq!(
            o7.status.code(),
            Some(125),
            "expected exit 125 on stdout write failure, stderr: {}",
            String::from_utf8_lossy(&o7.stderr)
        );
    }
}
