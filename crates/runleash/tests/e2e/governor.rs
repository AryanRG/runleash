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
fn run_and_status_succeed_with_isolated_env() {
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
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());

    let mut status_cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut status_cmd);
    let status_out = status_cmd
        .args(["status", "--json"])
        .output()
        .expect("run status");
    assert_eq!(
        status_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let doc: Value = serde_json::from_slice(&status_out.stdout).expect("parse status json");
    validate_status_schema(&doc);
    assert_eq!(doc["recent"].as_array().map(Vec::len), Some(1));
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

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    pred()
}

/// Child helper for Milestone 6 multi-process e2e tests.
/// Invoked via `current_exe() --exact governor::child_helper_m6_worker --nocapture`.
#[test]
fn child_helper_m6_worker() {
    use runleash_governor::queue::{QueueRequest, acquire_slot_simple};
    use runleash_governor::state::{RunRecord, StateLayout, write_initial_phase};
    use runleash_sys::unix::flock::FileLock;
    use std::path::PathBuf;

    let Some(role) = std::env::var_os("RUNLEASH_E2E_M6_ROLE") else {
        return;
    };
    let state_dir = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_STATE").unwrap());
    let ready_file = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_READY").unwrap());
    let release_file = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_RELEASE").unwrap());

    if role == "hold_slot" {
        let max_slots: usize = std::env::var("RUNLEASH_E2E_M6_SLOTS")
            .unwrap()
            .parse()
            .unwrap();
        let cwd = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_CWD").unwrap());
        let mut req = QueueRequest::new(
            state_dir,
            max_slots,
            Duration::from_secs(30),
            "e2e-holder".to_owned(),
            "e2e-holder".to_owned(),
            cwd,
        );
        req.poll_interval = Duration::from_millis(20);
        req.poll_jitter_max = Duration::from_millis(5);
        let _lease = acquire_slot_simple(&req).expect("child should acquire slot");
        fs::write(&ready_file, "ready\n").unwrap();
        let _ = wait_until(Duration::from_secs(30), || release_file.exists());
    } else if role == "wait_in_queue" {
        let max_slots: usize = std::env::var("RUNLEASH_E2E_M6_SLOTS")
            .unwrap()
            .parse()
            .unwrap();
        let cwd = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_CWD").unwrap());
        let mut req = QueueRequest::new(
            state_dir,
            max_slots,
            Duration::from_secs(30),
            "e2e-waiter".to_owned(),
            "e2e-waiter".to_owned(),
            cwd,
        );
        req.poll_interval = Duration::from_millis(20);
        req.poll_jitter_max = Duration::from_millis(5);
        let _lease = acquire_slot_simple(&req).expect("waiter should acquire slot after release");
        fs::write(&ready_file, "acquired\n").unwrap();
    } else if role == "hold_run_lock" {
        let run_id = std::env::var("RUNLEASH_E2E_M6_RUN_ID").unwrap();
        let cwd = PathBuf::from(std::env::var_os("RUNLEASH_E2E_M6_CWD").unwrap());
        let layout = StateLayout::new(state_dir);
        layout.ensure_private_dirs().unwrap();
        let run_dir = layout.try_run_dir(&run_id).expect("valid e2e run_id");
        fs::create_dir_all(&run_dir).unwrap();
        let _run_lock = FileLock::try_lock_exclusive(&run_dir.join("run.lock"))
            .unwrap()
            .expect("lock run.lock");
        write_initial_phase(&run_dir).unwrap();
        layout
            .write_run_record(
                &run_dir,
                &RunRecord::new(run_id, "test".to_owned(), &cwd, Some(0)),
            )
            .unwrap();
        fs::write(&ready_file, "ready\n").unwrap();
        let _ = wait_until(Duration::from_secs(30), || release_file.exists());
    }
}

#[test]
fn check_json_observes_real_held_slots_and_queued_waiters_from_other_processes() {
    use runleash_core::traits::SlotProbe;
    use runleash_governor::live_runs::StateLiveRuns;

    let env = TestEnv::with_config(
        r#"
[slots]
count = 1

[policy]
min_disk_floor = "1MiB"

[run]
disk_floor = "1MiB"
"#,
    )
    .expect("create isolated test env");
    let workdir = TempDir::new().expect("create workdir");
    let sync_dir = TempDir::new().expect("create sync dir");
    let holder_ready = sync_dir.path().join("holder.ready");
    let holder_release = sync_dir.path().join("holder.release");
    let waiter_ready = sync_dir.path().join("waiter.ready");
    let waiter_release = sync_dir.path().join("waiter.release");

    let exe = std::env::current_exe().expect("current test exe");

    // 1. Spawn child process holding slot 0.
    let mut holder = Command::new(&exe)
        .args(["--exact", "governor::child_helper_m6_worker", "--nocapture"])
        .env("RUNLEASH_E2E_M6_ROLE", "hold_slot")
        .env("RUNLEASH_E2E_M6_STATE", env.state_dir())
        .env("RUNLEASH_E2E_M6_SLOTS", "1")
        .env("RUNLEASH_E2E_M6_CWD", workdir.path())
        .env("RUNLEASH_E2E_M6_READY", &holder_ready)
        .env("RUNLEASH_E2E_M6_RELEASE", &holder_release)
        .spawn()
        .expect("spawn slot holder child");

    assert!(
        wait_until(Duration::from_secs(5), || holder_ready.exists()),
        "slot holder child did not signal ready"
    );

    // 2. Spawn second child process waiting in the FIFO queue behind slot 0.
    let mut waiter = Command::new(&exe)
        .args(["--exact", "governor::child_helper_m6_worker", "--nocapture"])
        .env("RUNLEASH_E2E_M6_ROLE", "wait_in_queue")
        .env("RUNLEASH_E2E_M6_STATE", env.state_dir())
        .env("RUNLEASH_E2E_M6_SLOTS", "1")
        .env("RUNLEASH_E2E_M6_CWD", workdir.path())
        .env("RUNLEASH_E2E_M6_READY", &waiter_ready)
        .env("RUNLEASH_E2E_M6_RELEASE", &waiter_release)
        .spawn()
        .expect("spawn queued waiter child");

    let live_probe = StateLiveRuns::new(env.state_dir().to_path_buf());
    assert!(
        wait_until(Duration::from_secs(5), || {
            live_probe
                .slot_counts(1)
                .is_ok_and(|c| c.active == 1 && c.waiting == 1)
        }),
        "queued waiter did not register its locked ticket"
    );

    // 3. `runleash check --json` observes active=1, total=1, waiting=1.
    let mut c_agent = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c_agent);
    let out_agent = c_agent
        .current_dir(workdir.path())
        .args(["check", "--json"])
        .output()
        .expect("run check --json");
    let doc_agent: Value = serde_json::from_slice(&out_agent.stdout).expect("parse check JSON");
    validate_check_schema(&doc_agent).expect("schema valid");
    assert_eq!(doc_agent["readings"]["slots"]["active"], 1);
    assert_eq!(doc_agent["readings"]["slots"]["total"], 1);
    assert_eq!(doc_agent["readings"]["slots"]["waiting"], 1);

    // 4. `runleash check --for run --json` returns HOLD (exit 1) with NO_FREE_SLOT.
    let mut c_run = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c_run);
    let out_run = c_run
        .current_dir(workdir.path())
        .args(["check", "--for", "run", "--json"])
        .output()
        .expect("run check --for run --json");
    assert_eq!(out_run.status.code(), Some(1));
    let doc_run: Value = serde_json::from_slice(&out_run.stdout).expect("parse check run JSON");
    validate_check_schema(&doc_run).expect("schema valid");
    assert_eq!(doc_run["verdict"], "HOLD");
    assert_eq!(doc_run["readings"]["slots"]["active"], 1);
    assert_eq!(doc_run["readings"]["slots"]["waiting"], 1);
    assert!(
        doc_run["reasons"]
            .as_array()
            .expect("reasons array")
            .iter()
            .any(|r| r["code"] == "NO_FREE_SLOT"),
        "expected NO_FREE_SLOT in {:?}",
        doc_run["reasons"]
    );

    // 5. Human output reports slots=1/1 and waiting=1.
    let mut c_human = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c_human);
    let out_human = c_human
        .current_dir(workdir.path())
        .arg("check")
        .output()
        .expect("run human check");
    let human_stdout = String::from_utf8(out_human.stdout).expect("utf8 stdout");
    assert!(
        human_stdout.contains("slots=1/1"),
        "expected slots=1/1 in:\n{human_stdout}"
    );
    assert!(
        human_stdout.contains("waiting=1"),
        "expected waiting=1 in:\n{human_stdout}"
    );

    // 6. SIGKILL the queued waiter -> unlocked dead ticket is NOT counted as waiting.
    waiter.kill().expect("SIGKILL queued waiter");
    let _ = waiter.wait().expect("reap queued waiter");

    let mut c_after_kill = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c_after_kill);
    let out_after_kill = c_after_kill
        .current_dir(workdir.path())
        .args(["check", "--json"])
        .output()
        .expect("run check after waiter SIGKILL");
    let doc_after_kill: Value = serde_json::from_slice(&out_after_kill.stdout).expect("parse JSON");
    assert_eq!(doc_after_kill["readings"]["slots"]["active"], 1);
    assert_eq!(doc_after_kill["readings"]["slots"]["waiting"], 0);

    // 7. Release slot holder -> active drops to 0.
    fs::write(&holder_release, "go\n").unwrap();
    let holder_status = holder.wait().expect("wait holder");
    assert!(holder_status.success());

    let mut c_idle = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut c_idle);
    let out_idle = c_idle
        .current_dir(workdir.path())
        .args(["check", "--json"])
        .output()
        .expect("run check after release");
    let doc_idle: Value = serde_json::from_slice(&out_idle.stdout).expect("parse JSON");
    assert_eq!(doc_idle["readings"]["slots"]["active"], 0);
    assert_eq!(doc_idle["readings"]["slots"]["waiting"], 0);
}

#[test]
fn live_runs_reports_locked_child_run_and_ignores_stale_unlocked_record_e2e() {
    use runleash_core::traits::LiveRuns;
    use runleash_governor::live_runs::StateLiveRuns;
    use runleash_governor::state::{RunRecord, StateLayout, write_initial_phase};

    let env = TestEnv::new().expect("create isolated test env");
    let layout = StateLayout::new(env.state_dir().to_path_buf());
    layout.ensure_private_dirs().unwrap();

    let active_cwd = TempDir::new().expect("active cwd");
    let stale_cwd = TempDir::new().expect("stale cwd");
    let sync_dir = TempDir::new().expect("sync dir");
    let ready_file = sync_dir.path().join("run.ready");
    let release_file = sync_dir.path().join("run.release");

    // Write a stale unlocked run record (no process holds run.lock).
    let stale_dir = layout.try_run_dir("stale-run-001").expect("valid run_id");
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("run.lock"), b"").unwrap();
    write_initial_phase(&stale_dir).unwrap();
    layout
        .write_run_record(
            &stale_dir,
            &RunRecord::new(
                "stale-run-001".to_owned(),
                "stale".to_owned(),
                stale_cwd.path(),
                Some(0),
            ),
        )
        .unwrap();

    // Spawn a real child process holding runs/active-run-002/run.lock.
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = Command::new(&exe)
        .args(["--exact", "governor::child_helper_m6_worker", "--nocapture"])
        .env("RUNLEASH_E2E_M6_ROLE", "hold_run_lock")
        .env("RUNLEASH_E2E_M6_STATE", env.state_dir())
        .env("RUNLEASH_E2E_M6_RUN_ID", "active-run-002")
        .env("RUNLEASH_E2E_M6_CWD", active_cwd.path())
        .env("RUNLEASH_E2E_M6_READY", &ready_file)
        .env("RUNLEASH_E2E_M6_RELEASE", &release_file)
        .spawn()
        .expect("spawn active run child");

    assert!(
        wait_until(Duration::from_secs(5), || ready_file.exists()),
        "active run child did not signal ready"
    );

    let live = StateLiveRuns::new(env.state_dir().to_path_buf());
    let dirs = live
        .working_directories()
        .expect("read working_directories");
    assert_eq!(dirs, vec![active_cwd.path().to_path_buf()]);
    assert!(live.is_run_alive("active-run-002").unwrap());
    assert!(!live.is_run_alive("stale-run-001").unwrap());

    // SIGKILL the child process -> OS releases run.lock -> no longer reported as live.
    child.kill().expect("SIGKILL active run child");
    let _ = child.wait().expect("reap active run child");

    assert!(live.working_directories().unwrap().is_empty());
    assert!(!live.is_run_alive("active-run-002").unwrap());
}

// ============================================================================
// Milestone 7: Supervisor, guardian, limits, reap, relay, tmpdir, receipt E2E
// ============================================================================

#[allow(clippy::expect_used)]
fn validate_run_receipt_schema(doc: &Value) {
    let schema_json: Value = serde_json::from_str(include_str!("../../../../schemas/run.v1.json"))
        .expect("parse schemas/run.v1.json");
    let validator = jsonschema::validator_for(&schema_json).expect("compile run.v1.json");
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(
        errors.is_empty(),
        "run receipt failed schema validation: {errors:?}\ndoc: {doc}"
    );
}

fn fixture_bin() -> &'static str {
    env!("CARGO_BIN_EXE_leash-fixture")
}

fn runleash_bin() -> &'static str {
    env!("CARGO_BIN_EXE_runleash")
}

#[allow(clippy::expect_used)]
fn send_signal_to_pid(sig: &str, pid: i32) {
    let status = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$1\" \"$2\"", "_", sig, &pid.to_string()])
        .status()
        .expect("invoke kill");
    assert!(status.success(), "kill -{sig} {pid} failed: {status:?}");
}

#[allow(clippy::expect_used)]
fn send_signal_to_pgid(sig: &str, pgid: i32) {
    let neg = format!("-{pgid}");
    let status = Command::new("/bin/sh")
        .args(["-c", "kill -s \"$1\" -- \"$2\"", "_", sig, &neg])
        .status()
        .expect("invoke kill -pgid");
    assert!(status.success(), "kill -{sig} {neg} failed: {status:?}");
}

fn pid_is_live_non_zombie(pid: i32) -> bool {
    use runleash_core::traits::ProcessTable;
    #[cfg(target_os = "linux")]
    let table = runleash_sys::linux::process::LinuxProcessTable;
    #[cfg(target_os = "macos")]
    let table = runleash_sys::macos::process::MacOsProcessTable;

    match table.lookup(pid) {
        Ok(info) => !info.zombie,
        Err(_) => false,
    }
}

#[allow(clippy::expect_used)]
fn wait_for_ready_file(
    path: &std::path::Path,
    timeout: Duration,
) -> (i32, i32, String, std::path::PathBuf) {
    assert!(
        wait_until(timeout, || {
            fs::read_to_string(path)
                .ok()
                .is_some_and(|s| s.contains('\n'))
        }),
        "timed out waiting for supervisor ready file `{}`",
        path.display()
    );
    let text = fs::read_to_string(path).expect("read ready file");
    let mut parts = text.trim().splitn(4, ' ');
    let sup_pid: i32 = parts
        .next()
        .expect("sup pid")
        .parse()
        .expect("parse sup pid");
    let leader_pid: i32 = parts
        .next()
        .expect("leader pid")
        .parse()
        .expect("parse leader pid");
    let run_id = parts.next().expect("run_id").to_owned();
    let tmp_dir = std::path::PathBuf::from(parts.next().expect("tmp_dir"));
    (sup_pid, leader_pid, run_id, tmp_dir)
}

#[allow(clippy::expect_used)]
fn wait_for_pid_file(path: &std::path::Path, timeout: Duration) -> i32 {
    assert!(
        wait_until(timeout, || {
            fs::read_to_string(path)
                .ok()
                .is_some_and(|s| s.contains('\n'))
        }),
        "timed out waiting for pid file `{}`",
        path.display()
    );
    fs::read_to_string(path)
        .expect("read pid file")
        .trim()
        .parse()
        .expect("parse pid")
}

fn m7_base_config(extra: &str) -> String {
    format!(
        r#"
[slots]
count = 2

[run]
disk_floor = "0"
[run.grace]
interrupt = "300ms"
terminate = "300ms"
kill = "2s"

[policy]
min_disk_floor = "0"
{extra}
"#
    )
}

fn active_slot_count(state_dir: &std::path::Path, total: usize) -> usize {
    use runleash_core::traits::SlotProbe;
    let reader = runleash_governor::live_runs::SlotReader::new(state_dir.to_path_buf());
    reader.slot_counts(total).map(|c| c.active).unwrap_or(0)
}

/// Helper invoked by `m7_harness_pgid_kill_of_supervisor_triggers_guardian_cleanup` to run
/// `runleash run` in its own session/process group so the test can send `SIGKILL` to `-pgid`.
#[test]
fn child_helper_m7_pgid_harness() {
    let Some(mode) = std::env::var_os("RUNLEASH_E2E_M7_PGID_HELPER") else {
        return;
    };
    if mode != "1" {
        return;
    }
    let pgid = runleash_sys::unix::spawn::setsid().expect("setsid for harness");
    let pgid_file = std::env::var_os("RUNLEASH_E2E_M7_PGID_FILE").expect("pgid file");
    let state_dir = std::env::var_os("RUNLEASH_STATE_DIR").expect("state dir");
    let cfg_path = std::env::var_os("RUNLEASH_CONFIG").expect("config");
    let ready_file = std::env::var_os("RUNLEASH_TEST_SUPERVISOR_READY_FILE").expect("ready file");
    let hold_pid_file = std::env::var_os("LEASH_FIXTURE_HOLD_PID_FILE").expect("hold pid file");
    fs::write(pgid_file, format!("{pgid}\n")).expect("write pgid");

    let _ = Command::new(runleash_bin())
        .env("RUNLEASH_STATE_DIR", state_dir)
        .env("RUNLEASH_CONFIG", cfg_path)
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", ready_file)
        .env("LEASH_FIXTURE_HOLD_PID_FILE", hold_pid_file)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--disk-floor",
            "0",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .status();
}

#[test]
fn m7_r1_eight_concurrent_runs_respect_two_slot_limit() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let sync_dir = TempDir::new().expect("sync dir");
    let events_file = sync_dir.path().join("events.log");

    let mut handles = Vec::new();
    for idx in 0..8usize {
        let state_dir = env.state_dir().to_path_buf();
        let cfg = env.config_env_value();
        let fake_home = env.fake_home_dir().to_path_buf();
        let wd = workdir.path().to_path_buf();
        let ev = events_file.clone();
        handles.push(std::thread::spawn(move || {
            let script = format!(
                "echo \"S {idx}\" >> '{}'; '{}' sleep --ms 180; echo \"E {idx}\" >> '{}'",
                ev.display(),
                fixture_bin(),
                ev.display()
            );
            let out = Command::new(runleash_bin())
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", &fake_home)
                .env("RUNLEASH_STATE_DIR", &state_dir)
                .env("RUNLEASH_CONFIG", &cfg)
                .current_dir(&wd)
                .args(["run", "--json", "--shell", "--", &script])
                .output()
                .expect("run concurrent worker");
            (idx, out)
        }));
    }

    for h in handles {
        let (idx, out) = h.join().expect("join");
        assert_eq!(
            out.status.code(),
            Some(0),
            "worker {idx} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
        validate_run_receipt_schema(&doc);
        assert_eq!(doc["outcome"], "success");
    }

    // Reconstruct overlap from ordered S/E lines; must never exceed 2 slots (R1).
    let log = fs::read_to_string(&events_file).expect("read events");
    let mut active = 0usize;
    let mut max_active = 0usize;
    let mut started = 0usize;
    let mut ended = 0usize;
    for line in log.lines() {
        if line.starts_with("S ") {
            active += 1;
            started += 1;
            max_active = max_active.max(active);
        } else if line.starts_with("E ") {
            active = active.saturating_sub(1);
            ended += 1;
        }
    }
    assert_eq!(started, 8);
    assert_eq!(ended, 8);
    assert!(
        max_active <= 2,
        "R1 violated: observed {max_active} concurrent workloads with 2 slots"
    );
    assert_eq!(active_slot_count(env.state_dir(), 2), 0);
}

#[test]
fn m7_r6_memory_spike_400mib_under_200mib_cap_exits_121() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let pid_file = workdir.path().join("leader.pid");

    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .env("LEASH_FIXTURE_HOLD_PID_FILE", &pid_file)
        .args([
            "run",
            "--memory",
            "200MiB",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "400",
        ])
        .output()
        .expect("run memory spike");

    assert_eq!(
        out.status.code(),
        Some(121),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MEMORY_CAP"), "stderr: {stderr}");
    assert!(
        stderr.contains("resource limit, not a test failure"),
        "expected agent-helpful message, stderr: {stderr}"
    );

    // Verify stored receipt matches schema and has no survivors.
    let runs_dir = env.state_dir().join("runs");
    let receipt_path = fs::read_dir(&runs_dir)
        .expect("read runs")
        .filter_map(Result::ok)
        .map(|e| e.path().join("receipt.json"))
        .find(|p| p.exists())
        .expect("receipt.json");
    let doc: Value = serde_json::from_slice(&fs::read(&receipt_path).expect("read receipt"))
        .expect("parse receipt");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "limit");
    assert_eq!(doc["reason"], "MEMORY_CAP");
    assert_eq!(doc["exit_code"], 121);
    assert!(doc["reap"]["survivors"].as_array().unwrap().is_empty());

    if let Ok(pid_txt) = fs::read_to_string(&pid_file) {
        if let Ok(pid) = pid_txt.trim().parse::<i32>() {
            assert!(!pid_is_live_non_zombie(pid), "leader pid {pid} survived");
        }
    }
}

#[test]
fn m7_memory_spread_across_4_children_each_below_cap_exits_121() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 4 children x 70 MiB = 280 MiB total (> 200 MiB cap), each individually < 200 MiB.
    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_CHILDREN", "4")
        .env("LEASH_FIXTURE_CHILD_ALLOC_MIB", "70")
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--memory",
            "200MiB",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run 4 children memory spread");

    assert_eq!(
        out.status.code(),
        Some(121),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "limit");
    assert_eq!(doc["reason"], "MEMORY_CAP");
    assert!(doc["reap"]["survivors"].as_array().unwrap().is_empty());
}

#[test]
fn m7_45_percent_cap_1_8s_peak_accuracy_and_fast_sampling_on_rapid_growth() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Allocate 90 MiB (45% of 200 MiB cap), hold 1.8s, exit 0 -> peak within 10% of ~90 MiB.
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_EXIT_AFTER_MS", "1800")
        .args([
            "run",
            "--memory",
            "200MiB",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "90",
        ])
        .output()
        .expect("run 45% peak accuracy");
    assert_eq!(
        o1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o1.stderr)
    );
    let d1: Value = serde_json::from_slice(&o1.stdout).expect("parse json");
    validate_run_receipt_schema(&d1);
    let peak = d1["memory"]["peak_enforced_bytes"]
        .as_u64()
        .expect("non-null peak");
    let mib = 1024 * 1024u64;
    // Allow small binary/runtime overhead (~2-8 MiB) while ensuring within 10% of actual footprint.
    assert!(
        peak >= 81 * mib && peak <= 115 * mib,
        "expected peak near 90 MiB (81..=115 MiB), got {} MiB (doc={d1})",
        peak / mib
    );
    assert!(d1["memory"]["samples"].as_u64().unwrap() >= 5);

    // 2. Rapid growth: hold 40 MiB (20%) past 1s, then jump +70 MiB -> 110 MiB (55%) in 0.5s,
    //    then +120 MiB -> 230 MiB (> 200 MiB cap). Fast sampling starts before cap is reached.
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_RAMP_PLAN", "0:1100,70:500,120:2000")
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--memory",
            "200MiB",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "40",
        ])
        .output()
        .expect("run rapid growth");
    assert_eq!(
        o2.status.code(),
        Some(121),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o2.stdout),
        String::from_utf8_lossy(&o2.stderr)
    );
    let d2: Value = serde_json::from_slice(&o2.stdout).expect("parse json");
    validate_run_receipt_schema(&d2);
    assert_eq!(d2["outcome"], "limit");
    assert_eq!(d2["reason"], "MEMORY_CAP");
    // Initial 1s gives ~10 samples + rapid-growth fast samples before cap.
    assert!(d2["memory"]["samples"].as_u64().unwrap() >= 10);
}

#[test]
fn m7_ignores_sigint_and_sigterm_escalates_to_sigkill() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_IGNORE_INT_TERM", "1")
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--timeout",
            "400ms",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run sigint/sigterm ignorer");

    assert_eq!(
        out.status.code(),
        Some(124),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "limit");
    assert_eq!(doc["reason"], "TIMEOUT");
    let signals: Vec<&str> = doc["reap"]["signals"]
        .as_array()
        .expect("signals")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        signals,
        vec!["SIGINT", "SIGTERM", "SIGCONT", "SIGKILL"],
        "expected full escalation sequence, got {signals:?}"
    );
    assert!(doc["reap"]["survivors"].as_array().unwrap().is_empty());
}

#[test]
fn m7_leader_exits_0_with_lingering_child_records_lingering_and_reaps_child() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let child_pid_file = workdir.path().join("lingering.pid");

    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_LINGER_MS", "20000")
        .env("LEASH_FIXTURE_CHILD_PID_FILE", &child_pid_file)
        .args([
            "run",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run lingering child");

    assert_eq!(
        out.status.code(),
        Some(0),
        "workload exit 0 must be preserved, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "success");
    assert!(doc["reason"].is_null());

    let child_pid = wait_for_pid_file(&child_pid_file, Duration::from_secs(2));
    assert!(
        !pid_is_live_non_zombie(child_pid),
        "lingering child {child_pid} must be reaped"
    );
    let lingering = doc["reap"]["lingering"].as_array().expect("lingering");
    assert!(
        lingering
            .iter()
            .any(|p| p["pid"].as_i64() == Some(i64::from(child_pid))),
        "expected child pid {child_pid} in lingering: {lingering:?}"
    );
}

#[test]
fn m7_child_calling_setsid_after_sample_is_reaped() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let child_pid_file = workdir.path().join("setsid-child.pid");

    // Child stays in leader's session for 350ms (sampled multiple times at 100ms), then
    // calls setsid(), and run times out at 900ms.
    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let out = cmd
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_DELAY_CHILD_SETSID_MS", "350")
        .env("LEASH_FIXTURE_CHILD_PID_FILE", &child_pid_file)
        .args([
            "run",
            "--timeout",
            "900ms",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run delayed setsid child");

    assert_eq!(out.status.code(), Some(124));
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    validate_run_receipt_schema(&doc);
    let child_pid = wait_for_pid_file(&child_pid_file, Duration::from_secs(2));
    assert!(
        !pid_is_live_non_zombie(child_pid),
        "setsid child {child_pid} escaped reap!"
    );
}

#[test]
fn m7_r4_r5_supervisor_sigkilled_guardian_reaps_workload_removes_tmp_writes_receipt_and_frees_slot()
{
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let ready_file = workdir.path().join("sup.ready");
    let receipt_copy = workdir.path().join("should-not-exist-copy.json");

    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let mut child = cmd
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_file)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args(["run", "--receipt"])
        .arg(&receipt_copy)
        .args(["--", fixture_bin(), "process", "--alloc-mib", "0"])
        .spawn()
        .expect("spawn runleash");

    let (sup_pid, leader_pid, run_id, tmp_dir) =
        wait_for_ready_file(&ready_file, Duration::from_secs(5));
    assert!(tmp_dir.exists(), "tmp_dir should exist while running");
    assert!(pid_is_live_non_zombie(leader_pid));

    // SIGKILL supervisor!
    send_signal_to_pid("KILL", sup_pid);
    let _ = child.wait().expect("reap killed supervisor");

    // Guardian must reap workload, remove tmp_dir, write supervisor_lost receipt, free slot within 12s.
    assert!(
        wait_until(Duration::from_secs(12), || !pid_is_live_non_zombie(
            leader_pid
        )),
        "workload {leader_pid} still alive after supervisor SIGKILL"
    );
    let receipt_path = env
        .state_dir()
        .join("runs")
        .join(&run_id)
        .join("receipt.json");
    assert!(
        wait_until(Duration::from_secs(12), || receipt_path.exists()),
        "guardian did not write receipt at `{}`",
        receipt_path.display()
    );
    assert!(
        wait_until(Duration::from_secs(5), || active_slot_count(
            env.state_dir(),
            2
        ) == 0),
        "slot was not released after guardian cleanup"
    );
    assert!(
        !tmp_dir.exists(),
        "R7 violated: tmp_dir `{}` still exists after supervisor SIGKILL",
        tmp_dir.display()
    );
    // Section 3.3.9 & 4.6: `--receipt` copy is written ONLY by supervisor, NEVER guardian!
    assert!(
        !receipt_copy.exists(),
        "guardian must not write `--receipt` copy"
    );

    let doc: Value = serde_json::from_slice(&fs::read(&receipt_path).expect("read receipt"))
        .expect("parse receipt");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "supervisor_lost");
    assert_eq!(doc["reason"], "SUPERVISOR_LOST");
    assert!(doc["exit_code"].is_null());
    assert!(doc["workload"].is_null());
    assert_eq!(doc["reap"]["tmp_removed"], true);
}

#[test]
fn m7_harness_pgid_kill_of_supervisor_triggers_guardian_cleanup() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let pgid_file = workdir.path().join("harness.pgid");
    let ready_file = workdir.path().join("sup.ready");
    let hold_pid_file = workdir.path().join("workload.pid");

    let exe = std::env::current_exe().expect("current test exe");
    let mut harness = Command::new(&exe)
        .args([
            "--exact",
            "governor::child_helper_m7_pgid_harness",
            "--nocapture",
        ])
        .env("RUNLEASH_E2E_M7_PGID_HELPER", "1")
        .env("RUNLEASH_E2E_M7_PGID_FILE", &pgid_file)
        .env("RUNLEASH_STATE_DIR", env.state_dir())
        .env("RUNLEASH_CONFIG", env.config_env_value())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_file)
        .env("LEASH_FIXTURE_HOLD_PID_FILE", &hold_pid_file)
        .spawn()
        .expect("spawn harness");

    let pgid = wait_for_pid_file(&pgid_file, Duration::from_secs(5));
    let (_sup_pid, leader_pid, run_id, tmp_dir) =
        wait_for_ready_file(&ready_file, Duration::from_secs(5));

    // Harness-style kill of the supervisor's whole process group!
    send_signal_to_pgid("KILL", pgid);
    let _ = harness.wait();

    assert!(
        wait_until(Duration::from_secs(12), || !pid_is_live_non_zombie(
            leader_pid
        )),
        "workload {leader_pid} survived harness PGID kill"
    );
    let receipt_path = env
        .state_dir()
        .join("runs")
        .join(&run_id)
        .join("receipt.json");
    assert!(
        wait_until(Duration::from_secs(12), || receipt_path.exists()),
        "guardian did not write supervisor_lost receipt after PGID kill"
    );
    assert!(!tmp_dir.exists());
    assert!(wait_until(Duration::from_secs(5), || active_slot_count(
        env.state_dir(),
        2
    ) == 0));

    let doc: Value = serde_json::from_slice(&fs::read(&receipt_path).expect("read receipt"))
        .expect("parse receipt");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "supervisor_lost");
}

#[test]
fn m7_caller_double_sigterm_exits_143_fast_and_signal_while_queued_never_starts() {
    // 1. Long grace (10s interrupt + 10s terminate) + double SIGTERM -> exits 143 quickly!
    let long_grace_cfg = r#"
[slots]
count = 1
[run]
disk_floor = "0"
[run.grace]
interrupt = "10s"
terminate = "10s"
kill = "2s"
[policy]
min_disk_floor = "0"
"#;
    let env = TestEnv::with_config(long_grace_cfg).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let ready_file = workdir.path().join("sup.ready");

    let mut cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut cmd);
    let child = cmd
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_file)
        .env("LEASH_FIXTURE_IGNORE_INT_TERM", "1")
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args([
            "run",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .spawn()
        .expect("spawn runleash");

    let (sup_pid, _leader_pid, _run_id, _tmp_dir) =
        wait_for_ready_file(&ready_file, Duration::from_secs(5));

    let t0 = Instant::now();
    send_signal_to_pid("TERM", sup_pid);
    std::thread::sleep(Duration::from_millis(120));
    send_signal_to_pid("TERM", sup_pid);

    let out = child.wait_with_output().expect("wait cancelled supervisor");
    let elapsed = t0.elapsed();
    assert_eq!(
        out.status.code(),
        Some(143),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "double SIGTERM should skip 10s grace and finish fast, took {elapsed:?}"
    );
    let doc: Value = serde_json::from_slice(&out.stdout).expect("parse json");
    validate_run_receipt_schema(&doc);
    assert_eq!(doc["outcome"], "cancelled");
    assert_eq!(doc["reason"], "CANCELLED");

    // 2. Signal while queued -> workload NEVER starts!
    let blocker_ready = workdir.path().join("blocker.ready");
    let sentinel_file = workdir.path().join("must-not-be-created");
    let mut b_cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut b_cmd);
    let mut blocker = b_cmd
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &blocker_ready)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args(["run", "--", fixture_bin(), "process", "--alloc-mib", "0"])
        .spawn()
        .expect("spawn blocker");
    let (blocker_sup_pid, _, _, _) = wait_for_ready_file(&blocker_ready, Duration::from_secs(5));

    let mut q_cmd = Command::new(runleash_bin());
    env.apply_to_command(&mut q_cmd);
    let queued = q_cmd
        .current_dir(workdir.path())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args([
            "run",
            "--json",
            "--shell",
            "--",
            &format!("touch '{}'", sentinel_file.display()),
        ])
        .spawn()
        .expect("spawn queued waiter");
    let queued_pid = i32::try_from(queued.id()).unwrap();

    // Wait until a ticket file appears in queue/ confirming it is actively queued.
    let queue_dir = env.state_dir().join("queue");
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read_dir(&queue_dir).ok().is_some_and(|mut it| {
                it.any(|e| {
                    e.ok()
                        .and_then(|d| d.file_name().into_string().ok())
                        .is_some_and(|n| n.ends_with(".json"))
                })
            })
        }),
        "queued waiter did not create a ticket"
    );

    send_signal_to_pid("TERM", queued_pid);
    let q_out = queued.wait_with_output().expect("wait queued");
    assert_eq!(q_out.status.code(), Some(143));
    let q_doc: Value = serde_json::from_slice(&q_out.stdout).expect("parse queued json");
    validate_run_receipt_schema(&q_doc);
    assert_eq!(q_doc["outcome"], "not_started");
    assert_eq!(q_doc["reason"], "CANCELLED");
    assert!(
        !sentinel_file.exists(),
        "workload ran despite cancellation while queued!"
    );

    send_signal_to_pid("TERM", blocker_sup_pid);
    std::thread::sleep(Duration::from_millis(80));
    send_signal_to_pid("TERM", blocker_sup_pid);
    let _ = blocker.wait();
}

#[test]
fn m7_r7_tmpdir_60_byte_unix_socket_and_readonly_0555_0000_subdirs_removed() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. 60-byte Unix domain socket name inside TMPDIR succeeds.
    let sock_name = "s".repeat(55) + ".sock"; // 60 bytes exact
    assert_eq!(sock_name.len(), 60);
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_BIND_SOCKET_NAME", &sock_name)
        .args(["run", "--", fixture_bin(), "process", "--alloc-mib", "0"])
        .output()
        .expect("run socket bind");
    assert_eq!(
        o1.status.code(),
        Some(0),
        "60-byte socket bind failed: stderr={}",
        String::from_utf8_lossy(&o1.stderr)
    );
    assert!(String::from_utf8_lossy(&o1.stdout).contains("SOCKET_OK"));

    // 2. 0555 and 0000 subdirs inside TMPDIR are removed cleanly (R7).
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_CREATE_RO_SUBDIRS", "1")
        .args([
            "run",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run ro subdirs");
    assert_eq!(
        o2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o2.stderr)
    );
    let d2: Value = serde_json::from_slice(&o2.stdout).expect("parse json");
    validate_run_receipt_schema(&d2);
    assert_eq!(d2["reap"]["tmp_removed"], true);
    assert!(d2["warnings"].as_array().unwrap().is_empty());
}

#[test]
fn m7_fault_points_receipt_preservation_finished_phase_keep_tmp_and_replaced_tmpdir() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Supervisor killed AFTER writing receipt and BEFORE DONE -> original receipt kept!
    let ready1 = workdir.path().join("r1.ready");
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let _ = c1
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready1)
        .env("RUNLEASH_TEST_FAULT", "kill_after_receipt_before_done")
        .args(["run", "--", fixture_bin(), "exit", "0"])
        .status()
        .expect("run fault 1");
    let (_, _, run_id1, _) = wait_for_ready_file(&ready1, Duration::from_secs(5));
    assert!(wait_until(Duration::from_secs(5), || {
        env.state_dir()
            .join("runs")
            .join(&run_id1)
            .join("phase.finished")
            .exists()
    }));
    let rec1: Value = serde_json::from_slice(
        &fs::read(
            env.state_dir()
                .join("runs")
                .join(&run_id1)
                .join("receipt.json"),
        )
        .expect("read rec1"),
    )
    .expect("parse rec1");
    validate_run_receipt_schema(&rec1);
    assert_eq!(
        rec1["outcome"], "success",
        "original receipt must be preserved, not overwritten with supervisor_lost"
    );

    // 2. Supervisor killed AFTER phase.finished and BEFORE DONE with --keep-tmp ->
    //    guardian exits immediately without touching receipt or kept tmpdir!
    let ready2 = workdir.path().join("r2.ready");
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let _ = c2
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready2)
        .env("RUNLEASH_TEST_FAULT", "kill_after_finished_before_done")
        .args(["run", "--keep-tmp", "--", fixture_bin(), "exit", "0"])
        .status()
        .expect("run fault 2");
    let (_, _, run_id2, tmp2) = wait_for_ready_file(&ready2, Duration::from_secs(5));
    assert!(wait_until(Duration::from_secs(5), || active_slot_count(
        env.state_dir(),
        2
    ) == 0));
    assert!(tmp2.exists(), "kept tmpdir must still exist");
    let rec2: Value = serde_json::from_slice(
        &fs::read(
            env.state_dir()
                .join("runs")
                .join(&run_id2)
                .join("receipt.json"),
        )
        .expect("read rec2"),
    )
    .expect("parse rec2");
    assert_eq!(rec2["outcome"], "success");
    let _ = fs::remove_dir_all(&tmp2);

    // 3. Supervisor killed mid-run with --keep-tmp -> workload gone, tmpdir KEPT!
    let ready3 = workdir.path().join("r3.ready");
    let mut c3 = Command::new(runleash_bin());
    env.apply_to_command(&mut c3);
    let mut child3 = c3
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready3)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--keep-tmp",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .spawn()
        .expect("spawn keep-tmp run");
    let (sup3, leader3, run_id3, tmp3) = wait_for_ready_file(&ready3, Duration::from_secs(5));
    send_signal_to_pid("KILL", sup3);
    let _ = child3.wait();
    assert!(wait_until(Duration::from_secs(10), || {
        !pid_is_live_non_zombie(leader3)
    }));
    let rec3_path = env
        .state_dir()
        .join("runs")
        .join(&run_id3)
        .join("receipt.json");
    assert!(wait_until(Duration::from_secs(10), || rec3_path.exists()));
    assert!(
        tmp3.exists(),
        "--keep-tmp must be preserved on supervisor SIGKILL"
    );
    let rec3: Value =
        serde_json::from_slice(&fs::read(&rec3_path).expect("read rec3")).expect("parse rec3");
    validate_run_receipt_schema(&rec3);
    assert_eq!(rec3["outcome"], "supervisor_lost");
    assert_eq!(rec3["reap"]["tmp_removed"], false);
    assert!(rec3["reap"]["tmp_path"].is_string());
    let _ = fs::remove_dir_all(&tmp3);

    // 4. Temp directory replaced by another directory before guardian's cleanup ->
    //    replacement directory and its sentinel are untouched!
    let ready4 = workdir.path().join("r4.ready");
    let mut c4 = Command::new(runleash_bin());
    env.apply_to_command(&mut c4);
    let _ = c4
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready4)
        .env("RUNLEASH_TEST_FAULT", "replace_tmpdir_then_kill")
        .args(["run", "--", fixture_bin(), "exit", "0"])
        .status()
        .expect("run fault 4");
    let (_, _, run_id4, tmp4) = wait_for_ready_file(&ready4, Duration::from_secs(5));
    let rec4_path = env
        .state_dir()
        .join("runs")
        .join(&run_id4)
        .join("receipt.json");
    assert!(wait_until(Duration::from_secs(10), || rec4_path.exists()));
    assert!(
        tmp4.join("sentinel.txt").exists(),
        "guardian deleted a replaced temp directory!"
    );
    let rec4: Value =
        serde_json::from_slice(&fs::read(&rec4_path).expect("read rec4")).expect("parse rec4");
    validate_run_receipt_schema(&rec4);
    assert_eq!(rec4["reap"]["tmp_removed"], false);
    assert!(
        rec4["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "CLEANUP_FAILED"),
        "expected CLEANUP_FAILED warning: {rec4}"
    );
    let _ = fs::remove_dir_all(&tmp4);
}

#[test]
fn m7_guardian_sigstop_stall_sigstop_at_end_sigkill_lost_and_setup_failure() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Guardian setup failure -> exit 125, workload NEVER starts (R4).
    let sentinel = workdir.path().join("must-not-run");
    let mut c_fail = Command::new(runleash_bin());
    env.apply_to_command(&mut c_fail);
    let o_fail = c_fail
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_GUARDIAN_FAIL_SETUP", "1")
        .args([
            "run",
            "--json",
            "--shell",
            "--",
            &format!("touch '{}'", sentinel.display()),
        ])
        .output()
        .expect("run guardian setup failure");
    assert_eq!(o_fail.status.code(), Some(125));
    assert!(
        !sentinel.exists(),
        "R4 violated: workload started despite guardian failure"
    );
    let d_fail: Value = serde_json::from_slice(&o_fail.stdout).expect("parse json");
    validate_run_receipt_schema(&d_fail);
    assert_eq!(d_fail["outcome"], "not_started");
    assert_eq!(d_fail["reason"], "INTERNAL");

    // 2. Guardian killed (SIGKILL) during a quiet workload -> GUARDIAN_LOST within 2s,
    //    workload finishes cleanly with exit 0!
    let gpid_file2 = workdir.path().join("g2.pid");
    let mut c_lost = Command::new(runleash_bin());
    env.apply_to_command(&mut c_lost);
    let child_lost = c_lost
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &gpid_file2)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args(["run", "--json", "--", fixture_bin(), "sleep", "--ms", "700"])
        .spawn()
        .expect("spawn quiet run");
    let gpid2 = wait_for_pid_file(&gpid_file2, Duration::from_secs(5));
    send_signal_to_pid("KILL", gpid2);
    let o_lost = child_lost.wait_with_output().expect("wait quiet run");
    assert_eq!(o_lost.status.code(), Some(0));
    let d_lost: Value = serde_json::from_slice(&o_lost.stdout).expect("parse json");
    validate_run_receipt_schema(&d_lost);
    assert_eq!(d_lost["outcome"], "success");
    assert!(
        d_lost["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "GUARDIAN_LOST"),
        "expected GUARDIAN_LOST warning: {d_lost}"
    );

    // 3. Guardian still SIGSTOPped at end of run -> supervisor kills guardian after wait,
    //    run ends with workload exit 0, and slot is FREE!
    let gpid_file3 = workdir.path().join("g3.pid");
    let mut c_stop_end = Command::new(runleash_bin());
    env.apply_to_command(&mut c_stop_end);
    let child_stop_end = c_stop_end
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &gpid_file3)
        .env("RUNLEASH_TEST_GUARDIAN_WAIT_MS", "400")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args(["run", "--json", "--", fixture_bin(), "sleep", "--ms", "400"])
        .spawn()
        .expect("spawn stopped guardian run");
    let gpid3 = wait_for_pid_file(&gpid_file3, Duration::from_secs(5));
    send_signal_to_pid("STOP", gpid3);
    let o_stop_end = child_stop_end
        .wait_with_output()
        .expect("wait stopped guardian run");
    assert_eq!(o_stop_end.status.code(), Some(0));
    assert_eq!(active_slot_count(env.state_dir(), 2), 0);
    assert!(!pid_is_live_non_zombie(gpid3));

    // 4. Guardian SIGSTOPped while pipe fills -> GUARDIAN_STALLED warning (NEVER kills
    //    workload on EAGAIN!), then SIGCONT -> exits 0 with GUARDIAN_STALLED recorded!
    let gpid_file4 = workdir.path().join("g4.pid");
    let mut c_stall = Command::new(runleash_bin());
    env.apply_to_command(&mut c_stall);
    let child_stall = c_stall
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &gpid_file4)
        .env("RUNLEASH_TEST_STALL_THRESHOLD_MS", "200")
        .env("RUNLEASH_TEST_GUARDIAN_PIPE_FLOOD", "1200")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args([
            "run",
            "--json",
            "--",
            fixture_bin(),
            "sleep",
            "--ms",
            "1200",
        ])
        .spawn()
        .expect("spawn pipe-stall run");
    let gpid4 = wait_for_pid_file(&gpid_file4, Duration::from_secs(5));
    send_signal_to_pid("STOP", gpid4);
    std::thread::sleep(Duration::from_millis(700));
    send_signal_to_pid("CONT", gpid4);
    let o_stall = child_stall.wait_with_output().expect("wait pipe-stall run");
    assert_eq!(
        o_stall.status.code(),
        Some(0),
        "EAGAIN must never kill a healthy workload: stderr={}",
        String::from_utf8_lossy(&o_stall.stderr)
    );
    let d_stall: Value = serde_json::from_slice(&o_stall.stdout).expect("parse json");
    validate_run_receipt_schema(&d_stall);
    assert_eq!(d_stall["outcome"], "success");
    assert!(
        d_stall["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "GUARDIAN_STALLED"),
        "expected GUARDIAN_STALLED warning: {d_stall}"
    );
}

#[test]
fn m7_missing_command_non_executable_and_workload_exit_127_distinction() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Missing command -> not_started, SPAWN_FAILED, exit 127.
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .args(["run", "--json", "--", "/nonexistent-runleash-cmd-99999"])
        .output()
        .expect("run missing cmd");
    assert_eq!(o1.status.code(), Some(127));
    let d1: Value = serde_json::from_slice(&o1.stdout).expect("parse json");
    validate_run_receipt_schema(&d1);
    assert_eq!(d1["outcome"], "not_started");
    assert_eq!(d1["reason"], "SPAWN_FAILED");
    assert_eq!(d1["exit_code"], 127);

    // 2. Non-executable file -> not_started, SPAWN_FAILED, exit 126.
    let non_exec = workdir.path().join("not-exec.sh");
    fs::write(&non_exec, "#!/bin/sh\necho hi\n").expect("write file");
    fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).expect("chmod 644");
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .args(["run", "--json", "--"])
        .arg(&non_exec)
        .output()
        .expect("run non-executable");
    assert_eq!(o2.status.code(), Some(126));
    let d2: Value = serde_json::from_slice(&o2.stdout).expect("parse json");
    validate_run_receipt_schema(&d2);
    assert_eq!(d2["outcome"], "not_started");
    assert_eq!(d2["reason"], "SPAWN_FAILED");
    assert_eq!(d2["exit_code"], 126);

    // 3. Workload itself exits 127 -> `failed` (NOT `not_started`), reason null!
    let mut c3 = Command::new(runleash_bin());
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .args(["run", "--json", "--", fixture_bin(), "exit", "127"])
        .output()
        .expect("run exit 127");
    assert_eq!(o3.status.code(), Some(127));
    let d3: Value = serde_json::from_slice(&o3.stdout).expect("parse json");
    validate_run_receipt_schema(&d3);
    assert_eq!(d3["outcome"], "failed");
    assert!(d3["reason"].is_null());
    assert_eq!(d3["workload"]["exit_code"], 127);
}

#[test]
fn r6_timeout_precedes_the_next_slow_sample_and_late_leader_exit() {
    let config = m7_base_config("").replace("[run]", "[run]\nsample_interval = \"5s\"");
    let env = TestEnv::with_config(&config).unwrap();
    let workdir = TempDir::new().unwrap();
    let mut command = Command::new(runleash_bin());
    env.apply_to_command(&mut command);
    let output = command
        .current_dir(workdir.path())
        .args(["run", "--json", "--timeout", "2s"])
        .args(["--", "/bin/sleep", "3"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(124));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["reason"], "TIMEOUT");
    assert!(!doc["reap"]["signals"].as_array().unwrap().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn ignored_sigchld_does_not_lose_the_workload_exit_status() {
    let env = TestEnv::with_config(&m7_base_config("")).unwrap();
    let workdir = TempDir::new().unwrap();
    let mut command = Command::new("/bin/sh");
    env.apply_to_command(&mut command);
    let output = command
        .current_dir(workdir.path())
        .args(["-c", "trap '' CHLD; exec \"$@\"", "_", runleash_bin()])
        .args(["run", "--json", "--timeout", "2s", "--", "/bin/true"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["workload"]["exit_code"], 0);
}

#[test]
fn r2_r5_r7_stalled_output_does_not_block_receipt_cleanup_or_slot_release() {
    let env = TestEnv::with_config(&m7_base_config("")).unwrap();
    let workdir = TempDir::new().unwrap();
    for script in ["exec yes stalled", "exec yes stalled >&2"] {
        let mut command = Command::new(runleash_bin());
        env.apply_to_command(&mut command);
        let mut child = command
            .current_dir(workdir.path())
            .args(["--quiet", "run", "--timeout", "1s"])
            .args(["--receipt", "out.json"])
            .args(["--", "/bin/sh", "-c", script])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Keep both readers open and deliberately consume nothing until the wrapper exits.
        let finished = wait_until(Duration::from_secs(10), || {
            child.try_wait().unwrap().is_some()
        });
        if !finished {
            let _ = child.kill();
        }
        let status = child.wait().unwrap();
        assert!(finished, "stalled caller hung the supervisor: {script}");
        assert_eq!(status.code(), Some(124));
        let path = workdir.path().join("out.json");
        let doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(doc["reason"], "TIMEOUT");
        assert_eq!(doc["reap"]["tmp_removed"], true);
        assert_eq!(active_slot_count(env.state_dir(), 2), 0);
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn r6_fast_exit_cannot_hide_the_final_log_cap() {
    let env = TestEnv::with_config(&m7_base_config("")).unwrap();
    let workdir = TempDir::new().unwrap();
    let mut command = Command::new(runleash_bin());
    env.apply_to_command(&mut command);
    let output = command
        .current_dir(workdir.path())
        .args(["run", "--json", "--log-cap", "1B"])
        .args(["--on-log-cap", "kill"])
        .args(["--", "/bin/echo", "x"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(123));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["reason"], "LOG_CAP");
    assert_eq!(doc["log"]["bytes"], 1);
}

#[test]
fn relay_setup_failures_are_internal_errors_and_release_the_slot() {
    let env = TestEnv::with_config(&m7_base_config("")).unwrap();
    let workdir = TempDir::new().unwrap();
    for fault in ["fail_log_create", "fail_stderr_relay"] {
        let mut command = Command::new(runleash_bin());
        env.apply_to_command(&mut command);
        let output = command
            .current_dir(workdir.path())
            .env("RUNLEASH_TEST_FAULT", fault)
            .args(["run", "--json", "--timeout", "3s", "--", "/bin/sh", "-c"])
            .arg("touch started; exec sleep 5")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(125));
        let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(doc["reason"], "INTERNAL");
        if fault == "fail_log_create" {
            assert_eq!(doc["outcome"], "not_started");
            assert!(!workdir.path().join("started").exists());
        } else {
            assert_eq!(doc["outcome"], "internal_error");
            assert_eq!(doc["reap"]["tmp_removed"], true);
        }
        assert_eq!(active_slot_count(env.state_dir(), 2), 0);
    }
}

#[test]
fn m7_log_flood_truncate_and_kill_modes_and_caller_early_stdout_close() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Truncate mode: 1 MiB output under 64 KiB cap -> exit 0, truncated = true, tail kept!
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_FLOOD_BYTES", "1048576")
        .args([
            "run",
            "--log-cap",
            "64KiB",
            "--on-log-cap",
            "truncate",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run flood truncate");
    assert_eq!(o1.status.code(), Some(0));
    let d1: Value = serde_json::from_slice(&o1.stdout).expect("parse json");
    validate_run_receipt_schema(&d1);
    assert_eq!(d1["outcome"], "success");
    assert_eq!(d1["log"]["truncated"], true);
    let log_path1 = d1["log"]["path"].as_str().expect("log path");
    let log_bytes1 = fs::read(log_path1).expect("read truncated log");
    // Cap (64 KiB) + marker (< 256 B) + tail (256 KiB)
    assert!(log_bytes1.len() <= 64 * 1024 + 256 * 1024 + 512);
    assert!(
        String::from_utf8_lossy(&log_bytes1).contains("FLOOD-DONE-MARKER"),
        "truncated log tail should contain final marker"
    );

    // 2. Kill mode: flood under 32 KiB cap -> exit 123, LOG_CAP, file bounded <= 32 KiB!
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .env("LEASH_FIXTURE_FLOOD_BYTES", "4194304")
        .args([
            "run",
            "--log-cap",
            "32KiB",
            "--on-log-cap",
            "kill",
            "--json",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "0",
        ])
        .output()
        .expect("run flood kill");
    assert_eq!(o2.status.code(), Some(123));
    let d2: Value = serde_json::from_slice(&o2.stdout).expect("parse json");
    validate_run_receipt_schema(&d2);
    assert_eq!(d2["outcome"], "limit");
    assert_eq!(d2["reason"], "LOG_CAP");
    let log_path2 = d2["log"]["path"].as_str().expect("log path");
    let log_len2 = fs::metadata(log_path2).expect("stat log").len();
    assert!(
        log_len2 <= 32 * 1024,
        "kill mode log exceeded cap: {log_len2}"
    );

    // 3. Caller closes stdout early (piped into `head -n 1`) -> NO HANG!
    let t0 = Instant::now();
    let script = format!(
        "'{}' run --disk-floor 0 --shell -- 'yes runleash-line' | head -n 1",
        runleash_bin()
    );
    let mut c3 = Command::new("/bin/sh");
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .args(["-c", &script])
        .output()
        .expect("run early stdout close");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "early stdout close hung: {:?}",
        t0.elapsed()
    );
    assert_eq!(String::from_utf8_lossy(&o3.stdout).trim(), "runleash-line");
}

#[test]
fn m7_receipt_copy_flag_and_stderr_fallback_on_injected_disk_full() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. `--receipt PATH` writes copy, and re-using an existing path exits 2!
    let copy_path = workdir.path().join("my-receipt.json");
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let o1 = c1
        .current_dir(workdir.path())
        .args(["run", "--receipt", "my-receipt.json", "--cwd"])
        .arg(env.fake_home_dir())
        .args(["--", fixture_bin(), "exit", "0"])
        .output()
        .expect("run with relative --receipt and a different workload cwd");
    assert_eq!(o1.status.code(), Some(0));
    let copy_doc: Value =
        serde_json::from_slice(&fs::read(&copy_path).expect("read copy")).expect("parse copy");
    validate_run_receipt_schema(&copy_doc);
    assert_eq!(copy_doc["outcome"], "success");

    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let o2 = c2
        .current_dir(workdir.path())
        .args(["run", "--receipt"])
        .arg(&copy_path)
        .args(["--", fixture_bin(), "exit", "0"])
        .output()
        .expect("run with existing --receipt");
    assert_eq!(o2.status.code(), Some(2));

    // 2. Disk-full receipt fallback (R5): prints `runleash-receipt: <json>` on stderr,
    //    preserves workload exit code 0, and still sets `phase.finished`.
    let ready3 = workdir.path().join("r-fb.ready");
    let mut c3 = Command::new(runleash_bin());
    env.apply_to_command(&mut c3);
    let o3 = c3
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready3)
        .env("RUNLEASH_TEST_FAULT", "fail_receipt_write")
        .args(["run", "--", fixture_bin(), "exit", "0"])
        .output()
        .expect("run receipt fallback");
    assert_eq!(o3.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&o3.stderr);
    let fb_line = stderr
        .lines()
        .find_map(|l| l.strip_prefix("runleash-receipt: "))
        .unwrap_or_else(|| panic!("expected `runleash-receipt: ` line on stderr, got:\n{stderr}"));
    let fb_doc: Value = serde_json::from_str(fb_line).expect("parse fallback json");
    validate_run_receipt_schema(&fb_doc);
    assert_eq!(fb_doc["outcome"], "success");
    let (_, _, run_id3, _) = wait_for_ready_file(&ready3, Duration::from_secs(5));
    assert!(
        env.state_dir()
            .join("runs")
            .join(&run_id3)
            .join("phase.finished")
            .exists(),
        "phase.finished must be set even when receipt storage fails"
    );
}

#[test]
fn m7_disk_floor_before_start_thread_caps_and_shell_sleep_guardian_cleanup() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. Disk floor before start -> exit 122, not_started, DISK_FLOOR, workload never runs.
    let mut c_disk = Command::new(runleash_bin());
    env.apply_to_command(&mut c_disk);
    let o_disk = c_disk
        .current_dir(workdir.path())
        .args(["run", "--disk-floor", "999TiB", "--json", "--", "true"])
        .output()
        .expect("run disk floor pre-check");
    assert_eq!(o_disk.status.code(), Some(122));
    let d_disk: Value = serde_json::from_slice(&o_disk.stdout).expect("parse disk json");
    validate_run_receipt_schema(&d_disk);
    assert_eq!(d_disk["outcome"], "not_started");
    assert_eq!(d_disk["reason"], "DISK_FLOOR");

    // 2. Thread caps (`auto`, `--threads 3`, `--env` override) and `RUNLEASH_RUN_ID`.
    let mut c_env = Command::new(runleash_bin());
    env.apply_to_command(&mut c_env);
    let o_env = c_env
        .current_dir(workdir.path())
        .env("OMP_NUM_THREADS", "8")
        .args([
            "run",
            "--env",
            "CUSTOM_VAR=hello",
            "--shell",
            "--",
            "printf '%s|%s|%s|%s\\n' \"$OMP_NUM_THREADS\" \"$CUSTOM_VAR\" \"$RUNLEASH_RUN_ID\" \"$TMPDIR\"",
        ])
        .output()
        .expect("run env check");
    assert_eq!(o_env.status.code(), Some(0));
    let line = String::from_utf8(o_env.stdout).expect("utf8");
    let parts: Vec<&str> = line.trim().split('|').collect();
    assert_eq!(parts.len(), 4, "unexpected env line: {line:?}");
    assert_eq!(
        parts[0], "1",
        "OMP_NUM_THREADS must be capped to 1 in auto mode"
    );
    assert_eq!(parts[1], "hello", "--env override must apply");
    assert_eq!(parts[2].len(), 26, "RUNLEASH_RUN_ID must be 26-char ULID");
    assert!(
        parts[3].contains("rl-"),
        "TMPDIR must point to private rl-XXXXXXXX dir: {}",
        parts[3]
    );
    assert!(
        !std::path::Path::new(parts[3]).exists(),
        "R7: private TMPDIR must be deleted after exit"
    );

    // 3. Supervisor SIGKILL while `run --shell` runs `/bin/sh` and `/bin/sleep` (section 7.2):
    //    guardian confirms session and reaps both, slot becomes free!
    let ready_sh = workdir.path().join("sh.ready");
    let sleep_pid_file = workdir.path().join("sleep.pid");
    let mut c_sh = Command::new(runleash_bin());
    env.apply_to_command(&mut c_sh);
    let mut child_sh = c_sh
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_sh)
        .args([
            "run",
            "--shell=/bin/sh",
            "--",
            &format!(
                "/bin/sleep 30 & echo $! > '{}'; wait",
                sleep_pid_file.display()
            ),
        ])
        .spawn()
        .expect("spawn shell+sleep");

    let (sup_pid, leader_pid, run_id, _tmp) =
        wait_for_ready_file(&ready_sh, Duration::from_secs(5));
    let sleep_pid = wait_for_pid_file(&sleep_pid_file, Duration::from_secs(5));
    assert!(pid_is_live_non_zombie(sleep_pid));

    send_signal_to_pid("KILL", sup_pid);
    let _ = child_sh.wait();

    assert!(
        wait_until(Duration::from_secs(12), || {
            !pid_is_live_non_zombie(leader_pid) && !pid_is_live_non_zombie(sleep_pid)
        }),
        "guardian failed to reap /bin/sh ({leader_pid}) and /bin/sleep ({sleep_pid})"
    );
    let rec_path = env
        .state_dir()
        .join("runs")
        .join(&run_id)
        .join("receipt.json");
    assert!(wait_until(Duration::from_secs(10), || rec_path.exists()));
    assert!(wait_until(Duration::from_secs(5), || active_slot_count(
        env.state_dir(),
        2
    ) == 0));
    let rec: Value =
        serde_json::from_slice(&fs::read(&rec_path).expect("read rec")).expect("parse rec");
    validate_run_receipt_schema(&rec);
    assert_eq!(rec["outcome"], "supervisor_lost");
}

#[test]
fn m7_review_regressions_stream_log_null_guardian_ready_cancel_and_supervisor_lost_memory() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");

    // 1. `--output stream` does NOT create output.log and emits `receipt.log == null`.
    let copy_path = workdir.path().join("stream-receipt.json");
    let mut c_stream = Command::new(runleash_bin());
    env.apply_to_command(&mut c_stream);
    let o_stream = c_stream
        .current_dir(workdir.path())
        .args(["run", "--output", "stream", "--receipt"])
        .arg(&copy_path)
        .args(["--", fixture_bin(), "exit", "0"])
        .output()
        .expect("run --output stream");
    assert_eq!(o_stream.status.code(), Some(0));
    let d_stream: Value =
        serde_json::from_slice(&fs::read(&copy_path).expect("read stream receipt"))
            .expect("parse stream receipt");
    validate_run_receipt_schema(&d_stream);
    assert_eq!(d_stream["outcome"], "success");
    assert!(
        d_stream["log"].is_null(),
        "expected receipt.log == null for --output stream, got: {}",
        d_stream["log"]
    );
    let stream_run_id = d_stream["run_id"].as_str().expect("run_id");
    assert!(
        !env.state_dir()
            .join("runs")
            .join(stream_run_id)
            .join("output.log")
            .exists(),
        "--output stream must not create output.log"
    );
    // Also check §3.3.9 memory invariant on instant-exit workload: if samples == 0, peaks
    // must be null; if samples > 0, peak_enforced_bytes must be > 0 (never 0 from empty sample).
    let samples = d_stream["memory"]["samples"].as_u64().expect("samples");
    if samples == 0 {
        assert!(d_stream["memory"]["peak_enforced_bytes"].is_null());
        assert!(d_stream["memory"]["peak_sum_bytes"].is_null());
        assert!(d_stream["memory"]["peak_process_bytes"].is_null());
    } else {
        assert!(
            d_stream["memory"]["peak_enforced_bytes"]
                .as_u64()
                .unwrap_or(0)
                > 0,
            "non-zero samples must reflect at least one sampled process: {}",
            d_stream["memory"]
        );
    }

    // 2. Cancel signal arriving during `wait_for_guardian_ready` maps to CANCELLED (128+15=143),
    //    NOT INTERNAL (125), and never starts the workload.
    let sentinel = workdir.path().join("must-not-run-on-ready-cancel");
    let mut c_cancel = Command::new(runleash_bin());
    env.apply_to_command(&mut c_cancel);
    let child_cancel = c_cancel
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_GUARDIAN_SETUP_DELAY_MS", "2000")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .args([
            "run",
            "--json",
            "--shell",
            "--",
            &format!("touch '{}'", sentinel.display()),
        ])
        .spawn()
        .expect("spawn run with delayed guardian");
    let sup_cancel_pid = i32::try_from(child_cancel.id()).expect("pid fits i32");
    std::thread::sleep(Duration::from_millis(200));
    send_signal_to_pid("TERM", sup_cancel_pid);
    let o_cancel = child_cancel.wait_with_output().expect("wait cancelled run");
    assert_eq!(
        o_cancel.status.code(),
        Some(143),
        "cancel during guardian ready wait must exit 143 (128+SIGTERM), stderr={}",
        String::from_utf8_lossy(&o_cancel.stderr)
    );
    assert!(
        !sentinel.exists(),
        "workload must not start when cancelled during guardian ready wait"
    );
    let d_cancel: Value = serde_json::from_slice(&o_cancel.stdout).expect("parse cancel json");
    validate_run_receipt_schema(&d_cancel);
    assert_eq!(d_cancel["outcome"], "not_started");
    assert_eq!(d_cancel["reason"], "CANCELLED");
    assert_eq!(d_cancel["exit_code"], 143);

    // 3. Mid-run supervisor SIGKILL records real observed memory stats in the guardian's
    //    `supervisor_lost` receipt (persisted into run.json on peak updates).
    let ready_mem = workdir.path().join("mem.ready");
    let mut c_mem = Command::new(runleash_bin());
    env.apply_to_command(&mut c_mem);
    let mut child_mem = c_mem
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_mem)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args(["run", "--", fixture_bin(), "process", "--alloc-mib", "8"])
        .spawn()
        .expect("spawn memory run");
    let (sup_mem_pid, leader_mem_pid, run_id_mem, _tmp_mem) =
        wait_for_ready_file(&ready_mem, Duration::from_secs(5));
    let run_json_path = env
        .state_dir()
        .join("runs")
        .join(&run_id_mem)
        .join("run.json");
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read(&run_json_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                .is_some_and(|v| {
                    v["memory"]["samples"].as_u64().unwrap_or(0) >= 1
                        && v["elapsed_ms"].as_u64().unwrap_or(0) > 0
                        && v["log_bytes"].as_u64().unwrap_or(0) > 0
                })
        }),
        "supervisor must persist memory stats into run.json during run"
    );
    send_signal_to_pid("KILL", sup_mem_pid);
    let _ = child_mem.wait();

    let rec_mem_path = env
        .state_dir()
        .join("runs")
        .join(&run_id_mem)
        .join("receipt.json");
    assert!(wait_until(Duration::from_secs(10), || {
        rec_mem_path.exists() && !pid_is_live_non_zombie(leader_mem_pid)
    }));
    let rec_mem: Value = serde_json::from_slice(&fs::read(&rec_mem_path).expect("read rec_mem"))
        .expect("parse rec_mem");
    validate_run_receipt_schema(&rec_mem);
    assert_eq!(rec_mem["outcome"], "supervisor_lost");
    assert!(rec_mem["elapsed_ms"].as_u64().unwrap() > 0);
    let log_len = fs::metadata(run_json_path.with_file_name("output.log"))
        .unwrap()
        .len();
    assert!(log_len > 0);
    assert_eq!(rec_mem["log"]["bytes"], log_len);
    assert!(
        rec_mem["memory"]["samples"].as_u64().unwrap_or(0) >= 1,
        "supervisor_lost receipt must include persisted memory samples: {rec_mem}"
    );
    assert!(
        rec_mem["memory"]["peak_enforced_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "supervisor_lost receipt must include positive peak_enforced_bytes: {rec_mem}"
    );
}

// ---------------------------------------------------------------------------
// Milestone 8: Nested mode, leftover cleanup by head waiter, retention, status
// ---------------------------------------------------------------------------

#[allow(clippy::expect_used)]
fn validate_status_schema(doc: &Value) {
    let schema_json: Value =
        serde_json::from_str(include_str!("../../../../schemas/status.v1.json"))
            .expect("parse status.v1.json");
    let validator = jsonschema::validator_for(&schema_json).expect("compile status.v1.json");
    let errors: Vec<String> = validator.iter_errors(doc).map(|e| e.to_string()).collect();
    assert!(
        errors.is_empty(),
        "status document failed schema validation:\n{errors:#?}\ndoc={doc}"
    );
}

#[test]
fn m8_both_supervisor_and_guardian_sigkilled_status_orphaned_then_head_waiter_cleans_up() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let ready_file = workdir.path().join("ready");
    let guard_pid_file = workdir.path().join("guard.pid");

    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let mut child1 = c1
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_file)
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &guard_pid_file)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .stdout(std::process::Stdio::piped())
        .args([
            "run",
            "--label",
            "orphan-victim",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "1",
        ])
        .spawn()
        .expect("spawn first run");

    let (sup_pid, leader_pid, run_id, tmp_dir) =
        wait_for_ready_file(&ready_file, Duration::from_secs(5));
    let guard_pid = wait_for_pid_file(&guard_pid_file, Duration::from_secs(5));
    {
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(
            child1
                .stdout
                .take()
                .expect("piped stdout from orphan fixture"),
        );
        let mut ready_line = String::new();
        reader
            .read_line(&mut ready_line)
            .expect("read READY line from orphan fixture");
        assert_eq!(ready_line.trim(), "READY");
    }

    // Kill GUARDIAN first so it does not reap when supervisor dies, wait until guardian is gone,
    // then SIGKILL the supervisor too, leaving the workload alive and run.lock free!
    send_signal_to_pid("KILL", guard_pid);
    assert!(
        wait_until(Duration::from_secs(5), || !pid_is_live_non_zombie(
            guard_pid
        )),
        "guardian did not exit after SIGKILL"
    );
    send_signal_to_pid("KILL", sup_pid);
    let _ = child1.wait();

    assert!(
        pid_is_live_non_zombie(leader_pid),
        "workload leader {leader_pid} should still be alive after supervisor+guardian SIGKILL"
    );
    assert!(
        tmp_dir.exists(),
        "tmp dir should still exist before cleanup"
    );

    // 1. `runleash status --json` and human `runleash status` must report ORPHANED with survivor!
    let mut st_json = Command::new(runleash_bin());
    env.apply_to_command(&mut st_json);
    let st_json_out = st_json
        .current_dir(workdir.path())
        .args(["status", "--json"])
        .output()
        .expect("status --json");
    assert_eq!(
        st_json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&st_json_out.stderr)
    );
    let st_doc: Value = serde_json::from_slice(&st_json_out.stdout).expect("parse status json");
    validate_status_schema(&st_doc);
    let orphaned = st_doc["orphaned"].as_array().expect("orphaned array");
    assert_eq!(orphaned.len(), 1, "expected 1 orphaned run: {st_doc}");
    assert_eq!(orphaned[0]["run_id"], run_id);
    assert_eq!(orphaned[0]["label"], "orphan-victim");
    let survivors = orphaned[0]["survivors"]
        .as_array()
        .expect("survivors array");
    assert!(
        survivors
            .iter()
            .any(|s| s["pid"].as_i64() == Some(i64::from(leader_pid))),
        "expected leader pid {leader_pid} in orphaned survivors: {st_doc}"
    );

    let mut st_human = Command::new(runleash_bin());
    env.apply_to_command(&mut st_human);
    let st_human_out = st_human
        .current_dir(workdir.path())
        .arg("status")
        .output()
        .expect("status human");
    assert_eq!(st_human_out.status.code(), Some(0));
    let st_human_str = String::from_utf8_lossy(&st_human_out.stdout);
    assert!(
        st_human_str.contains("ORPHANED") && st_human_str.contains(&leader_pid.to_string()),
        "human status must report ORPHANED with surviving pid:\n{st_human_str}"
    );

    // 2. A second `runleash run` cleans up the leftover at the head of the queue BEFORE starting,
    //    reaps the orphaned workload, removes its tmpdir, writes `supervisor_lost`, and succeeds!
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let out2 = c2
        .current_dir(workdir.path())
        .args(["run", "--", "true"])
        .output()
        .expect("run second command");
    assert_eq!(
        out2.status.code(),
        Some(0),
        "second run must succeed after cleaning leftover, stderr={}",
        String::from_utf8_lossy(&out2.stderr)
    );

    assert!(
        !pid_is_live_non_zombie(leader_pid),
        "orphaned workload {leader_pid} must be reaped before second run completes"
    );
    assert!(
        !tmp_dir.exists(),
        "orphaned tmpdir `{}` must be removed by head waiter",
        tmp_dir.display()
    );

    let run_dir = env.state_dir().join("runs").join(&run_id);
    assert!(
        run_dir.join("phase.finished").exists(),
        "stale run must transition to phase.finished"
    );
    let rec_path = run_dir.join("receipt.json");
    assert!(
        rec_path.exists(),
        "cleaner must write supervisor_lost receipt"
    );
    let rec: Value =
        serde_json::from_slice(&fs::read(&rec_path).expect("read receipt")).expect("parse receipt");
    validate_run_receipt_schema(&rec);
    assert_eq!(rec["outcome"], "supervisor_lost");
    assert_eq!(rec["reason"], "SUPERVISOR_LOST");
    assert_eq!(rec["reap"]["tmp_removed"], true);

    // 3. `status --json` now shows no orphaned runs.
    let mut st_after = Command::new(runleash_bin());
    env.apply_to_command(&mut st_after);
    let st_after_out = st_after
        .current_dir(workdir.path())
        .args(["status", "--json"])
        .output()
        .expect("status after cleanup");
    assert_eq!(st_after_out.status.code(), Some(0));
    let st_after_doc: Value =
        serde_json::from_slice(&st_after_out.stdout).expect("parse after status json");
    validate_status_schema(&st_after_doc);
    assert_eq!(st_after_doc["orphaned"].as_array().map(Vec::len), Some(0));
}

#[test]
fn m8_both_killed_shell_starts_sleep_and_exits_cleaner_confirms_session_via_pipe() {
    let env = TestEnv::with_config(&m7_base_config("")).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let ready_file = workdir.path().join("ready");
    let guard_pid_file = workdir.path().join("guard.pid");
    let spawn_trigger = workdir.path().join("spawn.trigger");
    let sleep_pid_file = workdir.path().join("sleep.pid");

    // Gate `/bin/sleep 60 &` behind `spawn_trigger`, which is touched only AFTER guardian and
    // supervisor are both dead. That guarantees `/bin/sleep` was never recorded in `run.json`'s
    // `tracked` list and that `/bin/sh` exits on its own, leaving ONLY `/bin/sleep` in session P
    // holding the run's output pipes so Rule 4 output-pipe confirmation is exercised!
    let script = format!(
        "while [ ! -f '{}' ]; do /bin/sleep 0.05; done; /bin/sleep 60 & sp=$!; echo $sp > '{}'; exit 0",
        spawn_trigger.display(),
        sleep_pid_file.display()
    );
    let mut c1 = Command::new(runleash_bin());
    env.apply_to_command(&mut c1);
    let mut child1 = c1
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_file)
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &guard_pid_file)
        .args(["run", "--shell=/bin/sh", "--", &script])
        .spawn()
        .expect("spawn shell+sleep run");

    let (sup_pid, leader_pid, run_id, _tmp_dir) =
        wait_for_ready_file(&ready_file, Duration::from_secs(5));
    let guard_pid = wait_for_pid_file(&guard_pid_file, Duration::from_secs(5));

    // Kill guardian and supervisor while `/bin/sh` is still waiting on `spawn_trigger`.
    send_signal_to_pid("KILL", guard_pid);
    assert!(wait_until(Duration::from_secs(5), || {
        !pid_is_live_non_zombie(guard_pid)
    }));
    send_signal_to_pid("KILL", sup_pid);
    let _ = child1.wait();

    // Now release `/bin/sh`: it starts `/bin/sleep 60 &` (inheriting the run's output pipes),
    // writes sleep's PID, and exits so ONLY `/bin/sleep` remains in session `leader_pid`.
    fs::write(&spawn_trigger, b"go\n").expect("write spawn trigger");
    let sleep_pid = wait_for_pid_file(&sleep_pid_file, Duration::from_secs(5));
    assert!(
        wait_until(Duration::from_secs(5), || {
            !pid_is_live_non_zombie(leader_pid)
        }),
        "/bin/sh leader ({leader_pid}) should exit after spawning /bin/sleep"
    );
    assert!(
        pid_is_live_non_zombie(sleep_pid),
        "background /bin/sleep should still be alive before cleaner runs"
    );

    // Confirm `sleep_pid` is NOT in `run.json`'s `tracked` list so Rule 4 pipe confirmation
    // (not Rule 3 stored identities) is what confirms the session.
    let run_json: Value = serde_json::from_slice(
        &fs::read(env.state_dir().join("runs").join(&run_id).join("run.json"))
            .expect("read run.json"),
    )
    .expect("parse run.json");
    let tracked_has_sleep = run_json["tracked"].as_array().is_some_and(|arr| {
        arr.iter()
            .any(|entry| entry["pid"].as_i64() == Some(i64::from(sleep_pid)))
    });
    assert!(
        !tracked_has_sleep,
        "sleep_pid ({sleep_pid}) must not be in stored tracked list: {run_json}"
    );

    // Head waiter confirms session via output pipe and reaps `/bin/sleep` on both Linux & macOS!
    let mut c2 = Command::new(runleash_bin());
    env.apply_to_command(&mut c2);
    let out2 = c2
        .current_dir(workdir.path())
        .args(["run", "--", "true"])
        .output()
        .expect("run cleaner");
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        !pid_is_live_non_zombie(sleep_pid),
        "cleaner must confirm session via output pipe and reap /bin/sleep ({sleep_pid})"
    );
}

fn m8_single_slot_config() -> &'static str {
    r#"
[slots]
count = 1

[run]
disk_floor = "0"
[run.grace]
interrupt = "300ms"
terminate = "300ms"
kill = "2s"

[policy]
min_disk_floor = "0"
"#
}

#[test]
fn m8_nested_mode_live_json_exit_2_leftover_exit_125_and_copied_marker_reexec() {
    // Use `slots.count = 1` so any failure to enter nested mode would deadlock!
    let env = TestEnv::with_config(m8_single_slot_config()).expect("env");
    let workdir = TempDir::new().expect("workdir");
    let inner_dir = workdir.path().join("inner_cwd");
    fs::create_dir(&inner_dir).expect("create inner_cwd");
    let inner_dir_canon = fs::canonicalize(&inner_dir).expect("canonicalize inner_cwd");
    let runleash = runleash_bin();

    // 1. Live nested run with slots=1 honors --cwd, --env, --shell and prints ignored-flag notice.
    let outer_script = format!(
        "'{runleash}' run --cwd '{}' --env INNER_MAGIC=yes42 --memory 128MiB --timeout 10s --label ignored-lbl --keep-tmp --shell -- 'pwd && echo INNER_MAGIC=$INNER_MAGIC && echo INNER_RUN_ID=$RUNLEASH_RUN_ID'",
        inner_dir.display()
    );
    let mut c_nested = Command::new(runleash);
    env.apply_to_command(&mut c_nested);
    let out_nested = c_nested
        .current_dir(workdir.path())
        .args([
            "run",
            "--queue-timeout",
            "5s",
            "--shell",
            "--",
            &outer_script,
        ])
        .output()
        .expect("run outer+inner nested");
    assert_eq!(
        out_nested.status.code(),
        Some(0),
        "nested run with 1 slot must not deadlock; stderr={}",
        String::from_utf8_lossy(&out_nested.stderr)
    );
    let nested_stdout = String::from_utf8_lossy(&out_nested.stdout);
    let nested_stderr = String::from_utf8_lossy(&out_nested.stderr);
    assert!(
        nested_stdout.contains(&inner_dir_canon.display().to_string()),
        "nested run must honor --cwd, stdout:\n{nested_stdout}"
    );
    assert!(
        nested_stdout.contains("INNER_MAGIC=yes42"),
        "nested run must honor --env, stdout:\n{nested_stdout}"
    );
    assert!(
        nested_stderr.contains("nested inside live run")
            && nested_stderr.contains("--memory")
            && nested_stderr.contains("--timeout")
            && nested_stderr.contains("--label")
            && nested_stderr.contains("--keep-tmp"),
        "nested notice must name ignored flags, stderr:\n{nested_stderr}"
    );

    // 2. Nested live run with `--json` exits 2 without starting anything.
    let json_sentinel = workdir.path().join("nested-json-must-not-exist");
    let json_script = format!(
        "'{runleash}' run --json --shell -- \"touch '{}'\"",
        json_sentinel.display()
    );
    let mut c_json = Command::new(runleash);
    env.apply_to_command(&mut c_json);
    let out_json = c_json
        .current_dir(workdir.path())
        .args(["run", "--shell", "--", &json_script])
        .output()
        .expect("run nested --json");
    assert_eq!(
        out_json.status.code(),
        Some(2),
        "nested --json must exit 2; stderr={}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    assert!(
        !json_sentinel.exists(),
        "nested --json must not start the inner command"
    );

    // 3. Leftover of a dead run calling `runleash run` exits 125 and starts nothing.
    let ready_dead = workdir.path().join("dead.ready");
    let guard_dead = workdir.path().join("dead.guard");
    let trigger_file = workdir.path().join("dead.trigger");
    let rc_file = workdir.path().join("dead.rc");
    let leftover_sentinel = workdir.path().join("leftover-must-not-exist");
    let leftover_script = format!(
        "while [ ! -f '{}' ]; do /bin/sleep 0.05; done; '{runleash}' run --shell -- \"touch '{}'\"; echo $? > '{}'; /bin/sleep 30",
        trigger_file.display(),
        leftover_sentinel.display(),
        rc_file.display(),
    );
    let mut c_dead = Command::new(runleash);
    env.apply_to_command(&mut c_dead);
    let mut child_dead = c_dead
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_dead)
        .env("RUNLEASH_TEST_GUARDIAN_PID_FILE", &guard_dead)
        .args(["run", "--shell=/bin/sh", "--", &leftover_script])
        .spawn()
        .expect("spawn dead-run test");
    let (sup_dead, _leader_dead, _dead_run_id, _dead_tmp) =
        wait_for_ready_file(&ready_dead, Duration::from_secs(5));
    let guard_dead_pid = wait_for_pid_file(&guard_dead, Duration::from_secs(5));

    send_signal_to_pid("KILL", guard_dead_pid);
    assert!(wait_until(Duration::from_secs(5), || {
        !pid_is_live_non_zombie(guard_dead_pid)
    }));
    send_signal_to_pid("KILL", sup_dead);
    let _ = child_dead.wait();

    // Trigger the surviving leftover process to invoke `runleash run`!
    fs::write(&trigger_file, b"go\n").expect("write trigger");
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read_to_string(&rc_file)
                .ok()
                .is_some_and(|s| s.contains('\n'))
        }),
        "leftover process did not write inner exit code"
    );
    let leftover_rc = fs::read_to_string(&rc_file)
        .expect("read rc")
        .trim()
        .to_owned();
    assert_eq!(
        leftover_rc, "125",
        "leftover of dead run calling runleash run must exit 125"
    );
    assert!(
        !leftover_sentinel.exists(),
        "leftover must not start inner command"
    );

    // Clean up the dead run with a normal runleash run.
    let mut c_clean = Command::new(runleash);
    env.apply_to_command(&mut c_clean);
    let clean_out = c_clean
        .current_dir(workdir.path())
        .args(["run", "--", "true"])
        .output()
        .expect("clean dead run");
    assert_eq!(clean_out.status.code(), Some(0));

    // 4. Copied stale RUNLEASH_RUN_ID in an unrelated process re-execs cleanly with fresh RUN_ID
    //    and strips RUNLEASH_REEXEC from the workload!
    let fake_stale_id = "01COPIEDSTALE00000000000000";
    let mut c_copied = Command::new(runleash);
    env.apply_to_command(&mut c_copied);
    let out_copied = c_copied
        .current_dir(workdir.path())
        .env("RUNLEASH_RUN_ID", fake_stale_id)
        .args([
            "run",
            "--shell",
            "--",
            "echo RUN_ID=$RUNLEASH_RUN_ID REEXEC=[$RUNLEASH_REEXEC]",
        ])
        .output()
        .expect("run with copied stale marker");
    assert_eq!(
        out_copied.status.code(),
        Some(0),
        "copied stale marker must re-exec cleanly; stderr={}",
        String::from_utf8_lossy(&out_copied.stderr)
    );
    let copied_stdout = String::from_utf8_lossy(&out_copied.stdout);
    assert!(
        !copied_stdout.contains(fake_stale_id),
        "copied stale marker must be replaced with a fresh run ID, stdout={copied_stdout}"
    );
    assert!(
        copied_stdout.contains("REEXEC=[]"),
        "RUNLEASH_REEXEC must be stripped after re-exec arrival, stdout={copied_stdout}"
    );

    // 5. RUNLEASH_REEXEC=1 + stale RUNLEASH_RUN_ID exits 125 (re-exec loop guard).
    let loop_sentinel = workdir.path().join("reexec-loop-must-not-exist");
    let mut c_loop = Command::new(runleash);
    env.apply_to_command(&mut c_loop);
    let out_loop = c_loop
        .current_dir(workdir.path())
        .env("RUNLEASH_RUN_ID", fake_stale_id)
        .env("RUNLEASH_REEXEC", "1")
        .args([
            "run",
            "--shell",
            "--",
            &format!("touch '{}'", loop_sentinel.display()),
        ])
        .output()
        .expect("run with RUNLEASH_REEXEC=1");
    assert_eq!(
        out_loop.status.code(),
        Some(125),
        "stale marker with RUNLEASH_REEXEC=1 must exit 125; stderr={}",
        String::from_utf8_lossy(&out_loop.stderr)
    );
    assert!(
        !loop_sentinel.exists(),
        "re-exec loop guard must not start command"
    );
}

#[test]
fn m8_status_read_only_missing_dir_live_active_waiting_recent_receipt_missing_and_schema() {
    let workdir = TempDir::new().expect("workdir");
    let runleash = runleash_bin();

    // 1. Missing RUNLEASH_STATE_DIR: `status --json` succeeds, validates against schema,
    //    and MUST NOT create the missing state directory!
    let missing_state_root = TempDir::new().expect("missing parent");
    let missing_state = missing_state_root.path().join("does-not-exist-yet");
    let mut c_missing = Command::new(runleash);
    c_missing
        .current_dir(workdir.path())
        .env_remove("RUNLEASH_RUN_ID")
        .env_remove("RUNLEASH_REEXEC")
        .env("RUNLEASH_STATE_DIR", &missing_state)
        .env("RUNLEASH_CONFIG", "")
        .args(["status", "--json"]);
    let out_missing = c_missing.output().expect("status on missing dir");
    assert_eq!(
        out_missing.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_missing.stderr)
    );
    assert!(
        !missing_state.exists(),
        "runleash status must be strictly read-only and never create missing state dir"
    );
    let doc_missing: Value =
        serde_json::from_slice(&out_missing.stdout).expect("parse missing status json");
    validate_status_schema(&doc_missing);
    assert_eq!(doc_missing["active"].as_array().map(Vec::len), Some(0));
    assert_eq!(doc_missing["waiting"].as_array().map(Vec::len), Some(0));
    assert_eq!(doc_missing["recent"].as_array().map(Vec::len), Some(0));
    assert_eq!(doc_missing["orphaned"].as_array().map(Vec::len), Some(0));

    // 2. Live active + waiting + recent + RECEIPT_MISSING + terminal control escaping.
    let env = TestEnv::with_config(m8_single_slot_config()).expect("env");

    // 2a. Normal finished run.
    let mut c_ok = Command::new(runleash);
    env.apply_to_command(&mut c_ok);
    let out_ok = c_ok
        .current_dir(workdir.path())
        .args(["run", "--label", "good-job", "--", "true"])
        .output()
        .expect("run good-job");
    assert_eq!(out_ok.status.code(), Some(0));

    // 2b. Finished run whose receipt could not be stored (RECEIPT_MISSING) + ESC in label.
    let mut c_miss = Command::new(runleash);
    env.apply_to_command(&mut c_miss);
    let out_miss = c_miss
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_FAULT", "fail_receipt_write")
        .args(["run", "--label", "esc\x1b[31mjob", "--", "true"])
        .output()
        .expect("run fail_receipt_write");
    assert_eq!(out_miss.status.code(), Some(0));

    // 2c. A subsequent run must NOT turn the finished RECEIPT_MISSING run into supervisor_lost!
    let mut c_follow = Command::new(runleash);
    env.apply_to_command(&mut c_follow);
    let out_follow = c_follow
        .current_dir(workdir.path())
        .args(["run", "--label", "after-missing", "--", "true"])
        .output()
        .expect("run follow-up");
    assert_eq!(out_follow.status.code(), Some(0));

    // 2d. Start 1 active run holding the only slot + 1 waiter queued behind it.
    let ready_active = workdir.path().join("active.ready");
    let mut c_act = Command::new(runleash);
    env.apply_to_command(&mut c_act);
    let mut child_act = c_act
        .current_dir(workdir.path())
        .env("RUNLEASH_TEST_SUPERVISOR_READY_FILE", &ready_active)
        .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
        .args([
            "run",
            "--label",
            "live-active",
            "--",
            fixture_bin(),
            "process",
            "--alloc-mib",
            "1",
        ])
        .spawn()
        .expect("spawn active run");
    let (sup_act_pid, _leader_act_pid, active_run_id, _tmp_act) =
        wait_for_ready_file(&ready_active, Duration::from_secs(5));

    let mut c_wait = Command::new(runleash);
    env.apply_to_command(&mut c_wait);
    let mut child_wait = c_wait
        .current_dir(workdir.path())
        .args(["run", "--label", "queued-waiter", "--", "true"])
        .spawn()
        .expect("spawn waiter");

    // Wait until the waiter's ticket appears in `queue/`.
    let queue_dir = env.state_dir().join("queue");
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read_dir(&queue_dir)
                .map(|it| {
                    it.flatten().any(|entry| {
                        let name = entry.file_name();
                        let s = name.to_string_lossy();
                        !s.starts_with(".tmp.") && s.ends_with(".json")
                    })
                })
                .unwrap_or(false)
        }),
        "waiter ticket did not appear in queue/"
    );

    // Inspect `status --json` and `status` while active + waiting are live!
    let mut c_st_json = Command::new(runleash);
    env.apply_to_command(&mut c_st_json);
    let st_json_out = c_st_json
        .current_dir(workdir.path())
        .args(["status", "--json", "--recent", "10"])
        .output()
        .expect("status --json live");
    assert_eq!(
        st_json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&st_json_out.stderr)
    );
    let st_doc: Value =
        serde_json::from_slice(&st_json_out.stdout).expect("parse live status json");
    validate_status_schema(&st_doc);

    assert_eq!(st_doc["system"]["slots"]["active"], 1);
    assert_eq!(st_doc["system"]["slots"]["total"], 1);
    assert_eq!(st_doc["system"]["slots"]["waiting"], 1);
    let active_arr = st_doc["active"].as_array().expect("active array");
    assert_eq!(active_arr.len(), 1);
    assert_eq!(active_arr[0]["run_id"], active_run_id);
    assert_eq!(active_arr[0]["label"], "live-active");

    let waiting_arr = st_doc["waiting"].as_array().expect("waiting array");
    assert_eq!(waiting_arr.len(), 1);
    assert_eq!(waiting_arr[0]["position"], 1);
    assert_eq!(waiting_arr[0]["label"], "queued-waiter");

    let recent_arr = st_doc["recent"].as_array().expect("recent array");
    assert_eq!(recent_arr.len(), 3, "expected 3 recent runs: {st_doc}");
    assert!(
        recent_arr
            .iter()
            .any(|r| r["receipt_missing"] == true && r["outcome"].is_null()),
        "finished run without receipt must appear in recent as receipt_missing=true: {st_doc}"
    );
    assert_eq!(st_doc["orphaned"].as_array().map(Vec::len), Some(0));

    // Check human status rendering + section 5.9 terminal control escaping!
    let mut c_st_human = Command::new(runleash);
    env.apply_to_command(&mut c_st_human);
    let st_human_out = c_st_human
        .current_dir(workdir.path())
        .args(["status", "--recent", "10"])
        .output()
        .expect("status human live");
    assert_eq!(st_human_out.status.code(), Some(0));
    let human = String::from_utf8_lossy(&st_human_out.stdout);
    assert!(human.contains("ACTIVE (1 of 1 slots)"), "human:\n{human}");
    assert!(human.contains("WAITING (1)"), "human:\n{human}");
    assert!(human.contains("RECENT"), "human:\n{human}");
    assert!(human.contains("RECEIPT_MISSING"), "human:\n{human}");
    assert!(
        !human.contains('\x1b'),
        "raw terminal escape byte leaked into status output:\n{human}"
    );
    assert!(
        human.contains("esc\\x1b[31mjob"),
        "expected escaped label in status output:\n{human}"
    );

    // Cleanly stop active run with SIGTERM and let waiter complete.
    send_signal_to_pid("TERM", sup_act_pid);
    let _ = child_act.wait();
    let wait_status = child_wait.wait().expect("waiter exit");
    assert_eq!(wait_status.code(), Some(0));
}

#[test]
fn run_unwritable_state_dir_exits_125_with_sandbox_diagnostic() {
    let env = TestEnv::new().expect("create isolated test env");
    let workdir = TempDir::new().expect("create workdir");
    let ro_parent = TempDir::new().expect("create ro parent");
    let blocked_state = ro_parent.path().join("state");
    let marker = workdir.path().join("workload-ran");

    fs::set_permissions(ro_parent.path(), fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 ro_parent");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.env("RUNLEASH_STATE_DIR", &blocked_state);
    let out = cmd
        .current_dir(workdir.path())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch '{}'", marker.display()),
        ])
        .output()
        .expect("run runleash with unwritable state_dir");

    let _ = fs::set_permissions(ro_parent.path(), fs::Permissions::from_mode(0o755));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "stderr:\n{stderr}");
    assert!(
        !marker.exists(),
        "workload must never run when state_dir is unwritable"
    );
    assert!(
        stderr.contains(&blocked_state.display().to_string()),
        "stderr must name blocked state_dir `{}`:\n{stderr}",
        blocked_state.display()
    );
    assert!(
        stderr.contains("hook.mode = \"observe\""),
        "stderr must mention hook.mode = \"observe\":\n{stderr}"
    );
}

#[test]
fn run_unwritable_tmp_root_exits_125_with_sandbox_diagnostic() {
    let env = TestEnv::new().expect("create isolated test env");
    let workdir = TempDir::new().expect("create workdir");
    // Short path under `/tmp` satisfies the 60-byte Unix socket headroom check on both Linux and macOS.
    let ro_tmp = tempfile::Builder::new()
        .prefix("rl")
        .tempdir_in("/tmp")
        .expect("create short tmp_root");
    let resolved_tmp = fs::canonicalize(ro_tmp.path()).expect("canonicalize tmp_root");
    let marker = workdir.path().join("workload-ran");

    let cfg_path = workdir.path().join("global.toml");
    fs::write(
        &cfg_path,
        format!(
            "version = 1\n\n[run]\ntmp_root = \"{}\"\n",
            resolved_tmp.display()
        ),
    )
    .expect("write global config");

    fs::set_permissions(&resolved_tmp, fs::Permissions::from_mode(0o555))
        .expect("chmod 0555 tmp_root");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.env("RUNLEASH_CONFIG", &cfg_path);
    let out = cmd
        .current_dir(workdir.path())
        .args([
            "run",
            "--",
            "/bin/sh",
            "-c",
            &format!("touch '{}'", marker.display()),
        ])
        .output()
        .expect("run runleash with unwritable tmp_root");

    let _ = fs::set_permissions(&resolved_tmp, fs::Permissions::from_mode(0o755));

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(125), "stderr:\n{stderr}");
    assert!(
        !marker.exists(),
        "workload must never run when tmp_root is unwritable"
    );
    assert!(
        stderr.contains(&resolved_tmp.display().to_string()),
        "stderr must name blocked tmp_root `{}`:\n{stderr}",
        resolved_tmp.display()
    );
    assert!(
        stderr.contains("hook.mode = \"observe\""),
        "stderr must mention hook.mode = \"observe\":\n{stderr}"
    );
}
