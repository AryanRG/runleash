//! Check the files users copy against the same parser and hook generator as the CLI.

use std::collections::BTreeMap;
use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use runleash_core::config::parse::parse_global_toml;
use runleash_core::config::{CONFIG_VERSION, Config, EnvOverrides, FlagOverrides, resolve_config};
use runleash_hook::lexer::shell_quote_if_needed;
use runleash_testkit::env::TestEnv;
use serde_json::Value;

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

#[test]
fn all_global_presets_resolve_without_warnings() -> Result<(), Box<dyn Error>> {
    const GIB: u64 = 1024 * 1024 * 1024;
    let dir = examples_dir();
    let mut ram_gib = BTreeMap::from([
        (dir.join("ci-runner.toml"), 4),
        (dir.join("linux-workstation.toml"), 32),
        (dir.join("macbook-16gb.toml"), 16),
    ]);
    let env = TestEnv::new()?;

    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension() != Some(OsStr::new("toml")) {
            continue;
        }

        // Validate new presets automatically and catch missing ones below.
        let ram = ram_gib.remove(&path).unwrap_or(16);
        let defaults = Config::defaults_for_ram_bytes(ram * GIB);
        let file = path.display();
        let text = fs::read_to_string(&path)?;
        let raw = parse_global_toml(&text).map_err(|e| format!("{file}: {e}"))?;
        assert_eq!(raw.version, Some(CONFIG_VERSION), "{file}");
        let resolved = resolve_config(
            &defaults,
            Some((&path, &raw)),
            None,
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            Some(env.fake_home_dir()),
        )
        .map_err(|e| format!("{file}: {e}"))?;
        let warnings = resolved.warnings;
        assert!(warnings.is_empty(), "{file}: {warnings:?}");
    }

    assert!(ram_gib.is_empty(), "missing example presets: {ram_gib:?}");
    Ok(())
}

#[test]
fn claude_code_example_matches_print_config() -> Result<(), Box<dyn Error>> {
    let file = examples_dir().join("claude-code-hook.json");
    let mut settings: Value = serde_json::from_slice(&fs::read(file)?)?;
    let hook = &mut settings["hooks"]["PreToolUse"][0]["hooks"][0];
    let args = "hook pre-tool-use --agent claude";
    let expected = format!("/opt/homebrew/bin/runleash {args}");
    assert_eq!(hook["command"], expected);

    let binary = env!("CARGO_BIN_EXE_runleash");
    let env = TestEnv::new()?;
    let mut cmd = Command::new(binary);
    env.apply_to_command(&mut cmd);
    let output = cmd
        .current_dir(env.root_dir())
        .args(["hook", "print-config", "--agent", "claude"])
        .output()?;
    assert!(output.status.success(), "{output:?}");
    let generated: Value = serde_json::from_slice(&output.stdout)?;

    // Only the installation path should differ from the generated settings.
    let path = shell_quote_if_needed(binary);
    hook["command"] = Value::String(format!("{path} {args}"));
    assert_eq!(settings, generated);
    Ok(())
}
