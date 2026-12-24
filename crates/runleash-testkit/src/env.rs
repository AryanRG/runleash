//! Isolated test environment helper (section 7.3).
//!
//! Every test that invokes the `runleash` binary must configure its `Command` through
//! `TestEnv`, which strips all inherited `RUNLEASH_*` environment variables and sets
//! isolated `RUNLEASH_STATE_DIR` and `RUNLEASH_CONFIG` paths inside a temporary directory.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;

/// Isolated temporary directory holding test state, config, and fake home directory.
#[derive(Debug)]
pub struct TestEnv {
    root: TempDir,
    state_dir: PathBuf,
    fake_home: PathBuf,
    config_file: Option<PathBuf>,
}

impl TestEnv {
    /// Creates an isolated environment with `RUNLEASH_CONFIG=""` (no global config).
    ///
    /// Leaves `state_dir` uncreated so first-run state-directory creation (mode `0700`)
    /// can be tested.
    pub fn new() -> io::Result<Self> {
        let root = TempDir::new()?;
        let state_dir = root.path().join("state");
        let fake_home = root.path().join("home");
        fs::create_dir_all(&fake_home)?;
        Ok(Self {
            root,
            state_dir,
            fake_home,
            config_file: None,
        })
    }

    /// Creates an isolated environment with an explicit global config file written to disk.
    pub fn with_config(toml_content: &str) -> io::Result<Self> {
        let mut env = Self::new()?;
        let cfg = env.root.path().join("runleash.toml");
        fs::write(&cfg, toml_content)?;
        env.config_file = Some(cfg);
        Ok(env)
    }

    /// Root temporary directory owned by this test.
    #[must_use]
    pub fn root_dir(&self) -> &Path {
        self.root.path()
    }

    /// Isolated `RUNLEASH_STATE_DIR` path (not pre-created on disk).
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Isolated fake `HOME` directory.
    #[must_use]
    pub fn fake_home_dir(&self) -> &Path {
        &self.fake_home
    }

    /// Value assigned to `RUNLEASH_CONFIG` (`""` when no config file is configured).
    #[must_use]
    pub fn config_env_value(&self) -> OsString {
        match &self.config_file {
            Some(path) => path.as_os_str().to_os_string(),
            None => OsString::new(),
        }
    }

    /// Writes a config file inside the fake home directory's `.config/runleash/runleash.toml`
    /// so tests can prove `TestEnv` isolates binaries from user home config.
    pub fn write_fake_home_config(&self, content: &str) -> io::Result<PathBuf> {
        let dir = self.fake_home.join(".config").join("runleash");
        fs::create_dir_all(&dir)?;
        let path = dir.join("runleash.toml");
        fs::write(&path, content)?;
        Ok(path)
    }

    /// Strips all inherited `RUNLEASH_*` environment variables from `cmd` and applies
    /// isolated `RUNLEASH_STATE_DIR`, `RUNLEASH_CONFIG`, and `HOME`.
    pub fn apply_to_command<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        for (key, _) in std::env::vars_os() {
            if let Some(key_str) = key.to_str() {
                if key_str.starts_with("RUNLEASH_") {
                    cmd.env_remove(&key);
                }
            }
        }
        cmd.env("RUNLEASH_STATE_DIR", &self.state_dir)
            .env("RUNLEASH_CONFIG", self.config_env_value())
            .env("HOME", &self.fake_home)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_env_isolates_state_and_config() {
        let env = TestEnv::new().unwrap();
        assert!(!env.state_dir().exists());
        assert!(env.state_dir().starts_with(env.root_dir()));
        assert!(env.fake_home_dir().is_dir());
        assert_eq!(env.config_env_value(), OsString::new());

        let invalid_home_cfg = env.write_fake_home_config("not valid toml = = =").unwrap();
        assert!(invalid_home_cfg.is_file());

        let mut cmd = Command::new("/bin/true");
        env.apply_to_command(&mut cmd);
        let envs: Vec<(OsString, Option<OsString>)> = cmd
            .get_envs()
            .map(|(k, v)| (k.to_os_string(), v.map(std::ffi::OsStr::to_os_string)))
            .collect();
        assert!(envs.iter().any(|(k, v)| {
            k == "RUNLEASH_STATE_DIR" && v.as_deref() == Some(env.state_dir().as_os_str())
        }));
        assert!(
            envs.iter()
                .any(|(k, v)| k == "RUNLEASH_CONFIG"
                    && v.as_deref() == Some(std::ffi::OsStr::new("")))
        );
    }
}
