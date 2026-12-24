//! Policy ceiling enforcement (section 3.7.1).
//!
//! The global `[policy]` table defines hard ceilings:
//! - `policy.max_memory` caps `run.memory`.
//! - `policy.max_timeout` caps `run.timeout`. A timeout of `0` (`None`) means unlimited,
//!   so it is always beyond any configured `max_timeout` and is checked before comparing
//!   numeric durations.
//! - `policy.min_disk_floor` sets a floor for `run.disk_floor`.
//!
//! A project (or machine-default) value beyond a ceiling is clamped with a warning.
//! A flag, environment variable, or explicit global value beyond a ceiling is a config error.

use crate::config::{Config, ConfigError, ConfigSource, ConfigSources, PolicyConfig};
use crate::units::{format_duration, format_size};

/// Warning emitted when a config value is clamped to a global policy ceiling.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CeilingWarning {
    pub key: String,
    pub message: String,
}

/// Clamps effective configuration against global `[policy]` ceilings without source context.
///
/// Use [`enforce_ceilings_with_sources`] during config resolution so env/flag/global
/// violations return [`ConfigError::CeilingExceeded`] while project/default values clamp.
pub fn enforce_ceilings(
    config: &mut Config,
    policy: &PolicyConfig,
) -> Result<Vec<CeilingWarning>, ConfigError> {
    let mut synthetic_sources = ConfigSources::default();
    enforce_ceilings_with_sources(config, &mut synthetic_sources, policy)
}

/// Validates and clamps effective configuration against global `[policy]` ceilings,
/// distinguishing project/default values (clamped with a warning) from global/env/flag
/// values (returned as [`ConfigError::CeilingExceeded`]).
pub fn enforce_ceilings_with_sources(
    config: &mut Config,
    sources: &mut ConfigSources,
    policy: &PolicyConfig,
) -> Result<Vec<CeilingWarning>, ConfigError> {
    let mut warnings = Vec::new();

    // 1. run.memory <= policy.max_memory
    if config.run.memory_bytes > policy.max_memory_bytes {
        let requested = format_size(config.run.memory_bytes);
        let limit = format_size(policy.max_memory_bytes);
        if source_should_clamp(&sources.run_memory) {
            config.run.memory_bytes = policy.max_memory_bytes;
            sources.run_memory = ConfigSource::ClampedByPolicy;
            warnings.push(CeilingWarning {
                key: "run.memory".to_owned(),
                message: format!(
                    "requested memory {requested} exceeds policy.max_memory ({limit}); clamped to {limit}"
                ),
            });
        } else {
            return Err(ConfigError::CeilingExceeded {
                key: "run.memory".to_owned(),
                message: format!(
                    "requested memory {requested} (from {}) exceeds policy.max_memory ({limit})",
                    sources.run_memory
                ),
            });
        }
    }

    // 2. run.timeout <= policy.max_timeout.
    // Section 3.7.1: A timeout of 0 (None) means unlimited, so handle it BEFORE comparing numbers.
    match config.run.timeout {
        None => {
            let limit = format_duration(policy.max_timeout);
            if source_should_clamp(&sources.run_timeout) {
                config.run.timeout = Some(policy.max_timeout);
                sources.run_timeout = ConfigSource::ClampedByPolicy;
                warnings.push(CeilingWarning {
                    key: "run.timeout".to_owned(),
                    message: format!(
                        "unlimited timeout (0) exceeds policy.max_timeout ({limit}); clamped to {limit}"
                    ),
                });
            } else {
                return Err(ConfigError::CeilingExceeded {
                    key: "run.timeout".to_owned(),
                    message: format!(
                        "unlimited timeout (0) (from {}) exceeds policy.max_timeout ({limit})",
                        sources.run_timeout
                    ),
                });
            }
        }
        Some(dur) if dur > policy.max_timeout => {
            let requested = format_duration(dur);
            let limit = format_duration(policy.max_timeout);
            if source_should_clamp(&sources.run_timeout) {
                config.run.timeout = Some(policy.max_timeout);
                sources.run_timeout = ConfigSource::ClampedByPolicy;
                warnings.push(CeilingWarning {
                    key: "run.timeout".to_owned(),
                    message: format!(
                        "requested timeout {requested} exceeds policy.max_timeout ({limit}); clamped to {limit}"
                    ),
                });
            } else {
                return Err(ConfigError::CeilingExceeded {
                    key: "run.timeout".to_owned(),
                    message: format!(
                        "requested timeout {requested} (from {}) exceeds policy.max_timeout ({limit})",
                        sources.run_timeout
                    ),
                });
            }
        }
        Some(_) => {}
    }

    // 3. run.disk_floor >= policy.min_disk_floor
    if config.run.disk_floor_bytes < policy.min_disk_floor_bytes {
        let requested = format_size(config.run.disk_floor_bytes);
        let floor = format_size(policy.min_disk_floor_bytes);
        if source_should_clamp(&sources.run_disk_floor) {
            config.run.disk_floor_bytes = policy.min_disk_floor_bytes;
            sources.run_disk_floor = ConfigSource::ClampedByPolicy;
            warnings.push(CeilingWarning {
                key: "run.disk_floor".to_owned(),
                message: format!(
                    "requested disk_floor {requested} is below policy.min_disk_floor ({floor}); raised to {floor}"
                ),
            });
        } else {
            return Err(ConfigError::CeilingExceeded {
                key: "run.disk_floor".to_owned(),
                message: format!(
                    "requested disk_floor {requested} (from {}) is below policy.min_disk_floor ({floor})",
                    sources.run_disk_floor
                ),
            });
        }
    }

    Ok(warnings)
}

fn source_should_clamp(source: &ConfigSource) -> bool {
    matches!(
        source,
        ConfigSource::Default | ConfigSource::ProjectFile(_) | ConfigSource::ClampedByPolicy
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn project_values_beyond_ceilings_are_clamped_with_warnings() {
        let mut cfg = Config::defaults_for_ram_bytes(16 * GIB);
        let policy = cfg.policy.clone();
        let mut sources = ConfigSources::default();

        cfg.run.memory_bytes = 20 * GIB;
        sources.run_memory = ConfigSource::ProjectFile(PathBuf::from("/repo/runleash.toml"));

        cfg.run.timeout = None; // unlimited (0)
        sources.run_timeout = ConfigSource::ProjectFile(PathBuf::from("/repo/runleash.toml"));

        cfg.run.disk_floor_bytes = GIB;
        sources.run_disk_floor = ConfigSource::ProjectFile(PathBuf::from("/repo/runleash.toml"));

        let warnings = enforce_ceilings_with_sources(&mut cfg, &mut sources, &policy).unwrap();
        assert_eq!(warnings.len(), 3);
        assert_eq!(cfg.run.memory_bytes, policy.max_memory_bytes);
        assert_eq!(cfg.run.timeout, Some(policy.max_timeout));
        assert_eq!(cfg.run.disk_floor_bytes, policy.min_disk_floor_bytes);
        assert_eq!(sources.run_memory, ConfigSource::ClampedByPolicy);
        assert_eq!(sources.run_timeout, ConfigSource::ClampedByPolicy);
        assert_eq!(sources.run_disk_floor, ConfigSource::ClampedByPolicy);
    }

    #[test]
    fn env_and_flag_values_beyond_ceilings_return_errors() {
        let base = Config::defaults_for_ram_bytes(16 * GIB);
        let policy = base.policy.clone();

        // Env memory > max_memory
        let mut cfg = base.clone();
        let mut sources = ConfigSources::default();
        cfg.run.memory_bytes = 16 * GIB;
        sources.run_memory = ConfigSource::Env("RUNLEASH_MEMORY".to_owned());
        assert!(matches!(
            enforce_ceilings_with_sources(&mut cfg, &mut sources, &policy),
            Err(ConfigError::CeilingExceeded { key, .. }) if key == "run.memory"
        ));

        // Flag unlimited timeout (0) > max_timeout
        let mut cfg = base.clone();
        let mut sources = ConfigSources::default();
        cfg.run.timeout = None;
        sources.run_timeout = ConfigSource::Flag("--timeout".to_owned());
        assert!(matches!(
            enforce_ceilings_with_sources(&mut cfg, &mut sources, &policy),
            Err(ConfigError::CeilingExceeded { key, .. }) if key == "run.timeout"
        ));

        // Env finite timeout > max_timeout
        let mut cfg = base.clone();
        let mut sources = ConfigSources::default();
        cfg.run.timeout = Some(Duration::from_secs(3 * 3600));
        sources.run_timeout = ConfigSource::Env("RUNLEASH_TIMEOUT".to_owned());
        assert!(matches!(
            enforce_ceilings_with_sources(&mut cfg, &mut sources, &policy),
            Err(ConfigError::CeilingExceeded { key, .. }) if key == "run.timeout"
        ));

        // Flag disk_floor < min_disk_floor
        let mut cfg = base;
        let mut sources = ConfigSources::default();
        cfg.run.disk_floor_bytes = 0;
        sources.run_disk_floor = ConfigSource::Flag("--disk-floor".to_owned());
        assert!(matches!(
            enforce_ceilings_with_sources(&mut cfg, &mut sources, &policy),
            Err(ConfigError::CeilingExceeded { key, .. }) if key == "run.disk_floor"
        ));
    }

    #[test]
    fn enforce_ceilings_without_sources_clamps_unlimited_timeout() {
        let mut cfg = Config::defaults_for_ram_bytes(16 * GIB);
        let policy = cfg.policy.clone();
        cfg.run.timeout = None;
        let warnings = enforce_ceilings(&mut cfg, &policy).unwrap();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].key, "run.timeout");
        assert_eq!(cfg.run.timeout, Some(policy.max_timeout));
    }
}
