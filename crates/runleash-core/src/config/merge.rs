//! Configuration precedence merging stubs (implemented in Milestone 1).

use crate::config::parse::{RawGlobalConfig, RawProjectConfig};
use crate::config::{Config, ConfigError};

/// Environment variable overrides for `runleash`.
#[derive(Clone, Debug, Default)]
pub struct EnvOverrides {
    pub memory: Option<String>,
    pub timeout: Option<String>,
    pub queue_timeout: Option<String>,
    pub disk_floor: Option<String>,
    pub threads: Option<String>,
}

/// Merges defaults, global config, project config, and environment overrides.
pub fn merge_configs(
    _defaults: &Config,
    _global: Option<&RawGlobalConfig>,
    _project: Option<&RawProjectConfig>,
    _env: &EnvOverrides,
) -> Result<Config, ConfigError> {
    Err(ConfigError::Unsupported)
}
