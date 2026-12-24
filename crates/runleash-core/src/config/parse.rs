//! Configuration TOML parser stubs (implemented in Milestone 1).

use crate::config::ConfigError;

/// Raw parsed representation of a global configuration file.
#[derive(Clone, Debug, Default)]
pub struct RawGlobalConfig {
    pub version: Option<u32>,
}

/// Raw parsed representation of a project configuration file.
#[derive(Clone, Debug, Default)]
pub struct RawProjectConfig {
    pub version: Option<u32>,
}

/// Parses a global `runleash.toml` document.
pub fn parse_global_toml(_input: &str) -> Result<RawGlobalConfig, ConfigError> {
    Err(ConfigError::Unsupported)
}

/// Parses a project `runleash.toml` document, rejecting disallowed keys.
pub fn parse_project_toml(_input: &str) -> Result<RawProjectConfig, ConfigError> {
    Err(ConfigError::Unsupported)
}
