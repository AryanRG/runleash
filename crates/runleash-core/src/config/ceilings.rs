//! Policy ceiling enforcement stubs (implemented in Milestone 1).

use crate::config::{Config, ConfigError, PolicyConfig};

/// Warning emitted when a project config value is clamped to a global policy ceiling.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CeilingWarning {
    pub key: String,
    pub message: String,
}

/// Validates and clamps effective configuration against global `[policy]` ceilings.
pub fn enforce_ceilings(
    _config: &mut Config,
    _policy: &PolicyConfig,
) -> Result<Vec<CeilingWarning>, ConfigError> {
    Err(ConfigError::Unsupported)
}
