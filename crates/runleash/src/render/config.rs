//! Output renderer for `runleash config` (implemented in Milestone 1).

use runleash_core::config::Config;

/// Formats effective configuration for `runleash config show`.
#[must_use]
pub fn format_config_human(config: &Config) -> String {
    format!(
        "version = {}\nslots.count = {}\n",
        config.version, config.slots.count
    )
}
