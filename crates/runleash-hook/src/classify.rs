//! Heavy vs light command classifier (section 3.8.4; implemented in Milestone 5).

use runleash_core::config::HookConfig;

/// Result of classifying a shell command string.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Classification {
    Light,
    Heavy,
}

/// Classifies a command string as heavy or light.
#[must_use]
pub fn classify_command(_command: &str, _config: &HookConfig) -> Classification {
    Classification::Light
}
