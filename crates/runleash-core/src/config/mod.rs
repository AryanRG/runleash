//! Configuration model, parsing, precedence merging, policy ceilings, and source tracking
//! (section 3.7 of `docs/design.md`).

pub mod ceilings;
pub mod merge;
pub mod parse;
pub mod sources;

use core::fmt;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use merge::{
    ConfigWarning, EnvOverrides, FlagOverrides, ResolvedConfig, resolve_config,
    resolve_config_for_ram,
};
pub use sources::{ALL_CONFIG_KEYS, ConfigSource, ConfigSources, SourcedValue};

/// Supported configuration file schema version.
pub const CONFIG_VERSION: u32 = 1;

/// Action taken when the log file reaches `run.log_cap`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnLogCap {
    #[default]
    Truncate,
    Kill,
}

impl OnLogCap {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Truncate => "truncate",
            Self::Kill => "kill",
        }
    }
}

impl fmt::Display for OnLogCap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Thread cap mode for `run.threads`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadsSetting {
    #[default]
    Auto,
    Off,
    Fixed(usize),
}

impl fmt::Display for ThreadsSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("off"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

/// Output routing mode for `run.output`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputMode {
    Stream,
    Log,
    #[default]
    Both,
}

impl OutputMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stream => "stream",
            Self::Log => "log",
            Self::Both => "both",
        }
    }
}

impl fmt::Display for OutputMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Private temporary directory root configuration for `run.tmp_root`.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TmpRoot {
    #[default]
    Auto,
    Path(PathBuf),
}

impl fmt::Display for TmpRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Path(path) => write!(f, "{}", path.to_string_lossy()),
        }
    }
}

/// Maximum concurrent agents setting for `check.max_agents`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxAgents {
    #[default]
    Auto,
    Fixed(usize),
}

impl fmt::Display for MaxAgents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

/// Maximum swap threshold setting for `check.max_swap`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaxSwap {
    #[default]
    Auto,
    Bytes(u64),
}

impl fmt::Display for MaxSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Bytes(b) => f.write_str(&crate::units::format_size(*b)),
        }
    }
}

/// Operating mode for `runleash hook pre-tool-use`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookMode {
    #[default]
    Steer,
    Observe,
    Off,
}

impl HookMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Steer => "steer",
            Self::Observe => "observe",
            Self::Off => "off",
        }
    }
}

impl fmt::Display for HookMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `[slots]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SlotsConfig {
    pub count: usize,
}

/// `[run.grace]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct GraceConfig {
    pub interrupt: Duration,
    pub terminate: Duration,
    pub kill: Duration,
}

impl Default for GraceConfig {
    fn default() -> Self {
        Self {
            interrupt: Duration::from_secs(2),
            terminate: Duration::from_secs(3),
            kill: Duration::from_secs(5),
        }
    }
}

/// `[run]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RunConfig {
    pub memory_bytes: u64,
    /// `None` (or `Duration::ZERO` in input) means unlimited timeout.
    pub timeout: Option<Duration>,
    /// `Duration::ZERO` means try once without waiting.
    pub queue_timeout: Duration,
    pub disk_floor_bytes: u64,
    pub log_cap_bytes: u64,
    pub on_log_cap: OnLogCap,
    pub threads: ThreadsSetting,
    pub output: OutputMode,
    pub sample_interval: Duration,
    pub tmp_root: TmpRoot,
    pub grace: GraceConfig,
    pub env: BTreeMap<String, String>,
}

/// `[policy]` hard ceiling table (global config only).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub max_memory_bytes: u64,
    pub max_timeout: Duration,
    pub min_disk_floor_bytes: u64,
    pub allow_project_env: bool,
}

/// `[check]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CheckConfig {
    pub max_agents: MaxAgents,
    pub max_swap: MaxSwap,
    pub agent_names: Vec<String>,
}

/// `[prune]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct PruneConfig {
    pub older_than: Duration,
    pub min_size_bytes: u64,
    pub keep: Vec<PathBuf>,
    pub consumer_roots: Vec<PathBuf>,
}

/// `[hook]` configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct HookConfig {
    pub mode: HookMode,
    pub extra_heavy: Vec<String>,
    pub never_heavy: Vec<String>,
}

/// `[receipts]` retention configuration table.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ReceiptsConfig {
    pub keep_runs: usize,
    pub keep_days: u32,
    pub max_total_logs_bytes: u64,
    pub record_args: bool,
}

/// Complete effective configuration for `runleash` (section 3.7.2).
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Config {
    pub version: u32,
    pub slots: SlotsConfig,
    pub run: RunConfig,
    pub policy: PolicyConfig,
    pub check: CheckConfig,
    pub prune: PruneConfig,
    pub hook: HookConfig,
    pub receipts: ReceiptsConfig,
}

impl Config {
    /// Derives machine-default configuration from the smallest memory scope total
    /// in bytes (sections 3.4 and 3.7.2).
    #[must_use]
    pub fn defaults_for_ram_bytes(ram_bytes: u64) -> Self {
        const GIB: u64 = 1024 * 1024 * 1024;
        const MIB: u64 = 1024 * 1024;

        let slots_u64 = (ram_bytes.saturating_add(4 * GIB) / (8 * GIB)).clamp(1, 4);
        let slots = usize::try_from(slots_u64).unwrap_or(1);

        let budget = ram_bytes / 2;
        let default_max_memory = (ram_bytes / 4).saturating_mul(3);

        Self {
            version: CONFIG_VERSION,
            slots: SlotsConfig { count: slots },
            run: RunConfig {
                memory_bytes: budget / slots_u64,
                timeout: Some(Duration::from_secs(30 * 60)),
                queue_timeout: Duration::from_secs(30 * 60),
                disk_floor_bytes: 10 * GIB,
                log_cap_bytes: 64 * MIB,
                on_log_cap: OnLogCap::Truncate,
                threads: ThreadsSetting::Auto,
                output: OutputMode::Both,
                sample_interval: Duration::from_millis(500),
                tmp_root: TmpRoot::Auto,
                grace: GraceConfig::default(),
                env: BTreeMap::new(),
            },
            policy: PolicyConfig {
                max_memory_bytes: default_max_memory,
                max_timeout: Duration::from_secs(2 * 60 * 60),
                min_disk_floor_bytes: 5 * GIB,
                allow_project_env: false,
            },
            check: CheckConfig {
                max_agents: MaxAgents::Auto,
                max_swap: MaxSwap::Auto,
                agent_names: vec![
                    "claude".to_owned(),
                    "codex".to_owned(),
                    "cursor-agent".to_owned(),
                    "gemini".to_owned(),
                    "opencode".to_owned(),
                    "aider".to_owned(),
                ],
            },
            prune: PruneConfig {
                older_than: Duration::from_secs(7 * 24 * 60 * 60),
                min_size_bytes: MIB,
                keep: Vec::new(),
                consumer_roots: Vec::new(),
            },
            hook: HookConfig {
                mode: HookMode::Steer,
                extra_heavy: Vec::new(),
                never_heavy: Vec::new(),
            },
            receipts: ReceiptsConfig {
                keep_runs: 200,
                keep_days: 14,
                max_total_logs_bytes: GIB,
                record_args: true,
            },
        }
    }
}

/// Configuration loading or validation error.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConfigError {
    Unsupported,
    Parse(String),
    UnknownKey {
        key: String,
        suggestion: Option<String>,
    },
    InvalidValue {
        key: String,
        message: String,
    },
    DisallowedProjectKey {
        key: String,
    },
    CeilingExceeded {
        key: String,
        message: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported => f.write_str("config operation not yet implemented"),
            Self::Parse(msg) => write!(f, "config parse error: {msg}"),
            Self::UnknownKey { key, suggestion } => match suggestion {
                Some(s) => write!(f, "unknown config key `{key}` (did you mean `{s}`?)"),
                None => write!(f, "unknown config key `{key}`"),
            },
            Self::InvalidValue { key, message } => {
                write!(f, "invalid config value for `{key}`: {message}")
            }
            Self::DisallowedProjectKey { key } => {
                write!(f, "key `{key}` is not allowed in project runleash.toml")
            }
            Self::CeilingExceeded { key, message } => {
                write!(f, "policy ceiling exceeded for `{key}`: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_spec_ram_table() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let c8 = Config::defaults_for_ram_bytes(8 * GIB);
        assert_eq!(c8.slots.count, 1);
        assert_eq!(c8.run.memory_bytes, 4 * GIB);

        let c16 = Config::defaults_for_ram_bytes(16 * GIB);
        assert_eq!(c16.slots.count, 2);
        assert_eq!(c16.run.memory_bytes, 4 * GIB);

        // Round the ratio only once, at the 12 GiB midpoint (section 3.7.2).
        assert_eq!(Config::defaults_for_ram_bytes(12 * GIB - 1).slots.count, 1);
        assert_eq!(Config::defaults_for_ram_bytes(12 * GIB).slots.count, 2);
        let c15_5 = Config::defaults_for_ram_bytes(15 * GIB + GIB / 2);
        assert_eq!(c15_5.slots.count, 2);

        let c32 = Config::defaults_for_ram_bytes(32 * GIB);
        assert_eq!(c32.slots.count, 4);
        assert_eq!(c32.run.memory_bytes, 4 * GIB);

        let c64 = Config::defaults_for_ram_bytes(64 * GIB);
        assert_eq!(c64.slots.count, 4);
        assert_eq!(c64.run.memory_bytes, 8 * GIB);
    }
}
