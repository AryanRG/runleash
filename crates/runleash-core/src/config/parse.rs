//! Configuration TOML parser with strict key validation and typo suggestions (section 3.7).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use toml::Value;

use crate::config::{
    CONFIG_VERSION, ConfigError, HookMode, MaxAgents, MaxSwap, OnLogCap, OutputMode,
    ThreadsSetting, TmpRoot,
};
use crate::units::{parse_duration, parse_size};

/// Raw parsed representation of `[slots]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawSlotsConfig {
    pub count: Option<usize>,
}

/// Raw parsed representation of `[run.grace]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawGraceConfig {
    pub interrupt: Option<Duration>,
    pub terminate: Option<Duration>,
    pub kill: Option<Duration>,
}

/// Raw parsed representation of `[run]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawRunConfig {
    pub memory_bytes: Option<u64>,
    /// Outer `None`: omitted. `Some(None)`: explicitly set to `0` (unlimited).
    /// `Some(Some(d))`: explicitly set to finite duration `d`.
    pub timeout: Option<Option<Duration>>,
    pub queue_timeout: Option<Duration>,
    pub disk_floor_bytes: Option<u64>,
    pub log_cap_bytes: Option<u64>,
    pub on_log_cap: Option<OnLogCap>,
    pub threads: Option<ThreadsSetting>,
    pub output: Option<OutputMode>,
    pub sample_interval: Option<Duration>,
    pub tmp_root: Option<TmpRoot>,
    pub grace: Option<RawGraceConfig>,
    pub env: Option<BTreeMap<String, String>>,
}

/// Raw parsed representation of `[policy]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawPolicyConfig {
    pub max_memory_bytes: Option<u64>,
    pub max_timeout: Option<Duration>,
    pub min_disk_floor_bytes: Option<u64>,
    pub allow_project_env: Option<bool>,
}

/// Raw parsed representation of `[check]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawCheckConfig {
    pub max_agents: Option<MaxAgents>,
    pub max_swap: Option<MaxSwap>,
    pub agent_names: Option<Vec<String>>,
}

/// Raw parsed representation of `[prune]` in a global config file.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawPruneConfig {
    pub older_than: Option<Duration>,
    pub min_size_bytes: Option<u64>,
    pub keep: Option<Vec<PathBuf>>,
    pub consumer_roots: Option<Vec<PathBuf>>,
}

/// Raw parsed representation of `[prune]` in a project config file (only `keep` is allowed).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawProjectPruneConfig {
    pub keep: Option<Vec<PathBuf>>,
}

/// Raw parsed representation of `[hook]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawHookConfig {
    pub mode: Option<HookMode>,
    pub extra_heavy: Option<Vec<String>>,
    pub never_heavy: Option<Vec<String>>,
}

/// Raw parsed representation of `[receipts]`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawReceiptsConfig {
    pub keep_runs: Option<usize>,
    pub keep_days: Option<u32>,
    pub max_total_logs_bytes: Option<u64>,
    pub record_args: Option<bool>,
}

/// Raw parsed representation of a global configuration file.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawGlobalConfig {
    pub version: Option<u32>,
    pub slots: Option<RawSlotsConfig>,
    pub run: Option<RawRunConfig>,
    pub policy: Option<RawPolicyConfig>,
    pub check: Option<RawCheckConfig>,
    pub prune: Option<RawPruneConfig>,
    pub hook: Option<RawHookConfig>,
    pub receipts: Option<RawReceiptsConfig>,
}

/// Raw parsed representation of a project configuration file.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct RawProjectConfig {
    pub version: Option<u32>,
    pub run: Option<RawRunConfig>,
    pub prune: Option<RawProjectPruneConfig>,
}

const GLOBAL_TOP_KEYS: &[&str] = &[
    "version", "slots", "run", "policy", "check", "prune", "hook", "receipts",
];

const PROJECT_TOP_KEYS: &[&str] = &["version", "run", "prune"];

const SLOTS_KEYS: &[&str] = &["count"];

const RUN_KEYS: &[&str] = &[
    "memory",
    "timeout",
    "queue_timeout",
    "disk_floor",
    "log_cap",
    "on_log_cap",
    "threads",
    "output",
    "sample_interval",
    "tmp_root",
    "grace",
    "env",
];

const GRACE_KEYS: &[&str] = &["interrupt", "terminate", "kill"];

const POLICY_KEYS: &[&str] = &[
    "max_memory",
    "max_timeout",
    "min_disk_floor",
    "allow_project_env",
];

const CHECK_KEYS: &[&str] = &["max_agents", "max_swap", "agent_names"];

const PRUNE_KEYS: &[&str] = &["older_than", "min_size", "keep", "consumer_roots"];

const PROJECT_PRUNE_KEYS: &[&str] = &["keep"];

const HOOK_KEYS: &[&str] = &["mode", "extra_heavy", "never_heavy"];

const RECEIPTS_KEYS: &[&str] = &["keep_runs", "keep_days", "max_total_logs", "record_args"];

/// Minimum allowed `run.sample_interval` duration.
pub const MIN_SAMPLE_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum allowed `run.sample_interval` duration.
pub const MAX_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Maximum allowed duration for each `[run.grace]` step (`interrupt`, `terminate`, `kill`).
pub const MAX_GRACE_STEP: Duration = Duration::from_secs(60);

/// Validates that `run.sample_interval` is within `50ms..=5s`.
pub fn validate_sample_interval(dur: Duration) -> Result<(), ConfigError> {
    if dur < MIN_SAMPLE_INTERVAL || dur > MAX_SAMPLE_INTERVAL {
        return Err(ConfigError::InvalidValue {
            key: "run.sample_interval".to_owned(),
            message: "sample interval must be between 50ms and 5s".to_owned(),
        });
    }
    Ok(())
}

/// Validates that a `[run.grace]` step duration is at most `60s`.
pub fn validate_grace_step(key: &str, dur: Duration) -> Result<(), ConfigError> {
    if dur > MAX_GRACE_STEP {
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: "grace duration must be at most 60s".to_owned(),
        });
    }
    Ok(())
}

fn format_toml_parse_error(input: &str, err: &toml::de::Error) -> String {
    let msg = err.message();
    if let Some(span) = err.span() {
        let (line, col) = byte_offset_to_line_col(input, span.start);
        format!("line {line}, column {col}: {msg}")
    } else {
        msg.to_owned()
    }
}

fn byte_offset_to_line_col(input: &str, byte_offset: usize) -> (usize, usize) {
    let mut end = byte_offset.min(input.len());
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &input[..end];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(pos) => prefix[pos + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

/// Parses a global `runleash.toml` document.
pub fn parse_global_toml(input: &str) -> Result<RawGlobalConfig, ConfigError> {
    let table: toml::Table = toml::from_str(input)
        .map_err(|err| ConfigError::Parse(format_toml_parse_error(input, &err)))?;

    let mut out = RawGlobalConfig::default();

    // Check `version` before unknown keys so future schema versions report a version error first.
    if let Some(version_val) = table.get("version") {
        out.version = Some(parse_version(version_val)?);
    }

    for (key, value) in &table {
        match key.as_str() {
            "version" => {}
            "slots" => out.slots = Some(parse_slots_table(expect_table("slots", value)?)?),
            "run" => out.run = Some(parse_run_table(expect_table("run", value)?)?),
            "policy" => out.policy = Some(parse_policy_table(expect_table("policy", value)?)?),
            "check" => out.check = Some(parse_check_table(expect_table("check", value)?)?),
            "prune" => out.prune = Some(parse_prune_table(expect_table("prune", value)?)?),
            "hook" => out.hook = Some(parse_hook_table(expect_table("hook", value)?)?),
            "receipts" => {
                out.receipts = Some(parse_receipts_table(expect_table("receipts", value)?)?);
            }
            _ => {
                return Err(unknown_key("", key, GLOBAL_TOP_KEYS));
            }
        }
    }

    Ok(out)
}

/// Parses a project `runleash.toml` document, rejecting disallowed keys (section 3.7.1).
pub fn parse_project_toml(input: &str) -> Result<RawProjectConfig, ConfigError> {
    let table: toml::Table = toml::from_str(input)
        .map_err(|err| ConfigError::Parse(format_toml_parse_error(input, &err)))?;

    let mut out = RawProjectConfig::default();

    // Check `version` before unknown or disallowed keys.
    if let Some(version_val) = table.get("version") {
        out.version = Some(parse_version(version_val)?);
    }

    for (key, value) in &table {
        match key.as_str() {
            "version" => {}
            "run" => out.run = Some(parse_run_table(expect_table("run", value)?)?),
            "prune" => {
                out.prune = Some(parse_project_prune_table(expect_table("prune", value)?)?);
            }
            "slots" | "policy" | "check" | "hook" | "receipts" => {
                return Err(ConfigError::DisallowedProjectKey { key: key.clone() });
            }
            _ => {
                return Err(unknown_key("", key, PROJECT_TOP_KEYS));
            }
        }
    }

    Ok(out)
}

/// Parses a `run.threads` string value (`"auto"`, `"off"`, or positive integer).
pub fn parse_threads_str(key: &str, raw: &str) -> Result<ThreadsSetting, ConfigError> {
    let trimmed = raw.trim();
    match trimmed {
        "auto" => Ok(ThreadsSetting::Auto),
        "off" => Ok(ThreadsSetting::Off),
        _ => {
            let n: usize = trimmed.parse().map_err(|_| ConfigError::InvalidValue {
                key: key.to_owned(),
                message: format!("expected `auto`, `off`, or a positive integer, got `{raw}`"),
            })?;
            if n == 0 {
                return Err(ConfigError::InvalidValue {
                    key: key.to_owned(),
                    message: "thread count must be at least 1".to_owned(),
                });
            }
            Ok(ThreadsSetting::Fixed(n))
        }
    }
}

/// Parses a `run.on_log_cap` string value (`"truncate"` or `"kill"`).
pub fn parse_on_log_cap_str(key: &str, raw: &str) -> Result<OnLogCap, ConfigError> {
    match raw {
        "truncate" => Ok(OnLogCap::Truncate),
        "kill" => Ok(OnLogCap::Kill),
        _ => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!("expected `truncate` or `kill`, got `{raw}`"),
        }),
    }
}

/// Parses a `run.output` string value (`"stream"`, `"log"`, or `"both"`).
pub fn parse_output_mode_str(key: &str, raw: &str) -> Result<OutputMode, ConfigError> {
    match raw {
        "stream" => Ok(OutputMode::Stream),
        "log" => Ok(OutputMode::Log),
        "both" => Ok(OutputMode::Both),
        _ => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!("expected `stream`, `log`, or `both`, got `{raw}`"),
        }),
    }
}

/// Parses a `KEY=VALUE` environment override from CLI `--env`.
pub fn parse_env_override_pair(raw: &str) -> Result<(String, String), ConfigError> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(ConfigError::InvalidValue {
            key: "run.env".to_owned(),
            message: "expected `KEY=VALUE`".to_owned(),
        });
    };
    validate_env_key(k)?;
    if v.contains('\0') {
        return Err(ConfigError::InvalidValue {
            key: format!("run.env.{k}"),
            message: "environment value must not contain NUL bytes".to_owned(),
        });
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn validate_env_key(k: &str) -> Result<(), ConfigError> {
    if k.is_empty() || k.contains('=') || k.contains('\0') {
        return Err(ConfigError::InvalidValue {
            key: "run.env".to_owned(),
            message: "invalid environment variable name (must be non-empty and must not contain `=` or NUL)".to_owned(),
        });
    }
    Ok(())
}

fn expect_table<'a>(key: &str, value: &'a Value) -> Result<&'a toml::Table, ConfigError> {
    value.as_table().ok_or_else(|| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("expected a table, got {}", value.type_str()),
    })
}

fn parse_version(value: &Value) -> Result<u32, ConfigError> {
    let n = value
        .as_integer()
        .ok_or_else(|| ConfigError::InvalidValue {
            key: "version".to_owned(),
            message: format!(
                "expected integer {CONFIG_VERSION}, got {}",
                value.type_str()
            ),
        })?;
    let v = u32::try_from(n).map_err(|_| ConfigError::InvalidValue {
        key: "version".to_owned(),
        message: format!("unsupported config version `{n}` (expected {CONFIG_VERSION})"),
    })?;
    if v != CONFIG_VERSION {
        return Err(ConfigError::InvalidValue {
            key: "version".to_owned(),
            message: format!("unsupported config version `{v}` (expected {CONFIG_VERSION})"),
        });
    }
    Ok(v)
}

fn parse_slots_table(table: &toml::Table) -> Result<RawSlotsConfig, ConfigError> {
    let mut out = RawSlotsConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "count" => {
                let n = parse_positive_usize("slots.count", value)?;
                out.count = Some(n);
            }
            _ => return Err(unknown_key("slots", key, SLOTS_KEYS)),
        }
    }
    Ok(out)
}

fn parse_run_table(table: &toml::Table) -> Result<RawRunConfig, ConfigError> {
    let mut out = RawRunConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "memory" => {
                let bytes = parse_size_value("run.memory", value)?;
                if bytes == 0 {
                    return Err(ConfigError::InvalidValue {
                        key: "run.memory".to_owned(),
                        message: "memory cap must be greater than 0".to_owned(),
                    });
                }
                out.memory_bytes = Some(bytes);
            }
            "timeout" => {
                let dur = parse_duration_value("run.timeout", value)?;
                out.timeout = Some(if dur.is_zero() { None } else { Some(dur) });
            }
            "queue_timeout" => {
                out.queue_timeout = Some(parse_duration_value("run.queue_timeout", value)?);
            }
            "disk_floor" => {
                out.disk_floor_bytes = Some(parse_size_value("run.disk_floor", value)?);
            }
            "log_cap" => {
                let bytes = parse_size_value("run.log_cap", value)?;
                if bytes == 0 {
                    return Err(ConfigError::InvalidValue {
                        key: "run.log_cap".to_owned(),
                        message: "log cap must be greater than 0".to_owned(),
                    });
                }
                out.log_cap_bytes = Some(bytes);
            }
            "on_log_cap" => {
                let s = expect_str("run.on_log_cap", value)?;
                out.on_log_cap = Some(parse_on_log_cap_str("run.on_log_cap", s)?);
            }
            "threads" => {
                out.threads = Some(parse_threads_value("run.threads", value)?);
            }
            "output" => {
                let s = expect_str("run.output", value)?;
                out.output = Some(parse_output_mode_str("run.output", s)?);
            }
            "sample_interval" => {
                let dur = parse_duration_value("run.sample_interval", value)?;
                validate_sample_interval(dur)?;
                out.sample_interval = Some(dur);
            }
            "tmp_root" => {
                let s = expect_str("run.tmp_root", value)?;
                if s.is_empty() {
                    return Err(ConfigError::InvalidValue {
                        key: "run.tmp_root".to_owned(),
                        message: "tmp_root must not be empty".to_owned(),
                    });
                }
                if s == "auto" {
                    out.tmp_root = Some(TmpRoot::Auto);
                } else {
                    out.tmp_root = Some(TmpRoot::Path(PathBuf::from(s)));
                }
            }
            "grace" => {
                out.grace = Some(parse_grace_table(expect_table("run.grace", value)?)?);
            }
            "env" => {
                out.env = Some(parse_env_table(expect_table("run.env", value)?)?);
            }
            _ => return Err(unknown_key("run", key, RUN_KEYS)),
        }
    }
    Ok(out)
}

fn parse_grace_table(table: &toml::Table) -> Result<RawGraceConfig, ConfigError> {
    let mut out = RawGraceConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "interrupt" => {
                let dur = parse_duration_value("run.grace.interrupt", value)?;
                validate_grace_step("run.grace.interrupt", dur)?;
                out.interrupt = Some(dur);
            }
            "terminate" => {
                let dur = parse_duration_value("run.grace.terminate", value)?;
                validate_grace_step("run.grace.terminate", dur)?;
                out.terminate = Some(dur);
            }
            "kill" => {
                let dur = parse_duration_value("run.grace.kill", value)?;
                validate_grace_step("run.grace.kill", dur)?;
                out.kill = Some(dur);
            }
            _ => return Err(unknown_key("run.grace", key, GRACE_KEYS)),
        }
    }
    Ok(out)
}

fn parse_env_table(table: &toml::Table) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut out = BTreeMap::new();
    for (k, v) in table {
        validate_env_key(k)?;
        let s = expect_str(&format!("run.env.{k}"), v)?;
        if s.contains('\0') {
            return Err(ConfigError::InvalidValue {
                key: format!("run.env.{k}"),
                message: "environment value must not contain NUL bytes".to_owned(),
            });
        }
        out.insert(k.clone(), s.to_owned());
    }
    Ok(out)
}

fn parse_policy_table(table: &toml::Table) -> Result<RawPolicyConfig, ConfigError> {
    let mut out = RawPolicyConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "max_memory" => {
                let bytes = parse_size_value("policy.max_memory", value)?;
                if bytes == 0 {
                    return Err(ConfigError::InvalidValue {
                        key: "policy.max_memory".to_owned(),
                        message: "max_memory must be greater than 0".to_owned(),
                    });
                }
                out.max_memory_bytes = Some(bytes);
            }
            "max_timeout" => {
                let dur = parse_duration_value("policy.max_timeout", value)?;
                if dur.is_zero() {
                    return Err(ConfigError::InvalidValue {
                        key: "policy.max_timeout".to_owned(),
                        message: "max_timeout must be greater than 0".to_owned(),
                    });
                }
                out.max_timeout = Some(dur);
            }
            "min_disk_floor" => {
                out.min_disk_floor_bytes = Some(parse_size_value("policy.min_disk_floor", value)?);
            }
            "allow_project_env" => {
                out.allow_project_env = Some(expect_bool("policy.allow_project_env", value)?);
            }
            _ => return Err(unknown_key("policy", key, POLICY_KEYS)),
        }
    }
    Ok(out)
}

fn parse_check_table(table: &toml::Table) -> Result<RawCheckConfig, ConfigError> {
    let mut out = RawCheckConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "max_agents" => {
                out.max_agents = Some(parse_max_agents_value("check.max_agents", value)?);
            }
            "max_swap" => {
                out.max_swap = Some(parse_max_swap_value("check.max_swap", value)?);
            }
            "agent_names" => {
                let names = parse_non_empty_string_list("check.agent_names", value)?;
                out.agent_names = Some(names);
            }
            _ => return Err(unknown_key("check", key, CHECK_KEYS)),
        }
    }
    Ok(out)
}

fn parse_prune_table(table: &toml::Table) -> Result<RawPruneConfig, ConfigError> {
    let mut out = RawPruneConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "older_than" => {
                out.older_than = Some(parse_duration_value("prune.older_than", value)?);
            }
            "min_size" => {
                out.min_size_bytes = Some(parse_size_value("prune.min_size", value)?);
            }
            "keep" => {
                out.keep = Some(parse_path_list("prune.keep", value)?);
            }
            "consumer_roots" => {
                out.consumer_roots = Some(parse_path_list("prune.consumer_roots", value)?);
            }
            _ => return Err(unknown_key("prune", key, PRUNE_KEYS)),
        }
    }
    Ok(out)
}

fn parse_project_prune_table(table: &toml::Table) -> Result<RawProjectPruneConfig, ConfigError> {
    let mut out = RawProjectPruneConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "keep" => {
                out.keep = Some(parse_path_list("prune.keep", value)?);
            }
            "older_than" | "min_size" | "consumer_roots" => {
                return Err(ConfigError::DisallowedProjectKey {
                    key: format!("prune.{key}"),
                });
            }
            _ => return Err(unknown_key("prune", key, PROJECT_PRUNE_KEYS)),
        }
    }
    Ok(out)
}

fn parse_hook_table(table: &toml::Table) -> Result<RawHookConfig, ConfigError> {
    let mut out = RawHookConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "mode" => {
                let s = expect_str("hook.mode", value)?;
                let mode = match s {
                    "steer" => HookMode::Steer,
                    "observe" => HookMode::Observe,
                    "off" => HookMode::Off,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            key: "hook.mode".to_owned(),
                            message: format!("expected `steer`, `observe`, or `off`, got `{s}`"),
                        });
                    }
                };
                out.mode = Some(mode);
            }
            "extra_heavy" => {
                out.extra_heavy = Some(parse_non_empty_string_list("hook.extra_heavy", value)?);
            }
            "never_heavy" => {
                out.never_heavy = Some(parse_non_empty_string_list("hook.never_heavy", value)?);
            }
            _ => return Err(unknown_key("hook", key, HOOK_KEYS)),
        }
    }
    Ok(out)
}

fn parse_receipts_table(table: &toml::Table) -> Result<RawReceiptsConfig, ConfigError> {
    let mut out = RawReceiptsConfig::default();
    for (key, value) in table {
        match key.as_str() {
            "keep_runs" => {
                out.keep_runs = Some(parse_non_negative_usize("receipts.keep_runs", value)?);
            }
            "keep_days" => {
                out.keep_days = Some(parse_non_negative_u32("receipts.keep_days", value)?);
            }
            "max_total_logs" => {
                out.max_total_logs_bytes =
                    Some(parse_size_value("receipts.max_total_logs", value)?);
            }
            "record_args" => {
                out.record_args = Some(expect_bool("receipts.record_args", value)?);
            }
            _ => return Err(unknown_key("receipts", key, RECEIPTS_KEYS)),
        }
    }
    Ok(out)
}

fn expect_str<'a>(key: &str, value: &'a Value) -> Result<&'a str, ConfigError> {
    value.as_str().ok_or_else(|| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("expected string, got {}", value.type_str()),
    })
}

fn expect_bool(key: &str, value: &Value) -> Result<bool, ConfigError> {
    value.as_bool().ok_or_else(|| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("expected boolean, got {}", value.type_str()),
    })
}

fn parse_positive_usize(key: &str, value: &Value) -> Result<usize, ConfigError> {
    let n = parse_non_negative_usize(key, value)?;
    if n == 0 {
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: "value must be at least 1".to_owned(),
        });
    }
    Ok(n)
}

fn parse_non_negative_usize(key: &str, value: &Value) -> Result<usize, ConfigError> {
    let n = value
        .as_integer()
        .ok_or_else(|| ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!("expected non-negative integer, got {}", value.type_str()),
        })?;
    usize::try_from(n).map_err(|_| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("integer `{n}` is out of range"),
    })
}

fn parse_non_negative_u32(key: &str, value: &Value) -> Result<u32, ConfigError> {
    let n = value
        .as_integer()
        .ok_or_else(|| ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!("expected non-negative integer, got {}", value.type_str()),
        })?;
    u32::try_from(n).map_err(|_| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("integer `{n}` is out of range"),
    })
}

fn parse_size_value(key: &str, value: &Value) -> Result<u64, ConfigError> {
    let s = expect_str(key, value)?;
    parse_size(s).map_err(|err| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: err.to_string(),
    })
}

fn parse_duration_value(key: &str, value: &Value) -> Result<Duration, ConfigError> {
    let s = expect_str(key, value)?;
    parse_duration(s).map_err(|err| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: err.to_string(),
    })
}

fn parse_threads_value(key: &str, value: &Value) -> Result<ThreadsSetting, ConfigError> {
    match value {
        Value::String(s) => parse_threads_str(key, s),
        Value::Integer(n) => {
            let count = usize::try_from(*n).map_err(|_| ConfigError::InvalidValue {
                key: key.to_owned(),
                message: format!("thread count `{n}` must be a positive integer"),
            })?;
            if count == 0 {
                return Err(ConfigError::InvalidValue {
                    key: key.to_owned(),
                    message: "thread count must be at least 1".to_owned(),
                });
            }
            Ok(ThreadsSetting::Fixed(count))
        }
        other => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!(
                "expected `auto`, `off`, or positive integer, got {}",
                other.type_str()
            ),
        }),
    }
}

fn parse_max_agents_value(key: &str, value: &Value) -> Result<MaxAgents, ConfigError> {
    match value {
        Value::String(s) if s == "auto" => Ok(MaxAgents::Auto),
        Value::Integer(n) => {
            let count = usize::try_from(*n).map_err(|_| ConfigError::InvalidValue {
                key: key.to_owned(),
                message: format!("max_agents `{n}` must be a positive integer"),
            })?;
            if count == 0 {
                return Err(ConfigError::InvalidValue {
                    key: key.to_owned(),
                    message: "max_agents must be at least 1".to_owned(),
                });
            }
            Ok(MaxAgents::Fixed(count))
        }
        other => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            message: format!(
                "expected `auto` or positive integer, got {}",
                other.type_str()
            ),
        }),
    }
}

fn parse_max_swap_value(key: &str, value: &Value) -> Result<MaxSwap, ConfigError> {
    let s = expect_str(key, value)?;
    if s == "auto" {
        return Ok(MaxSwap::Auto);
    }
    let bytes = parse_size(s).map_err(|err| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: err.to_string(),
    })?;
    Ok(MaxSwap::Bytes(bytes))
}

fn parse_non_empty_string_list(key: &str, value: &Value) -> Result<Vec<String>, ConfigError> {
    let arr = value.as_array().ok_or_else(|| ConfigError::InvalidValue {
        key: key.to_owned(),
        message: format!("expected array of strings, got {}", value.type_str()),
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| ConfigError::InvalidValue {
            key: format!("{key}[{idx}]"),
            message: format!("expected string, got {}", item.type_str()),
        })?;
        if s.is_empty() {
            return Err(ConfigError::InvalidValue {
                key: format!("{key}[{idx}]"),
                message: "entry must not be empty".to_owned(),
            });
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_path_list(key: &str, value: &Value) -> Result<Vec<PathBuf>, ConfigError> {
    let strings = parse_non_empty_string_list(key, value)?;
    Ok(strings.into_iter().map(PathBuf::from).collect())
}

fn unknown_key(prefix: &str, key: &str, allowed: &[&str]) -> ConfigError {
    let full_key = if prefix.is_empty() {
        key.to_owned()
    } else {
        format!("{prefix}.{key}")
    };
    let suggestion = suggest_key(key, allowed).map(|s| {
        if prefix.is_empty() {
            s.to_owned()
        } else {
            format!("{prefix}.{s}")
        }
    });
    ConfigError::UnknownKey {
        key: full_key,
        suggestion,
    }
}

/// Finds the closest matching candidate key within a small Levenshtein distance.
#[must_use]
pub fn suggest_key<'a>(unknown: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let max_dist = if unknown.len() <= 3 { 1 } else { 2 };
    let mut best: Option<(&'a str, usize)> = None;

    for &cand in candidates {
        let dist = levenshtein(unknown, cand);
        if dist <= max_dist {
            match best {
                Some((_, best_dist)) if dist >= best_dist => {}
                _ => best = Some((cand, dist)),
            }
        }
    }

    best.map(|(cand, _)| cand)
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();

    if a_chars.is_empty() {
        return b_chars.len();
    }
    if b_chars.is_empty() {
        return a_chars.len();
    }

    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];

    for (i, &ca) in a_chars.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b_chars.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let deletion = prev[j + 1] + 1;
            let insertion = curr[j] + 1;
            let substitution = prev[j] + cost;
            curr[j + 1] = deletion.min(insertion).min(substitution);
        }
        core::mem::swap(&mut prev, &mut curr);
    }

    prev[b_chars.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_GLOBAL_EXAMPLE: &str = r#"
version = 1

[slots]
count = 2

[run]
memory = "4GiB"
timeout = "30m"
queue_timeout = "30m"
disk_floor = "10GiB"
log_cap = "64MiB"
on_log_cap = "truncate"
threads = "auto"
output = "both"
sample_interval = "500ms"
tmp_root = "auto"

[run.grace]
interrupt = "2s"
terminate = "3s"
kill = "5s"

[run.env]
CI = "1"

[policy]
max_memory = "12GiB"
max_timeout = "2h"
min_disk_floor = "5GiB"
allow_project_env = false

[check]
max_agents = "auto"
max_swap = "auto"
agent_names = ["claude", "codex", "cursor-agent", "gemini", "opencode", "aider"]

[prune]
older_than = "7d"
min_size = "1MiB"
keep = ["~/code/shared-env"]
consumer_roots = ["~/code"]

[hook]
mode = "steer"
extra_heavy = ["just test", "make e2e"]
never_heavy = ["npm run dev"]

[receipts]
keep_runs = 200
keep_days = 14
max_total_logs = "1GiB"
record_args = true
"#;

    #[test]
    fn parses_full_spec_global_example() {
        let raw = parse_global_toml(FULL_GLOBAL_EXAMPLE).unwrap();
        assert_eq!(raw.version, Some(1));
        assert_eq!(raw.slots.as_ref().unwrap().count, Some(2));
        let run = raw.run.as_ref().unwrap();
        assert_eq!(run.memory_bytes, Some(4 * 1024 * 1024 * 1024));
        assert_eq!(run.timeout, Some(Some(Duration::from_secs(30 * 60))));
        assert_eq!(run.queue_timeout, Some(Duration::from_secs(30 * 60)));
        assert_eq!(run.disk_floor_bytes, Some(10 * 1024 * 1024 * 1024));
        assert_eq!(run.log_cap_bytes, Some(64 * 1024 * 1024));
        assert_eq!(run.on_log_cap, Some(OnLogCap::Truncate));
        assert_eq!(run.threads, Some(ThreadsSetting::Auto));
        assert_eq!(run.output, Some(OutputMode::Both));
        assert_eq!(run.sample_interval, Some(Duration::from_millis(500)));
        assert_eq!(run.tmp_root, Some(TmpRoot::Auto));
        let grace = run.grace.as_ref().unwrap();
        assert_eq!(grace.interrupt, Some(Duration::from_secs(2)));
        assert_eq!(grace.terminate, Some(Duration::from_secs(3)));
        assert_eq!(grace.kill, Some(Duration::from_secs(5)));
        assert_eq!(
            run.env.as_ref().unwrap().get("CI").map(String::as_str),
            Some("1")
        );

        let policy = raw.policy.as_ref().unwrap();
        assert_eq!(policy.max_memory_bytes, Some(12 * 1024 * 1024 * 1024));
        assert_eq!(policy.max_timeout, Some(Duration::from_secs(2 * 3600)));
        assert_eq!(policy.min_disk_floor_bytes, Some(5 * 1024 * 1024 * 1024));
        assert_eq!(policy.allow_project_env, Some(false));

        let check = raw.check.as_ref().unwrap();
        assert_eq!(check.max_agents, Some(MaxAgents::Auto));
        assert_eq!(check.max_swap, Some(MaxSwap::Auto));
        assert_eq!(check.agent_names.as_ref().unwrap().len(), 6);

        let prune = raw.prune.as_ref().unwrap();
        assert_eq!(prune.older_than, Some(Duration::from_secs(7 * 86400)));
        assert_eq!(prune.min_size_bytes, Some(1024 * 1024));
        assert_eq!(
            prune.keep.as_ref().unwrap(),
            &vec![PathBuf::from("~/code/shared-env")]
        );
        assert_eq!(
            prune.consumer_roots.as_ref().unwrap(),
            &vec![PathBuf::from("~/code")]
        );

        let hook = raw.hook.as_ref().unwrap();
        assert_eq!(hook.mode, Some(HookMode::Steer));
        assert_eq!(
            hook.extra_heavy.as_ref().unwrap(),
            &vec!["just test".to_owned(), "make e2e".to_owned()]
        );
        assert_eq!(
            hook.never_heavy.as_ref().unwrap(),
            &vec!["npm run dev".to_owned()]
        );

        let receipts = raw.receipts.as_ref().unwrap();
        assert_eq!(receipts.keep_runs, Some(200));
        assert_eq!(receipts.keep_days, Some(14));
        assert_eq!(receipts.max_total_logs_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(receipts.record_args, Some(true));
    }

    #[test]
    fn parses_project_example_and_rejects_disallowed_keys() {
        let project = parse_project_toml(
            r#"
version = 1

[run]
memory = "6GiB"
timeout = "45m"

[prune]
keep = ["fixtures/venv"]
"#,
        )
        .unwrap();
        assert_eq!(project.version, Some(1));
        assert_eq!(
            project.run.as_ref().unwrap().memory_bytes,
            Some(6 * 1024 * 1024 * 1024)
        );
        assert_eq!(
            project.prune.as_ref().unwrap().keep.as_ref().unwrap(),
            &vec![PathBuf::from("fixtures/venv")]
        );

        for (toml_str, expected_key) in [
            ("[slots]\ncount = 4\n", "slots"),
            ("[policy]\nmax_memory = \"16GiB\"\n", "policy"),
            ("[check]\nmax_agents = 8\n", "check"),
            ("[hook]\nmode = \"off\"\n", "hook"),
            ("[receipts]\nkeep_runs = 10\n", "receipts"),
            ("[prune]\nolder_than = \"1d\"\n", "prune.older_than"),
            ("[prune]\nmin_size = \"1KiB\"\n", "prune.min_size"),
            (
                "[prune]\nconsumer_roots = [\"/tmp\"]\n",
                "prune.consumer_roots",
            ),
        ] {
            let err = parse_project_toml(toml_str).unwrap_err();
            assert_eq!(
                err,
                ConfigError::DisallowedProjectKey {
                    key: expected_key.to_owned()
                }
            );
        }
    }

    #[test]
    fn unknown_keys_suggest_likely_typos() {
        let err = parse_global_toml("[run]\nmemry = \"4GiB\"\n").unwrap_err();
        assert_eq!(
            err,
            ConfigError::UnknownKey {
                key: "run.memry".to_owned(),
                suggestion: Some("run.memory".to_owned()),
            }
        );

        let err = parse_global_toml("[polcy]\nmax_memory = \"4GiB\"\n").unwrap_err();
        assert_eq!(
            err,
            ConfigError::UnknownKey {
                key: "polcy".to_owned(),
                suggestion: Some("policy".to_owned()),
            }
        );

        let err = parse_global_toml("[run]\ncompletely_unrelated_xyz = 1\n").unwrap_err();
        assert_eq!(
            err,
            ConfigError::UnknownKey {
                key: "run.completely_unrelated_xyz".to_owned(),
                suggestion: None,
            }
        );

        let err = parse_project_toml("[prune]\nkepe = [\"a\"]\n").unwrap_err();
        assert_eq!(
            err,
            ConfigError::UnknownKey {
                key: "prune.kepe".to_owned(),
                suggestion: Some("prune.keep".to_owned()),
            }
        );
    }

    #[test]
    fn rejects_invalid_values_across_all_sections() {
        let bad_cases = [
            ("version = 2\n", "version"),
            ("version = \"1\"\n", "version"),
            ("[slots]\ncount = 0\n", "slots.count"),
            ("[slots]\ncount = -1\n", "slots.count"),
            ("[run]\nmemory = \"0\"\n", "run.memory"),
            ("[run]\nmemory = \"bad\"\n", "run.memory"),
            ("[run]\ntimeout = \"30\"\n", "run.timeout"),
            ("[run]\nqueue_timeout = \"-1s\"\n", "run.queue_timeout"),
            ("[run]\ndisk_floor = \"bad\"\n", "run.disk_floor"),
            ("[run]\nlog_cap = \"0\"\n", "run.log_cap"),
            ("[run]\non_log_cap = \"drop\"\n", "run.on_log_cap"),
            ("[run]\nthreads = 0\n", "run.threads"),
            ("[run]\nthreads = \"fast\"\n", "run.threads"),
            ("[run]\noutput = \"stderr\"\n", "run.output"),
            ("[run]\nsample_interval = \"0\"\n", "run.sample_interval"),
            ("[run]\ntmp_root = \"\"\n", "run.tmp_root"),
            ("[run.grace]\ninterrupt = \"bad\"\n", "run.grace.interrupt"),
            ("[run.grace]\nterminate = \"bad\"\n", "run.grace.terminate"),
            ("[run.grace]\nkill = \"bad\"\n", "run.grace.kill"),
            ("[run.env]\nFOO = 123\n", "run.env.FOO"),
            ("[policy]\nmax_memory = \"0\"\n", "policy.max_memory"),
            ("[policy]\nmax_timeout = \"0\"\n", "policy.max_timeout"),
            (
                "[policy]\nmin_disk_floor = \"bad\"\n",
                "policy.min_disk_floor",
            ),
            (
                "[policy]\nallow_project_env = \"yes\"\n",
                "policy.allow_project_env",
            ),
            ("[check]\nmax_agents = 0\n", "check.max_agents"),
            ("[check]\nmax_agents = \"many\"\n", "check.max_agents"),
            ("[check]\nmax_swap = \"bad\"\n", "check.max_swap"),
            ("[check]\nagent_names = [\"\"]\n", "check.agent_names[0]"),
            ("[prune]\nolder_than = \"bad\"\n", "prune.older_than"),
            ("[prune]\nmin_size = \"bad\"\n", "prune.min_size"),
            ("[prune]\nkeep = [\"\"]\n", "prune.keep[0]"),
            ("[prune]\nconsumer_roots = [1]\n", "prune.consumer_roots[0]"),
            ("[hook]\nmode = \"block\"\n", "hook.mode"),
            ("[hook]\nextra_heavy = [\"\"]\n", "hook.extra_heavy[0]"),
            ("[hook]\nnever_heavy = [123]\n", "hook.never_heavy[0]"),
            ("[receipts]\nkeep_runs = -1\n", "receipts.keep_runs"),
            ("[receipts]\nkeep_days = -1\n", "receipts.keep_days"),
            (
                "[receipts]\nmax_total_logs = \"bad\"\n",
                "receipts.max_total_logs",
            ),
            (
                "[receipts]\nrecord_args = \"true\"\n",
                "receipts.record_args",
            ),
        ];

        for (doc, expected_key) in bad_cases {
            let err = parse_global_toml(doc).unwrap_err();
            match err {
                ConfigError::InvalidValue { key, .. } => {
                    assert_eq!(key, expected_key, "wrong error key for doc:\n{doc}");
                }
                other => panic!("expected InvalidValue({expected_key}) for:\n{doc}\ngot {other:?}"),
            }
        }
    }

    #[test]
    fn parses_numeric_and_special_variant_forms() {
        let raw = parse_global_toml(
            r#"
[run]
timeout = "0"
queue_timeout = "0"
disk_floor = "0"
threads = 4
tmp_root = "~/tmp-rl"
on_log_cap = "kill"
output = "log"

[check]
max_agents = 8
max_swap = "4GiB"

[hook]
mode = "observe"
"#,
        )
        .unwrap();
        let run = raw.run.as_ref().unwrap();
        assert_eq!(run.timeout, Some(None));
        assert_eq!(run.queue_timeout, Some(Duration::ZERO));
        assert_eq!(run.disk_floor_bytes, Some(0));
        assert_eq!(run.threads, Some(ThreadsSetting::Fixed(4)));
        assert_eq!(run.tmp_root, Some(TmpRoot::Path(PathBuf::from("~/tmp-rl"))));
        assert_eq!(run.on_log_cap, Some(OnLogCap::Kill));
        assert_eq!(run.output, Some(OutputMode::Log));

        let check = raw.check.as_ref().unwrap();
        assert_eq!(check.max_agents, Some(MaxAgents::Fixed(8)));
        assert_eq!(check.max_swap, Some(MaxSwap::Bytes(4 * 1024 * 1024 * 1024)));

        assert_eq!(raw.hook.as_ref().unwrap().mode, Some(HookMode::Observe));
    }

    #[test]
    fn sample_interval_and_grace_bounds_enforced_in_global_and_project() {
        // Out-of-range sample_interval values must fail with InvalidValue in both global and project.
        for bad in ["0", "49ms", "5001ms", "6s", "24h"] {
            let doc = format!("[run]\nsample_interval = \"{bad}\"\n");
            for res in [
                parse_global_toml(&doc).map(|_| ()),
                parse_project_toml(&doc).map(|_| ()),
            ] {
                assert!(
                    matches!(res, Err(ConfigError::InvalidValue { ref key, .. }) if key == "run.sample_interval"),
                    "expected InvalidValue(run.sample_interval) for `{bad}`, got {res:?}"
                );
            }
        }

        // Exact edge bounds (50ms and 5s) must be accepted.
        for (raw_dur, expected) in [
            ("50ms", Duration::from_millis(50)),
            ("5s", Duration::from_secs(5)),
        ] {
            let doc = format!("[run]\nsample_interval = \"{raw_dur}\"\n");
            let g = parse_global_toml(&doc).unwrap();
            assert_eq!(g.run.as_ref().unwrap().sample_interval, Some(expected));
            let p = parse_project_toml(&doc).unwrap();
            assert_eq!(p.run.as_ref().unwrap().sample_interval, Some(expected));
        }

        // Out-of-range [run.grace] steps (> 60s) must fail with InvalidValue in both global and project.
        for (field, bad) in [
            ("interrupt", "61s"),
            ("interrupt", "60001ms"),
            ("terminate", "2m"),
            ("kill", "1h"),
        ] {
            let doc = format!("[run.grace]\n{field} = \"{bad}\"\n");
            let expected_key = format!("run.grace.{field}");
            for res in [
                parse_global_toml(&doc).map(|_| ()),
                parse_project_toml(&doc).map(|_| ()),
            ] {
                assert!(
                    matches!(res, Err(ConfigError::InvalidValue { ref key, .. }) if key == &expected_key),
                    "expected InvalidValue({expected_key}) for `{bad}`, got {res:?}"
                );
            }
        }

        // Exact edge bounds (0 and 60s) must be accepted in both global and project.
        let edge_doc = "[run.grace]\ninterrupt = \"0\"\nterminate = \"60s\"\nkill = \"60s\"\n";
        for grace in [
            parse_global_toml(edge_doc)
                .unwrap()
                .run
                .unwrap()
                .grace
                .unwrap(),
            parse_project_toml(edge_doc)
                .unwrap()
                .run
                .unwrap()
                .grace
                .unwrap(),
        ] {
            assert_eq!(grace.interrupt, Some(Duration::ZERO));
            assert_eq!(grace.terminate, Some(Duration::from_secs(60)));
            assert_eq!(grace.kill, Some(Duration::from_secs(60)));
        }
    }

    #[test]
    fn version_is_checked_before_unknown_or_disallowed_keys() {
        // `alpha_future_key` sorts before `version` in toml::Table (BTreeMap).
        let global_doc = "alpha_future_key = true\nversion = 2\n";
        let err = parse_global_toml(global_doc).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "version"),
            "expected version error before unknown key, got {err:?}"
        );

        let project_doc = "alpha_future_key = true\nversion = 2\n[slots]\ncount = 4\n";
        let err = parse_project_toml(project_doc).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "version"),
            "expected version error before unknown/disallowed project key, got {err:?}"
        );
    }

    #[test]
    fn duplicate_toml_keys_are_rejected() {
        let dup_run = "[run]\nmemory = \"2GiB\"\nmemory = \"4GiB\"\n";
        assert!(matches!(
            parse_global_toml(dup_run),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            parse_project_toml(dup_run),
            Err(ConfigError::Parse(_))
        ));

        let dup_top = "version = 1\nversion = 1\n";
        assert!(matches!(
            parse_global_toml(dup_top),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn parse_errors_do_not_leak_raw_toml_lines_or_env_values() {
        let secret = "ghp_super_secret_token_987654321";
        let broken_toml = format!("[run.env]\nAPI_TOKEN = \"{secret}\n");
        let err = parse_global_toml(&broken_toml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("line 2"),
            "expected line number in parse error: {msg}"
        );
        assert!(
            !msg.contains(secret),
            "TOML parse error leaked secret line content: {msg}"
        );

        let project_err = parse_project_toml(&broken_toml).unwrap_err();
        let project_msg = project_err.to_string();
        assert!(
            !project_msg.contains(secret),
            "project TOML parse error leaked secret line content: {project_msg}"
        );

        let env_err = parse_env_override_pair(secret).unwrap_err();
        let env_msg = env_err.to_string();
        assert!(
            !env_msg.contains(secret),
            "malformed --env error leaked raw value: {env_msg}"
        );
    }
}
