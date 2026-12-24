//! Configuration provenance tracking for `runleash config show` (section 3.7.1).

use core::fmt;
use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Origin of an effective configuration value.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Default,
    GlobalFile(PathBuf),
    ProjectFile(PathBuf),
    Env(String),
    Flag(String),
    ClampedByPolicy,
}

impl ConfigSource {
    /// Formats the source in concise human-readable form for `runleash config show`.
    #[must_use]
    pub fn display_label(&self) -> String {
        match self {
            Self::Default => "default".to_owned(),
            Self::GlobalFile(path) => format!("global: {}", path.to_string_lossy()),
            Self::ProjectFile(path) => format!("project: {}", path.to_string_lossy()),
            Self::Env(var) => format!("env: {var}"),
            Self::Flag(flag) => format!("flag: {flag}"),
            Self::ClampedByPolicy => "clamped by policy".to_owned(),
        }
    }
}

impl fmt::Display for ConfigSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_label())
    }
}

/// A resolved configuration value paired with its source.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SourcedValue<T> {
    pub value: T,
    pub source: ConfigSource,
}

/// Canonical list of all configuration keys in display order.
pub const ALL_CONFIG_KEYS: &[&str] = &[
    "version",
    "slots.count",
    "run.memory",
    "run.timeout",
    "run.queue_timeout",
    "run.disk_floor",
    "run.log_cap",
    "run.on_log_cap",
    "run.threads",
    "run.output",
    "run.sample_interval",
    "run.tmp_root",
    "run.grace.interrupt",
    "run.grace.terminate",
    "run.grace.kill",
    "run.env",
    "policy.max_memory",
    "policy.max_timeout",
    "policy.min_disk_floor",
    "policy.allow_project_env",
    "check.max_agents",
    "check.max_swap",
    "check.agent_names",
    "prune.older_than",
    "prune.min_size",
    "prune.keep",
    "prune.consumer_roots",
    "hook.mode",
    "hook.extra_heavy",
    "hook.never_heavy",
    "receipts.keep_runs",
    "receipts.keep_days",
    "receipts.max_total_logs",
    "receipts.record_args",
];

/// Provenance tracking for every configuration key in `Config`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ConfigSources {
    pub version: ConfigSource,
    pub slots_count: ConfigSource,
    pub run_memory: ConfigSource,
    pub run_timeout: ConfigSource,
    pub run_queue_timeout: ConfigSource,
    pub run_disk_floor: ConfigSource,
    pub run_log_cap: ConfigSource,
    pub run_on_log_cap: ConfigSource,
    pub run_threads: ConfigSource,
    pub run_output: ConfigSource,
    pub run_sample_interval: ConfigSource,
    pub run_tmp_root: ConfigSource,
    pub run_grace_interrupt: ConfigSource,
    pub run_grace_terminate: ConfigSource,
    pub run_grace_kill: ConfigSource,
    pub run_env: ConfigSource,
    pub run_env_keys: BTreeMap<String, ConfigSource>,
    pub policy_max_memory: ConfigSource,
    pub policy_max_timeout: ConfigSource,
    pub policy_min_disk_floor: ConfigSource,
    pub policy_allow_project_env: ConfigSource,
    pub check_max_agents: ConfigSource,
    pub check_max_swap: ConfigSource,
    pub check_agent_names: ConfigSource,
    pub prune_older_than: ConfigSource,
    pub prune_min_size: ConfigSource,
    pub prune_keep: ConfigSource,
    pub prune_keep_sources: Vec<ConfigSource>,
    pub prune_consumer_roots: ConfigSource,
    pub hook_mode: ConfigSource,
    pub hook_extra_heavy: ConfigSource,
    pub hook_never_heavy: ConfigSource,
    pub receipts_keep_runs: ConfigSource,
    pub receipts_keep_days: ConfigSource,
    pub receipts_max_total_logs: ConfigSource,
    pub receipts_record_args: ConfigSource,
}

impl Default for ConfigSources {
    fn default() -> Self {
        Self {
            version: ConfigSource::Default,
            slots_count: ConfigSource::Default,
            run_memory: ConfigSource::Default,
            run_timeout: ConfigSource::Default,
            run_queue_timeout: ConfigSource::Default,
            run_disk_floor: ConfigSource::Default,
            run_log_cap: ConfigSource::Default,
            run_on_log_cap: ConfigSource::Default,
            run_threads: ConfigSource::Default,
            run_output: ConfigSource::Default,
            run_sample_interval: ConfigSource::Default,
            run_tmp_root: ConfigSource::Default,
            run_grace_interrupt: ConfigSource::Default,
            run_grace_terminate: ConfigSource::Default,
            run_grace_kill: ConfigSource::Default,
            run_env: ConfigSource::Default,
            run_env_keys: BTreeMap::new(),
            policy_max_memory: ConfigSource::Default,
            policy_max_timeout: ConfigSource::Default,
            policy_min_disk_floor: ConfigSource::Default,
            policy_allow_project_env: ConfigSource::Default,
            check_max_agents: ConfigSource::Default,
            check_max_swap: ConfigSource::Default,
            check_agent_names: ConfigSource::Default,
            prune_older_than: ConfigSource::Default,
            prune_min_size: ConfigSource::Default,
            prune_keep: ConfigSource::Default,
            prune_keep_sources: Vec::new(),
            prune_consumer_roots: ConfigSource::Default,
            hook_mode: ConfigSource::Default,
            hook_extra_heavy: ConfigSource::Default,
            hook_never_heavy: ConfigSource::Default,
            receipts_keep_runs: ConfigSource::Default,
            receipts_keep_days: ConfigSource::Default,
            receipts_max_total_logs: ConfigSource::Default,
            receipts_record_args: ConfigSource::Default,
        }
    }
}

impl ConfigSources {
    /// Looks up the recorded source for a dotted configuration key.
    #[must_use]
    pub fn source_for(&self, key: &str) -> Option<&ConfigSource> {
        match key {
            "version" => Some(&self.version),
            "slots.count" => Some(&self.slots_count),
            "run.memory" => Some(&self.run_memory),
            "run.timeout" => Some(&self.run_timeout),
            "run.queue_timeout" => Some(&self.run_queue_timeout),
            "run.disk_floor" => Some(&self.run_disk_floor),
            "run.log_cap" => Some(&self.run_log_cap),
            "run.on_log_cap" => Some(&self.run_on_log_cap),
            "run.threads" => Some(&self.run_threads),
            "run.output" => Some(&self.run_output),
            "run.sample_interval" => Some(&self.run_sample_interval),
            "run.tmp_root" => Some(&self.run_tmp_root),
            "run.grace.interrupt" => Some(&self.run_grace_interrupt),
            "run.grace.terminate" => Some(&self.run_grace_terminate),
            "run.grace.kill" => Some(&self.run_grace_kill),
            "run.env" => Some(&self.run_env),
            "policy.max_memory" => Some(&self.policy_max_memory),
            "policy.max_timeout" => Some(&self.policy_max_timeout),
            "policy.min_disk_floor" => Some(&self.policy_min_disk_floor),
            "policy.allow_project_env" => Some(&self.policy_allow_project_env),
            "check.max_agents" => Some(&self.check_max_agents),
            "check.max_swap" => Some(&self.check_max_swap),
            "check.agent_names" => Some(&self.check_agent_names),
            "prune.older_than" => Some(&self.prune_older_than),
            "prune.min_size" => Some(&self.prune_min_size),
            "prune.keep" => Some(&self.prune_keep),
            "prune.consumer_roots" => Some(&self.prune_consumer_roots),
            "hook.mode" => Some(&self.hook_mode),
            "hook.extra_heavy" => Some(&self.hook_extra_heavy),
            "hook.never_heavy" => Some(&self.hook_never_heavy),
            "receipts.keep_runs" => Some(&self.receipts_keep_runs),
            "receipts.keep_days" => Some(&self.receipts_keep_days),
            "receipts.max_total_logs" => Some(&self.receipts_max_total_logs),
            "receipts.record_args" => Some(&self.receipts_record_args),
            _ => None,
        }
    }

    /// Returns all `(key, source)` pairs in canonical display order.
    #[must_use]
    pub fn entries(&self) -> Vec<(&'static str, &ConfigSource)> {
        vec![
            ("version", &self.version),
            ("slots.count", &self.slots_count),
            ("run.memory", &self.run_memory),
            ("run.timeout", &self.run_timeout),
            ("run.queue_timeout", &self.run_queue_timeout),
            ("run.disk_floor", &self.run_disk_floor),
            ("run.log_cap", &self.run_log_cap),
            ("run.on_log_cap", &self.run_on_log_cap),
            ("run.threads", &self.run_threads),
            ("run.output", &self.run_output),
            ("run.sample_interval", &self.run_sample_interval),
            ("run.tmp_root", &self.run_tmp_root),
            ("run.grace.interrupt", &self.run_grace_interrupt),
            ("run.grace.terminate", &self.run_grace_terminate),
            ("run.grace.kill", &self.run_grace_kill),
            ("run.env", &self.run_env),
            ("policy.max_memory", &self.policy_max_memory),
            ("policy.max_timeout", &self.policy_max_timeout),
            ("policy.min_disk_floor", &self.policy_min_disk_floor),
            ("policy.allow_project_env", &self.policy_allow_project_env),
            ("check.max_agents", &self.check_max_agents),
            ("check.max_swap", &self.check_max_swap),
            ("check.agent_names", &self.check_agent_names),
            ("prune.older_than", &self.prune_older_than),
            ("prune.min_size", &self.prune_min_size),
            ("prune.keep", &self.prune_keep),
            ("prune.consumer_roots", &self.prune_consumer_roots),
            ("hook.mode", &self.hook_mode),
            ("hook.extra_heavy", &self.hook_extra_heavy),
            ("hook.never_heavy", &self.hook_never_heavy),
            ("receipts.keep_runs", &self.receipts_keep_runs),
            ("receipts.keep_days", &self.receipts_keep_days),
            ("receipts.max_total_logs", &self.receipts_max_total_logs),
            ("receipts.record_args", &self.receipts_record_args),
        ]
    }
}
