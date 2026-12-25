//! Configuration precedence merging and tilde path expansion (section 3.7.1).
//!
//! Precedence from lowest to highest:
//! 1. Built-in defaults (`Config::defaults_for_ram_bytes`)
//! 2. Global file (`~/.config/runleash/runleash.toml` or `RUNLEASH_CONFIG` / `--config`)
//! 3. Project file (nearest `runleash.toml` up to Git root, or cwd outside a repo)
//! 4. Environment variables (`RUNLEASH_MEMORY`, `RUNLEASH_TIMEOUT`,
//!    `RUNLEASH_QUEUE_TIMEOUT`, `RUNLEASH_DISK_FLOOR`, `RUNLEASH_THREADS`)
//! 5. Command-line flags

use core::fmt;
use std::path::{Path, PathBuf};

use crate::config::ceilings::{CeilingWarning, enforce_ceilings_with_sources};
use crate::config::parse::{
    RawGlobalConfig, RawProjectConfig, parse_env_override_pair, parse_threads_str,
    validate_grace_step, validate_sample_interval,
};
use crate::config::{
    Config, ConfigError, ConfigSource, ConfigSources, OnLogCap, OutputMode, TmpRoot,
};
use crate::units::{parse_duration, parse_size};

/// Environment variable overrides for `runleash` (section 3.7.1).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct EnvOverrides {
    pub memory: Option<String>,
    pub timeout: Option<String>,
    pub queue_timeout: Option<String>,
    pub disk_floor: Option<String>,
    pub threads: Option<String>,
}

/// Command-line flag overrides for `runleash` (sections 3.3.1, 3.5.1, 3.7.1).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct FlagOverrides {
    pub memory: Option<String>,
    pub timeout: Option<String>,
    pub queue_timeout: Option<String>,
    pub disk_floor: Option<String>,
    pub log_cap: Option<String>,
    pub on_log_cap: Option<OnLogCap>,
    pub threads: Option<String>,
    pub output: Option<OutputMode>,
    pub env_overrides: Vec<String>,
    pub older_than: Option<String>,
    pub min_size: Option<String>,
    pub keep: Vec<PathBuf>,
}

/// Non-fatal warning emitted during configuration resolution.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ConfigWarning {
    Ceiling(CeilingWarning),
    ProjectEnvIgnored { keys: Vec<String> },
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ceiling(w) => write!(f, "{}: {}", w.key, w.message),
            Self::ProjectEnvIgnored { keys } => write!(
                f,
                "ignoring project run.env ({}) because policy.allow_project_env is false",
                keys.join(", ")
            ),
        }
    }
}

/// Fully resolved effective configuration with per-key provenance and warnings.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedConfig {
    pub config: Config,
    pub sources: ConfigSources,
    pub warnings: Vec<ConfigWarning>,
}

/// Expands a leading `~` component against `home_dir` (section 3.7.1).
///
/// Uses path components (`Path::strip_prefix("~")`), never string prefix matching.
pub fn expand_tilde(
    key: &str,
    path: &Path,
    home_dir: Option<&Path>,
) -> Result<PathBuf, ConfigError> {
    if let Ok(rest) = path.strip_prefix("~") {
        let Some(home) = home_dir else {
            return Err(ConfigError::InvalidValue {
                key: key.to_owned(),
                message: format!(
                    "cannot expand `~` in `{}` without a resolved home directory",
                    path.to_string_lossy()
                ),
            });
        };
        if rest.as_os_str().is_empty() {
            Ok(home.to_path_buf())
        } else {
            Ok(home.join(rest))
        }
    } else {
        Ok(path.to_path_buf())
    }
}

/// Merges defaults, global config, project config, and environment overrides without flags.
pub fn merge_configs(
    defaults: &Config,
    global: Option<&RawGlobalConfig>,
    project: Option<&RawProjectConfig>,
    env: &EnvOverrides,
) -> Result<Config, ConfigError> {
    let global_path = PathBuf::from("<global>");
    let project_path = PathBuf::from("<project>");
    let resolved = resolve_config(
        defaults,
        global.map(|g| (global_path.as_path(), g)),
        project.map(|p| (project_path.as_path(), p)),
        env,
        &FlagOverrides::default(),
        None,
    )?;
    Ok(resolved.config)
}

/// Resolve from the smallest memory scope. Keep half the scope undivided until
/// the global slot count is known, even when the automatic cap loses a few bytes.
pub fn resolve_config_for_ram(
    ram_bytes: u64,
    global: Option<(&Path, &RawGlobalConfig)>,
    project: Option<(&Path, &RawProjectConfig)>,
    env: &EnvOverrides,
    flags: &FlagOverrides,
    home_dir: Option<&Path>,
) -> Result<ResolvedConfig, ConfigError> {
    resolve_layers(
        Config::defaults_for_ram_bytes(ram_bytes),
        ram_bytes / 2,
        global,
        project,
        env,
        flags,
        home_dir,
    )
}

/// Resolves effective configuration across all five precedence layers with full provenance
/// tracking, `~` expansion, project-env gating, and `[policy]` ceiling enforcement.
///
/// A caller supplying custom defaults provides an aggregate budget of slots times
/// the per-slot cap. Use [`resolve_config_for_ram`] when the scope total is available.
pub fn resolve_config(
    defaults: &Config,
    global: Option<(&Path, &RawGlobalConfig)>,
    project: Option<(&Path, &RawProjectConfig)>,
    env: &EnvOverrides,
    flags: &FlagOverrides,
    home_dir: Option<&Path>,
) -> Result<ResolvedConfig, ConfigError> {
    let budget = defaults
        .run
        .memory_bytes
        .saturating_mul(defaults.slots.count as u64);
    resolve_layers(
        defaults.clone(),
        budget,
        global,
        project,
        env,
        flags,
        home_dir,
    )
}

fn resolve_layers(
    mut config: Config,
    budget: u64,
    global: Option<(&Path, &RawGlobalConfig)>,
    project: Option<(&Path, &RawProjectConfig)>,
    env: &EnvOverrides,
    flags: &FlagOverrides,
    home_dir: Option<&Path>,
) -> Result<ResolvedConfig, ConfigError> {
    let mut sources = ConfigSources::default();
    let mut warnings = Vec::new();

    // Layer 2: Global config file.
    if let Some((path, raw)) = global {
        let src = ConfigSource::GlobalFile(path.to_path_buf());
        apply_global_layer(&mut config, &mut sources, raw, &src, home_dir, budget)?;
    }

    // Layer 3: Project config file.
    if let Some((path, raw)) = project {
        let src = ConfigSource::ProjectFile(path.to_path_buf());
        let project_dir = path.parent().filter(|p| !p.as_os_str().is_empty());
        apply_project_layer(
            &mut config,
            &mut sources,
            &mut warnings,
            raw,
            &src,
            home_dir,
            project_dir,
        )?;
    }

    // Layer 4: Environment variables.
    apply_env_layer(&mut config, &mut sources, env)?;

    // Layer 5: CLI flags.
    apply_flag_layer(&mut config, &mut sources, flags, home_dir)?;

    // Enforce global [policy] hard ceilings.
    let policy = config.policy.clone();
    let ceiling_warnings = enforce_ceilings_with_sources(&mut config, &mut sources, &policy)?;
    warnings.extend(ceiling_warnings.into_iter().map(ConfigWarning::Ceiling));

    Ok(ResolvedConfig {
        config,
        sources,
        warnings,
    })
}

fn apply_global_layer(
    config: &mut Config,
    sources: &mut ConfigSources,
    raw: &RawGlobalConfig,
    src: &ConfigSource,
    home_dir: Option<&Path>,
    budget: u64,
) -> Result<(), ConfigError> {
    if let Some(v) = raw.version {
        config.version = v;
        sources.version = src.clone();
    }

    if let Some(slots) = &raw.slots {
        if let Some(count) = slots.count {
            let Some(memory_bytes) = budget.checked_div(count as u64) else {
                return Err(ConfigError::InvalidValue {
                    key: "slots.count".to_owned(),
                    message: "slot count must be positive".to_owned(),
                });
            };
            config.run.memory_bytes = memory_bytes;
            config.slots.count = count;
            sources.slots_count = src.clone();
        }
    }

    if let Some(run) = &raw.run {
        apply_run_fields(config, sources, run, src, home_dir)?;
        if let Some(env_map) = &run.env {
            for (k, v) in env_map {
                config.run.env.insert(k.clone(), v.clone());
                sources.run_env_keys.insert(k.clone(), src.clone());
            }
            sources.run_env = src.clone();
        }
    }

    if let Some(policy) = &raw.policy {
        if let Some(max_mem) = policy.max_memory_bytes {
            config.policy.max_memory_bytes = max_mem;
            sources.policy_max_memory = src.clone();
        }
        if let Some(max_to) = policy.max_timeout {
            config.policy.max_timeout = max_to;
            sources.policy_max_timeout = src.clone();
        }
        if let Some(min_df) = policy.min_disk_floor_bytes {
            config.policy.min_disk_floor_bytes = min_df;
            sources.policy_min_disk_floor = src.clone();
        }
        if let Some(allow_env) = policy.allow_project_env {
            config.policy.allow_project_env = allow_env;
            sources.policy_allow_project_env = src.clone();
        }
    }

    if let Some(check) = &raw.check {
        if let Some(max_agents) = check.max_agents {
            config.check.max_agents = max_agents;
            sources.check_max_agents = src.clone();
        }
        if let Some(max_swap) = check.max_swap {
            config.check.max_swap = max_swap;
            sources.check_max_swap = src.clone();
        }
        if let Some(agent_names) = &check.agent_names {
            config.check.agent_names = agent_names.clone();
            sources.check_agent_names = src.clone();
        }
    }

    if let Some(prune) = &raw.prune {
        if let Some(older_than) = prune.older_than {
            config.prune.older_than = older_than;
            sources.prune_older_than = src.clone();
        }
        if let Some(min_size) = prune.min_size_bytes {
            config.prune.min_size_bytes = min_size;
            sources.prune_min_size = src.clone();
        }
        if let Some(keep) = &prune.keep {
            let mut expanded = Vec::with_capacity(keep.len());
            let mut keep_sources = Vec::with_capacity(keep.len());
            for path in keep {
                let p = expand_tilde("prune.keep", path, home_dir)?;
                if !expanded.contains(&p) {
                    expanded.push(p);
                    keep_sources.push(src.clone());
                }
            }
            config.prune.keep = expanded;
            sources.prune_keep_sources = keep_sources;
            sources.prune_keep = src.clone();
        }
        if let Some(roots) = &prune.consumer_roots {
            let mut expanded = Vec::with_capacity(roots.len());
            for path in roots {
                let p = expand_tilde("prune.consumer_roots", path, home_dir)?;
                if !expanded.contains(&p) {
                    expanded.push(p);
                }
            }
            config.prune.consumer_roots = expanded;
            sources.prune_consumer_roots = src.clone();
        }
    }

    if let Some(hook) = &raw.hook {
        if let Some(mode) = hook.mode {
            config.hook.mode = mode;
            sources.hook_mode = src.clone();
        }
        if let Some(extra) = &hook.extra_heavy {
            config.hook.extra_heavy = extra.clone();
            sources.hook_extra_heavy = src.clone();
        }
        if let Some(never) = &hook.never_heavy {
            config.hook.never_heavy = never.clone();
            sources.hook_never_heavy = src.clone();
        }
    }

    if let Some(receipts) = &raw.receipts {
        if let Some(keep_runs) = receipts.keep_runs {
            config.receipts.keep_runs = keep_runs;
            sources.receipts_keep_runs = src.clone();
        }
        if let Some(keep_days) = receipts.keep_days {
            config.receipts.keep_days = keep_days;
            sources.receipts_keep_days = src.clone();
        }
        if let Some(max_total_logs) = receipts.max_total_logs_bytes {
            config.receipts.max_total_logs_bytes = max_total_logs;
            sources.receipts_max_total_logs = src.clone();
        }
        if let Some(record_args) = receipts.record_args {
            config.receipts.record_args = record_args;
            sources.receipts_record_args = src.clone();
        }
    }

    Ok(())
}

fn apply_project_layer(
    config: &mut Config,
    sources: &mut ConfigSources,
    warnings: &mut Vec<ConfigWarning>,
    raw: &RawProjectConfig,
    src: &ConfigSource,
    home_dir: Option<&Path>,
    project_dir: Option<&Path>,
) -> Result<(), ConfigError> {
    if let Some(v) = raw.version {
        config.version = v;
        sources.version = src.clone();
    }

    if let Some(run) = &raw.run {
        apply_run_fields(config, sources, run, src, home_dir)?;
        if let Some(env_map) = &run.env {
            if config.policy.allow_project_env {
                for (k, v) in env_map {
                    config.run.env.insert(k.clone(), v.clone());
                    sources.run_env_keys.insert(k.clone(), src.clone());
                }
                if !env_map.is_empty() {
                    sources.run_env = src.clone();
                }
            } else if !env_map.is_empty() {
                warnings.push(ConfigWarning::ProjectEnvIgnored {
                    keys: env_map.keys().cloned().collect(),
                });
            }
        }
    }

    if let Some(prune) = &raw.prune {
        if let Some(keep) = &prune.keep {
            let mut added_any = false;
            for path in keep {
                let expanded = expand_tilde("prune.keep", path, home_dir)?;
                let resolved = if expanded.is_relative() {
                    match project_dir {
                        Some(dir) => dir.join(&expanded),
                        None => expanded,
                    }
                } else {
                    expanded
                };
                if !config.prune.keep.contains(&resolved) {
                    config.prune.keep.push(resolved);
                    sources.prune_keep_sources.push(src.clone());
                    added_any = true;
                }
            }
            if added_any || sources.prune_keep == ConfigSource::Default {
                sources.prune_keep = src.clone();
            }
        }
    }

    Ok(())
}

fn apply_run_fields(
    config: &mut Config,
    sources: &mut ConfigSources,
    run: &crate::config::parse::RawRunConfig,
    src: &ConfigSource,
    home_dir: Option<&Path>,
) -> Result<(), ConfigError> {
    if let Some(memory) = run.memory_bytes {
        config.run.memory_bytes = memory;
        sources.run_memory = src.clone();
    }
    if let Some(timeout) = run.timeout {
        config.run.timeout = timeout;
        sources.run_timeout = src.clone();
    }
    if let Some(queue_timeout) = run.queue_timeout {
        config.run.queue_timeout = queue_timeout;
        sources.run_queue_timeout = src.clone();
    }
    if let Some(disk_floor) = run.disk_floor_bytes {
        config.run.disk_floor_bytes = disk_floor;
        sources.run_disk_floor = src.clone();
    }
    if let Some(log_cap) = run.log_cap_bytes {
        config.run.log_cap_bytes = log_cap;
        sources.run_log_cap = src.clone();
    }
    if let Some(on_log_cap) = run.on_log_cap {
        config.run.on_log_cap = on_log_cap;
        sources.run_on_log_cap = src.clone();
    }
    if let Some(threads) = run.threads {
        config.run.threads = threads;
        sources.run_threads = src.clone();
    }
    if let Some(output) = run.output {
        config.run.output = output;
        sources.run_output = src.clone();
    }
    if let Some(sample_interval) = run.sample_interval {
        validate_sample_interval(sample_interval)?;
        config.run.sample_interval = sample_interval;
        sources.run_sample_interval = src.clone();
    }
    if let Some(tmp_root) = &run.tmp_root {
        config.run.tmp_root = match tmp_root {
            TmpRoot::Auto => TmpRoot::Auto,
            TmpRoot::Path(p) => TmpRoot::Path(expand_tilde("run.tmp_root", p, home_dir)?),
        };
        sources.run_tmp_root = src.clone();
    }
    if let Some(grace) = &run.grace {
        if let Some(interrupt) = grace.interrupt {
            validate_grace_step("run.grace.interrupt", interrupt)?;
            config.run.grace.interrupt = interrupt;
            sources.run_grace_interrupt = src.clone();
        }
        if let Some(terminate) = grace.terminate {
            validate_grace_step("run.grace.terminate", terminate)?;
            config.run.grace.terminate = terminate;
            sources.run_grace_terminate = src.clone();
        }
        if let Some(kill) = grace.kill {
            validate_grace_step("run.grace.kill", kill)?;
            config.run.grace.kill = kill;
            sources.run_grace_kill = src.clone();
        }
    }
    Ok(())
}

fn apply_env_layer(
    config: &mut Config,
    sources: &mut ConfigSources,
    env: &EnvOverrides,
) -> Result<(), ConfigError> {
    if let Some(raw) = &env.memory {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.memory".to_owned(),
            message: format!("RUNLEASH_MEMORY: {err}"),
        })?;
        if bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "run.memory".to_owned(),
                message: "RUNLEASH_MEMORY must be greater than 0".to_owned(),
            });
        }
        config.run.memory_bytes = bytes;
        sources.run_memory = ConfigSource::Env("RUNLEASH_MEMORY".to_owned());
    }

    if let Some(raw) = &env.timeout {
        let dur = parse_duration(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.timeout".to_owned(),
            message: format!("RUNLEASH_TIMEOUT: {err}"),
        })?;
        config.run.timeout = if dur.is_zero() { None } else { Some(dur) };
        sources.run_timeout = ConfigSource::Env("RUNLEASH_TIMEOUT".to_owned());
    }

    if let Some(raw) = &env.queue_timeout {
        let dur = parse_duration(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.queue_timeout".to_owned(),
            message: format!("RUNLEASH_QUEUE_TIMEOUT: {err}"),
        })?;
        config.run.queue_timeout = dur;
        sources.run_queue_timeout = ConfigSource::Env("RUNLEASH_QUEUE_TIMEOUT".to_owned());
    }

    if let Some(raw) = &env.disk_floor {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.disk_floor".to_owned(),
            message: format!("RUNLEASH_DISK_FLOOR: {err}"),
        })?;
        config.run.disk_floor_bytes = bytes;
        sources.run_disk_floor = ConfigSource::Env("RUNLEASH_DISK_FLOOR".to_owned());
    }

    if let Some(raw) = &env.threads {
        let threads = parse_threads_str("run.threads", raw).map_err(|err| match err {
            ConfigError::InvalidValue { key, message } => ConfigError::InvalidValue {
                key,
                message: format!("RUNLEASH_THREADS: {message}"),
            },
            other => other,
        })?;
        config.run.threads = threads;
        sources.run_threads = ConfigSource::Env("RUNLEASH_THREADS".to_owned());
    }

    Ok(())
}

fn apply_flag_layer(
    config: &mut Config,
    sources: &mut ConfigSources,
    flags: &FlagOverrides,
    home_dir: Option<&Path>,
) -> Result<(), ConfigError> {
    if let Some(raw) = &flags.memory {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.memory".to_owned(),
            message: format!("--memory: {err}"),
        })?;
        if bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "run.memory".to_owned(),
                message: "--memory must be greater than 0".to_owned(),
            });
        }
        config.run.memory_bytes = bytes;
        sources.run_memory = ConfigSource::Flag("--memory".to_owned());
    }

    if let Some(raw) = &flags.timeout {
        let dur = parse_duration(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.timeout".to_owned(),
            message: format!("--timeout: {err}"),
        })?;
        config.run.timeout = if dur.is_zero() { None } else { Some(dur) };
        sources.run_timeout = ConfigSource::Flag("--timeout".to_owned());
    }

    if let Some(raw) = &flags.queue_timeout {
        let dur = parse_duration(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.queue_timeout".to_owned(),
            message: format!("--queue-timeout: {err}"),
        })?;
        config.run.queue_timeout = dur;
        sources.run_queue_timeout = ConfigSource::Flag("--queue-timeout".to_owned());
    }

    if let Some(raw) = &flags.disk_floor {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.disk_floor".to_owned(),
            message: format!("--disk-floor: {err}"),
        })?;
        config.run.disk_floor_bytes = bytes;
        sources.run_disk_floor = ConfigSource::Flag("--disk-floor".to_owned());
    }

    if let Some(raw) = &flags.log_cap {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "run.log_cap".to_owned(),
            message: format!("--log-cap: {err}"),
        })?;
        if bytes == 0 {
            return Err(ConfigError::InvalidValue {
                key: "run.log_cap".to_owned(),
                message: "--log-cap must be greater than 0".to_owned(),
            });
        }
        config.run.log_cap_bytes = bytes;
        sources.run_log_cap = ConfigSource::Flag("--log-cap".to_owned());
    }

    if let Some(on_log_cap) = flags.on_log_cap {
        config.run.on_log_cap = on_log_cap;
        sources.run_on_log_cap = ConfigSource::Flag("--on-log-cap".to_owned());
    }

    if let Some(raw) = &flags.threads {
        let threads = parse_threads_str("run.threads", raw)?;
        config.run.threads = threads;
        sources.run_threads = ConfigSource::Flag("--threads".to_owned());
    }

    if let Some(output) = flags.output {
        config.run.output = output;
        sources.run_output = ConfigSource::Flag("--output".to_owned());
    }

    if !flags.env_overrides.is_empty() {
        let flag_src = ConfigSource::Flag("--env".to_owned());
        for pair in &flags.env_overrides {
            let (k, v) = parse_env_override_pair(pair)?;
            config.run.env.insert(k.clone(), v);
            sources.run_env_keys.insert(k, flag_src.clone());
        }
        sources.run_env = flag_src;
    }

    if let Some(raw) = &flags.older_than {
        let dur = parse_duration(raw).map_err(|err| ConfigError::InvalidValue {
            key: "prune.older_than".to_owned(),
            message: format!("--older-than: {err}"),
        })?;
        config.prune.older_than = dur;
        sources.prune_older_than = ConfigSource::Flag("--older-than".to_owned());
    }

    if let Some(raw) = &flags.min_size {
        let bytes = parse_size(raw).map_err(|err| ConfigError::InvalidValue {
            key: "prune.min_size".to_owned(),
            message: format!("--min-size: {err}"),
        })?;
        config.prune.min_size_bytes = bytes;
        sources.prune_min_size = ConfigSource::Flag("--min-size".to_owned());
    }

    if !flags.keep.is_empty() {
        let flag_src = ConfigSource::Flag("--keep".to_owned());
        let mut added_any = false;
        for path in &flags.keep {
            let p = expand_tilde("prune.keep", path, home_dir)?;
            if !config.prune.keep.contains(&p) {
                config.prune.keep.push(p);
                sources.prune_keep_sources.push(flag_src.clone());
                added_any = true;
            }
        }
        if added_any || sources.prune_keep == ConfigSource::Default {
            sources.prune_keep = flag_src;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::*;
    use crate::config::parse::{
        RawPolicyConfig, RawProjectPruneConfig, RawRunConfig, parse_global_toml, parse_project_toml,
    };
    use crate::config::{ALL_CONFIG_KEYS, HookMode, MaxAgents, MaxSwap, ThreadsSetting};

    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;

    #[test]
    fn default_memory_splits_half_the_scope_across_configured_slots() {
        let global = parse_global_toml("[slots]\ncount = 4").unwrap();
        let resolved = resolve_config(
            &Config::defaults_for_ram_bytes(8 * GIB),
            Some((Path::new("global.toml"), &global)),
            None,
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert_eq!(resolved.config.run.memory_bytes, GIB);
        assert_eq!(resolved.sources.run_memory, ConfigSource::Default);

        // The automatic three-slot cap would lose a byte when multiplied back up.
        let exact = resolve_config_for_ram(
            20 * GIB,
            Some((Path::new("global.toml"), &global)),
            None,
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert_eq!(exact.config.run.memory_bytes, 10 * GIB / 4);
    }

    #[test]
    fn every_config_key_tracks_default_and_global_source() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let default_resolved = resolve_config(
            &defaults,
            None,
            None,
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();

        for &key in ALL_CONFIG_KEYS {
            assert_eq!(
                default_resolved.sources.source_for(key),
                Some(&ConfigSource::Default),
                "expected Default source for `{key}`"
            );
        }

        let global_toml = r#"
version = 1

[slots]
count = 3

[run]
memory = "5GiB"
timeout = "45m"
queue_timeout = "15m"
disk_floor = "8GiB"
log_cap = "32MiB"
on_log_cap = "kill"
threads = 4
output = "log"
sample_interval = "250ms"
tmp_root = "~/rl-tmp"

[run.grace]
interrupt = "1s"
terminate = "2s"
kill = "4s"

[run.env]
CI = "1"

[policy]
max_memory = "10GiB"
max_timeout = "90m"
min_disk_floor = "4GiB"
allow_project_env = true

[check]
max_agents = 6
max_swap = "6GiB"
agent_names = ["claude", "codex"]

[prune]
older_than = "14d"
min_size = "2MiB"
keep = ["~/code/shared-env"]
consumer_roots = ["~/code"]

[hook]
mode = "observe"
extra_heavy = ["just test"]
never_heavy = ["npm run dev"]

[receipts]
keep_runs = 100
keep_days = 7
max_total_logs = "512MiB"
record_args = false
"#;

        let raw_global = parse_global_toml(global_toml).unwrap();
        let global_path = PathBuf::from("/home/alice/.config/runleash/runleash.toml");
        let home = PathBuf::from("/home/alice");

        let resolved = resolve_config(
            &defaults,
            Some((&global_path, &raw_global)),
            None,
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            Some(&home),
        )
        .unwrap();

        let expected_src = ConfigSource::GlobalFile(global_path);
        for &key in ALL_CONFIG_KEYS {
            assert_eq!(
                resolved.sources.source_for(key),
                Some(&expected_src),
                "expected GlobalFile source for `{key}`"
            );
        }

        assert_eq!(resolved.config.slots.count, 3);
        assert_eq!(resolved.config.run.memory_bytes, 5 * GIB);
        assert_eq!(
            resolved.config.run.timeout,
            Some(Duration::from_secs(45 * 60))
        );
        assert_eq!(
            resolved.config.run.tmp_root,
            TmpRoot::Path(PathBuf::from("/home/alice/rl-tmp"))
        );
        assert_eq!(
            resolved.config.prune.keep,
            vec![PathBuf::from("/home/alice/code/shared-env")]
        );
        assert_eq!(
            resolved.config.prune.consumer_roots,
            vec![PathBuf::from("/home/alice/code")]
        );
        assert_eq!(resolved.config.check.max_agents, MaxAgents::Fixed(6));
        assert_eq!(resolved.config.check.max_swap, MaxSwap::Bytes(6 * GIB));
        assert_eq!(resolved.config.hook.mode, HookMode::Observe);
        assert!(!resolved.config.receipts.record_args);
        assert!(resolved.warnings.is_empty());
    }

    #[test]
    fn precedence_order_defaults_global_project_env_flags() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let global = parse_global_toml(
            r#"
[run]
memory = "3GiB"
timeout = "20m"
queue_timeout = "10m"
disk_floor = "8GiB"
threads = 2
log_cap = "32MiB"
"#,
        )
        .unwrap();
        let project = parse_project_toml(
            r#"
[run]
memory = "5GiB"
timeout = "40m"
queue_timeout = "12m"
disk_floor = "9GiB"
threads = 4
log_cap = "48MiB"
[prune]
keep = ["fixtures/venv"]
"#,
        )
        .unwrap();

        let env = EnvOverrides {
            memory: Some("6GiB".to_owned()),
            timeout: Some("50m".to_owned()),
            queue_timeout: Some("15m".to_owned()),
            disk_floor: Some("11GiB".to_owned()),
            threads: Some("6".to_owned()),
        };

        let flags = FlagOverrides {
            memory: Some("7GiB".to_owned()),
            log_cap: Some("96MiB".to_owned()),
            on_log_cap: Some(OnLogCap::Kill),
            output: Some(OutputMode::Log),
            ..FlagOverrides::default()
        };

        let global_path = PathBuf::from("/etc/runleash.toml");
        let project_path = PathBuf::from("/repo/runleash.toml");
        let resolved = resolve_config(
            &defaults,
            Some((&global_path, &global)),
            Some((&project_path, &project)),
            &env,
            &flags,
            None,
        )
        .unwrap();

        assert_eq!(resolved.config.run.memory_bytes, 7 * GIB);
        assert_eq!(
            resolved.sources.run_memory,
            ConfigSource::Flag("--memory".to_owned())
        );

        assert_eq!(
            resolved.config.run.timeout,
            Some(Duration::from_secs(50 * 60))
        );
        assert_eq!(
            resolved.sources.run_timeout,
            ConfigSource::Env("RUNLEASH_TIMEOUT".to_owned())
        );

        assert_eq!(
            resolved.config.run.queue_timeout,
            Duration::from_secs(15 * 60)
        );
        assert_eq!(
            resolved.sources.run_queue_timeout,
            ConfigSource::Env("RUNLEASH_QUEUE_TIMEOUT".to_owned())
        );

        assert_eq!(resolved.config.run.disk_floor_bytes, 11 * GIB);
        assert_eq!(
            resolved.sources.run_disk_floor,
            ConfigSource::Env("RUNLEASH_DISK_FLOOR".to_owned())
        );

        assert_eq!(resolved.config.run.threads, ThreadsSetting::Fixed(6));
        assert_eq!(
            resolved.sources.run_threads,
            ConfigSource::Env("RUNLEASH_THREADS".to_owned())
        );

        assert_eq!(resolved.config.run.log_cap_bytes, 96 * MIB);
        assert_eq!(
            resolved.sources.run_log_cap,
            ConfigSource::Flag("--log-cap".to_owned())
        );
        assert_eq!(resolved.config.run.on_log_cap, OnLogCap::Kill);
        assert_eq!(
            resolved.sources.run_on_log_cap,
            ConfigSource::Flag("--on-log-cap".to_owned())
        );
        assert_eq!(resolved.config.run.output, OutputMode::Log);
        assert_eq!(
            resolved.sources.run_output,
            ConfigSource::Flag("--output".to_owned())
        );
        assert_eq!(
            resolved.config.prune.keep,
            vec![PathBuf::from("/repo/fixtures/venv")]
        );
        assert_eq!(
            resolved.sources.prune_keep,
            ConfigSource::ProjectFile(project_path)
        );
    }

    #[test]
    fn project_env_ignored_unless_policy_allows_it() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let project = parse_project_toml("[run.env]\nLD_PRELOAD = \"/evil.so\"\n").unwrap();
        let project_path = PathBuf::from("/repo/runleash.toml");

        // Default allow_project_env = false -> ignored with warning.
        let r1 = resolve_config(
            &defaults,
            None,
            Some((&project_path, &project)),
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert!(r1.config.run.env.is_empty());
        assert_eq!(r1.sources.run_env, ConfigSource::Default);
        assert_eq!(
            r1.warnings,
            vec![ConfigWarning::ProjectEnvIgnored {
                keys: vec!["LD_PRELOAD".to_owned()]
            }]
        );

        // Global sets allow_project_env = true -> merged.
        let global =
            parse_global_toml("[run.env]\nCI = \"1\"\n[policy]\nallow_project_env = true\n")
                .unwrap();
        let global_path = PathBuf::from("/home/u/.config/runleash/runleash.toml");
        let r2 = resolve_config(
            &defaults,
            Some((&global_path, &global)),
            Some((&project_path, &project)),
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert_eq!(r2.config.run.env.get("CI").map(String::as_str), Some("1"));
        assert_eq!(
            r2.config.run.env.get("LD_PRELOAD").map(String::as_str),
            Some("/evil.so")
        );
        assert_eq!(
            r2.sources.run_env_keys.get("CI"),
            Some(&ConfigSource::GlobalFile(global_path))
        );
        assert_eq!(
            r2.sources.run_env_keys.get("LD_PRELOAD"),
            Some(&ConfigSource::ProjectFile(project_path))
        );
        assert!(r2.warnings.is_empty());
    }

    #[test]
    fn project_keep_extends_global_keep_without_dropping_it() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let global = parse_global_toml("[prune]\nkeep = [\"~/shared\"]\n").unwrap();
        let project =
            parse_project_toml("[prune]\nkeep = [\"~/shared\", \"fixtures/venv\"]\n").unwrap();
        let home = PathBuf::from("/home/dev");
        let global_path = PathBuf::from("/home/dev/.config/runleash/runleash.toml");
        let project_path = PathBuf::from("/work/app/runleash.toml");
        let flags = FlagOverrides {
            keep: vec![PathBuf::from("/tmp/flag-keep")],
            ..FlagOverrides::default()
        };

        let resolved = resolve_config(
            &defaults,
            Some((&global_path, &global)),
            Some((&project_path, &project)),
            &EnvOverrides::default(),
            &flags,
            Some(&home),
        )
        .unwrap();

        assert_eq!(
            resolved.config.prune.keep,
            vec![
                PathBuf::from("/home/dev/shared"),
                PathBuf::from("/work/app/fixtures/venv"),
                PathBuf::from("/tmp/flag-keep"),
            ]
        );
        assert_eq!(
            resolved.sources.prune_keep_sources,
            vec![
                ConfigSource::GlobalFile(global_path),
                ConfigSource::ProjectFile(project_path),
                ConfigSource::Flag("--keep".to_owned()),
            ]
        );
    }

    #[test]
    fn merge_rejects_out_of_range_sample_interval_and_grace_in_project_config() {
        use crate::config::parse::RawGraceConfig;

        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let project_path = PathBuf::from("/repo/runleash.toml");

        for bad_interval in [
            Duration::ZERO,
            Duration::from_millis(49),
            Duration::from_millis(5_001),
            Duration::from_secs(30),
        ] {
            let project = RawProjectConfig {
                version: Some(1),
                run: Some(RawRunConfig {
                    sample_interval: Some(bad_interval),
                    ..Default::default()
                }),
                prune: None,
            };
            let err = resolve_config(
                &defaults,
                None,
                Some((&project_path, &project)),
                &EnvOverrides::default(),
                &FlagOverrides::default(),
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "run.sample_interval"),
                "expected InvalidValue(run.sample_interval) for {bad_interval:?}, got {err:?}"
            );
        }

        let bad_graces = [
            (
                RawGraceConfig {
                    interrupt: Some(Duration::from_secs(61)),
                    ..Default::default()
                },
                "run.grace.interrupt",
            ),
            (
                RawGraceConfig {
                    terminate: Some(Duration::from_millis(60_001)),
                    ..Default::default()
                },
                "run.grace.terminate",
            ),
            (
                RawGraceConfig {
                    kill: Some(Duration::from_secs(120)),
                    ..Default::default()
                },
                "run.grace.kill",
            ),
        ];

        for (grace, expected_key) in bad_graces {
            let project = RawProjectConfig {
                version: Some(1),
                run: Some(RawRunConfig {
                    grace: Some(grace),
                    ..Default::default()
                }),
                prune: None,
            };
            let err = resolve_config(
                &defaults,
                None,
                Some((&project_path, &project)),
                &EnvOverrides::default(),
                &FlagOverrides::default(),
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue { ref key, .. } if key == expected_key),
                "expected InvalidValue({expected_key}), got {err:?}"
            );
        }

        // Valid edge bounds succeed in project config.
        let valid_edge_low = RawProjectConfig {
            version: Some(1),
            run: Some(RawRunConfig {
                sample_interval: Some(Duration::from_millis(50)),
                grace: Some(RawGraceConfig {
                    interrupt: Some(Duration::ZERO),
                    terminate: Some(Duration::from_secs(60)),
                    kill: Some(Duration::from_secs(60)),
                }),
                ..Default::default()
            }),
            prune: None,
        };
        let r_low = resolve_config(
            &defaults,
            None,
            Some((&project_path, &valid_edge_low)),
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert_eq!(r_low.config.run.sample_interval, Duration::from_millis(50));
        assert_eq!(r_low.config.run.grace.interrupt, Duration::ZERO);
        assert_eq!(r_low.config.run.grace.terminate, Duration::from_secs(60));
        assert_eq!(r_low.config.run.grace.kill, Duration::from_secs(60));

        let valid_edge_high = RawProjectConfig {
            version: Some(1),
            run: Some(RawRunConfig {
                sample_interval: Some(Duration::from_secs(5)),
                ..Default::default()
            }),
            prune: None,
        };
        let r_high = resolve_config(
            &defaults,
            None,
            Some((&project_path, &valid_edge_high)),
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();
        assert_eq!(r_high.config.run.sample_interval, Duration::from_secs(5));
    }

    #[test]
    fn tilde_expansion_requires_home_only_when_tilde_used() {
        let home = PathBuf::from("/home/pwuser");
        assert_eq!(
            expand_tilde("prune.keep", Path::new("~"), Some(&home)).unwrap(),
            PathBuf::from("/home/pwuser")
        );
        assert_eq!(
            expand_tilde("prune.keep", Path::new("~/code"), Some(&home)).unwrap(),
            PathBuf::from("/home/pwuser/code")
        );
        assert_eq!(
            expand_tilde("prune.keep", Path::new("~other/code"), None).unwrap(),
            PathBuf::from("~other/code")
        );
        assert_eq!(
            expand_tilde("prune.keep", Path::new("/abs/code"), None).unwrap(),
            PathBuf::from("/abs/code")
        );
        assert!(matches!(
            expand_tilde("prune.keep", Path::new("~/code"), None),
            Err(ConfigError::InvalidValue { key, .. }) if key == "prune.keep"
        ));
    }

    #[test]
    fn env_invalid_values_return_invalid_value_errors() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);

        let bad_envs = [
            (
                EnvOverrides {
                    memory: Some("0".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.memory",
            ),
            (
                EnvOverrides {
                    memory: Some("not-a-size".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.memory",
            ),
            (
                EnvOverrides {
                    timeout: Some("10".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.timeout",
            ),
            (
                EnvOverrides {
                    queue_timeout: Some("-5s".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.queue_timeout",
            ),
            (
                EnvOverrides {
                    disk_floor: Some("abc".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.disk_floor",
            ),
            (
                EnvOverrides {
                    threads: Some("0".to_owned()),
                    ..EnvOverrides::default()
                },
                "run.threads",
            ),
        ];

        for (env, expected_key) in bad_envs {
            let err = merge_configs(&defaults, None, None, &env).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue { ref key, .. } if key == expected_key),
                "expected InvalidValue({expected_key}), got {err:?}"
            );
        }
    }

    #[test]
    fn every_project_allowed_key_tracks_project_source() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let global = parse_global_toml("[policy]\nallow_project_env = true\n").unwrap();
        let project = parse_project_toml(
            r#"
version = 1

[run]
memory = "6GiB"
timeout = "45m"
queue_timeout = "10m"
disk_floor = "8GiB"
log_cap = "32MiB"
on_log_cap = "kill"
threads = "off"
output = "stream"
sample_interval = "250ms"
tmp_root = "/tmp/proj-rl"

[run.grace]
interrupt = "1s"
terminate = "2s"
kill = "4s"

[run.env]
APP_MODE = "test"

[prune]
keep = ["fixtures/venv"]
"#,
        )
        .unwrap();

        let global_path = PathBuf::from("/home/u/.config/runleash/runleash.toml");
        let project_path = PathBuf::from("/work/repo/runleash.toml");
        let resolved = resolve_config(
            &defaults,
            Some((&global_path, &global)),
            Some((&project_path, &project)),
            &EnvOverrides::default(),
            &FlagOverrides::default(),
            None,
        )
        .unwrap();

        let expected = ConfigSource::ProjectFile(project_path);
        for key in [
            "version",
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
            "prune.keep",
        ] {
            assert_eq!(
                resolved.sources.source_for(key),
                Some(&expected),
                "expected ProjectFile source for `{key}`"
            );
        }
    }

    #[test]
    fn every_flag_override_tracks_flag_source_and_validates_errors() {
        let defaults = Config::defaults_for_ram_bytes(16 * GIB);
        let flags = FlagOverrides {
            memory: Some("5GiB".to_owned()),
            timeout: Some("20m".to_owned()),
            queue_timeout: Some("0".to_owned()),
            disk_floor: Some("6GiB".to_owned()),
            log_cap: Some("16MiB".to_owned()),
            on_log_cap: Some(OnLogCap::Kill),
            threads: Some("2".to_owned()),
            output: Some(OutputMode::Stream),
            env_overrides: vec!["RUST_LOG=info".to_owned()],
            older_than: Some("3d".to_owned()),
            min_size: Some("4MiB".to_owned()),
            keep: vec![PathBuf::from("/tmp/flag-keep")],
        };

        let resolved = resolve_config(
            &defaults,
            None,
            None,
            &EnvOverrides::default(),
            &flags,
            None,
        )
        .unwrap();

        for (key, flag) in [
            ("run.memory", "--memory"),
            ("run.timeout", "--timeout"),
            ("run.queue_timeout", "--queue-timeout"),
            ("run.disk_floor", "--disk-floor"),
            ("run.log_cap", "--log-cap"),
            ("run.on_log_cap", "--on-log-cap"),
            ("run.threads", "--threads"),
            ("run.output", "--output"),
            ("run.env", "--env"),
            ("prune.older_than", "--older-than"),
            ("prune.min_size", "--min-size"),
            ("prune.keep", "--keep"),
        ] {
            assert_eq!(
                resolved.sources.source_for(key),
                Some(&ConfigSource::Flag(flag.to_owned())),
                "expected Flag({flag}) source for `{key}`"
            );
        }

        // Invalid flag values return ConfigError::InvalidValue
        let bad_flag_cases = [
            (
                FlagOverrides {
                    memory: Some("0".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.memory",
            ),
            (
                FlagOverrides {
                    timeout: Some("bad".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.timeout",
            ),
            (
                FlagOverrides {
                    queue_timeout: Some("bad".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.queue_timeout",
            ),
            (
                FlagOverrides {
                    disk_floor: Some("bad".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.disk_floor",
            ),
            (
                FlagOverrides {
                    log_cap: Some("0".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.log_cap",
            ),
            (
                FlagOverrides {
                    threads: Some("0".to_owned()),
                    ..FlagOverrides::default()
                },
                "run.threads",
            ),
            (
                FlagOverrides {
                    env_overrides: vec!["NO_EQUALS_SIGN".to_owned()],
                    ..FlagOverrides::default()
                },
                "run.env",
            ),
            (
                FlagOverrides {
                    older_than: Some("bad".to_owned()),
                    ..FlagOverrides::default()
                },
                "prune.older_than",
            ),
            (
                FlagOverrides {
                    min_size: Some("bad".to_owned()),
                    ..FlagOverrides::default()
                },
                "prune.min_size",
            ),
        ];

        for (bad_flags, expected_key) in bad_flag_cases {
            let err = resolve_config(
                &defaults,
                None,
                None,
                &EnvOverrides::default(),
                &bad_flags,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue { ref key, .. } if key == expected_key),
                "expected InvalidValue({expected_key}), got {err:?}"
            );
        }
    }

    proptest! {
        #[test]
        fn prop_merged_config_always_obeys_policy_ceilings(
            ram_gib in 8u64..=64u64,
            max_mem_mib in 64u64..=16_384u64,
            max_timeout_secs in 60u64..=14_400u64,
            min_disk_mib in 0u64..=8_192u64,
            proj_mem_mib in 1u64..=32_768u64,
            proj_timeout_secs in 0u64..=28_800u64,
            proj_disk_mib in 0u64..=16_384u64,
            allow_proj_env in any::<bool>(),
        ) {
            let defaults = Config::defaults_for_ram_bytes(ram_gib * GIB);

            let global = RawGlobalConfig {
                policy: Some(RawPolicyConfig {
                    max_memory_bytes: Some(max_mem_mib * MIB),
                    max_timeout: Some(Duration::from_secs(max_timeout_secs)),
                    min_disk_floor_bytes: Some(min_disk_mib * MIB),
                    allow_project_env: Some(allow_proj_env),
                }),
                prune: Some(crate::config::parse::RawPruneConfig {
                    keep: Some(vec![PathBuf::from("/global/protected")]),
                    ..Default::default()
                }),
                ..Default::default()
            };

            let mut proj_env = BTreeMap::new();
            proj_env.insert("PROJECT_VAR".to_owned(), "1".to_owned());

            let project = RawProjectConfig {
                version: Some(1),
                run: Some(RawRunConfig {
                    memory_bytes: Some(proj_mem_mib * MIB),
                    timeout: Some(if proj_timeout_secs == 0 {
                        None
                    } else {
                        Some(Duration::from_secs(proj_timeout_secs))
                    }),
                    disk_floor_bytes: Some(proj_disk_mib * MIB),
                    env: Some(proj_env),
                    ..Default::default()
                }),
                prune: Some(RawProjectPruneConfig {
                    keep: Some(vec![PathBuf::from("local/venv")]),
                }),
            };

            let gpath = PathBuf::from("/etc/runleash.toml");
            let ppath = PathBuf::from("/repo/runleash.toml");
            let resolved = resolve_config(
                &defaults,
                Some((&gpath, &global)),
                Some((&ppath, &project)),
                &EnvOverrides::default(),
                &FlagOverrides::default(),
                None,
            ).unwrap();

            // Policy invariants must hold on every resolved config.
            prop_assert!(resolved.config.run.memory_bytes <= resolved.config.policy.max_memory_bytes);
            prop_assert!(resolved.config.run.timeout.is_some());
            if let Some(t) = resolved.config.run.timeout {
                prop_assert!(t <= resolved.config.policy.max_timeout);
            }
            prop_assert!(resolved.config.run.disk_floor_bytes >= resolved.config.policy.min_disk_floor_bytes);

            // Global keep path is never dropped by project keep.
            prop_assert!(resolved.config.prune.keep.contains(&PathBuf::from("/global/protected")));
            prop_assert!(resolved.config.prune.keep.contains(&PathBuf::from("/repo/local/venv")));

            // Project env is strictly gated by allow_project_env.
            prop_assert_eq!(resolved.config.run.env.contains_key("PROJECT_VAR"), allow_proj_env);

            // Source tracks clamping accurately.
            if proj_mem_mib * MIB > max_mem_mib * MIB {
                prop_assert_eq!(resolved.sources.run_memory, ConfigSource::ClampedByPolicy);
            } else {
                prop_assert_eq!(resolved.sources.run_memory, ConfigSource::ProjectFile(ppath.clone()));
            }
            if proj_timeout_secs == 0 || proj_timeout_secs > max_timeout_secs {
                prop_assert_eq!(resolved.sources.run_timeout, ConfigSource::ClampedByPolicy);
            } else {
                prop_assert_eq!(resolved.sources.run_timeout, ConfigSource::ProjectFile(ppath.clone()));
            }
            if proj_disk_mib * MIB < min_disk_mib * MIB {
                prop_assert_eq!(resolved.sources.run_disk_floor, ConfigSource::ClampedByPolicy);
            } else {
                prop_assert_eq!(resolved.sources.run_disk_floor, ConfigSource::ProjectFile(ppath));
            }
        }

        #[test]
        fn prop_env_above_ceiling_always_errors(
            max_mem_mib in 64u64..=4096u64,
            delta_mib in 1u64..=4096u64,
        ) {
            let defaults = Config::defaults_for_ram_bytes(16 * GIB);
            let global = RawGlobalConfig {
                policy: Some(RawPolicyConfig {
                    max_memory_bytes: Some(max_mem_mib * MIB),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let env = EnvOverrides {
                memory: Some(format!("{}MiB", max_mem_mib + delta_mib)),
                ..Default::default()
            };
            let res = merge_configs(&defaults, Some(&global), None, &env);
            let is_ceiling_err = matches!(
                res,
                Err(ConfigError::CeilingExceeded { ref key, .. }) if key == "run.memory"
            );
            prop_assert!(is_ceiling_err, "expected CeilingExceeded for run.memory, got {res:?}");
        }
    }
}
