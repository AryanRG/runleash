//! Human and JSON output renderers for `runleash config` (sections 3.1 and 3.7).

use std::fmt::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use runleash_core::config::{
    Config, ConfigSource, MaxAgents, MaxSwap, ResolvedConfig, ThreadsSetting, TmpRoot,
};
use runleash_core::units::{duration_to_ms_u64, format_duration, format_size};
use runleash_sys::unix::home::{GlobalConfigPathSource, ResolvedHome, StateDirSource};
use serde_json::{Map, Value, json};

pub const CONFIG_SHOW_SCHEMA_V1: &str = "runleash.config.show/v1";
pub const CONFIG_PATH_SCHEMA_V1: &str = "runleash.config.path/v1";
pub const CONFIG_VALIDATE_SCHEMA_V1: &str = "runleash.config.validate/v1";
pub const REDACTED_VALUE: &str = "<redacted>";

/// Resolved configuration and state paths for `config path`, `config show`, and `config validate`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigPathInfo {
    pub state_dir: PathBuf,
    pub state_dir_source: StateDirSource,
    pub global_config: Option<PathBuf>,
    pub global_config_exists: bool,
    pub global_config_source: GlobalConfigPathSource,
    pub project_config: Option<PathBuf>,
    pub project_config_exists: bool,
    pub home: Option<ResolvedHome>,
    pub degraded: Vec<&'static str>,
    pub warnings: Vec<String>,
}

/// Formats effective configuration values without sources (legacy helper).
#[must_use]
pub fn format_config_human(config: &Config) -> String {
    let resolved = ResolvedConfig {
        config: config.clone(),
        sources: runleash_core::config::ConfigSources::default(),
        warnings: Vec::new(),
    };
    format_config_show_human(&resolved)
}

/// Formats effective configuration with resolved value and provenance source for every key.
#[must_use]
pub fn format_config_show_human(resolved: &ResolvedConfig) -> String {
    let c = &resolved.config;
    let s = &resolved.sources;

    let timeout_str = match c.run.timeout {
        Some(d) => format_duration(d),
        None => "0 (unlimited)".to_owned(),
    };

    let mut rows: Vec<(String, String, &ConfigSource)> = vec![
        ("version".to_owned(), c.version.to_string(), &s.version),
        (
            "slots.count".to_owned(),
            c.slots.count.to_string(),
            &s.slots_count,
        ),
        (
            "run.memory".to_owned(),
            format_size(c.run.memory_bytes),
            &s.run_memory,
        ),
        ("run.timeout".to_owned(), timeout_str, &s.run_timeout),
        (
            "run.queue_timeout".to_owned(),
            format_duration(c.run.queue_timeout),
            &s.run_queue_timeout,
        ),
        (
            "run.disk_floor".to_owned(),
            format_size(c.run.disk_floor_bytes),
            &s.run_disk_floor,
        ),
        (
            "run.log_cap".to_owned(),
            format_size(c.run.log_cap_bytes),
            &s.run_log_cap,
        ),
        (
            "run.on_log_cap".to_owned(),
            c.run.on_log_cap.to_string(),
            &s.run_on_log_cap,
        ),
        (
            "run.threads".to_owned(),
            c.run.threads.to_string(),
            &s.run_threads,
        ),
        (
            "run.output".to_owned(),
            c.run.output.to_string(),
            &s.run_output,
        ),
        (
            "run.sample_interval".to_owned(),
            format_duration(c.run.sample_interval),
            &s.run_sample_interval,
        ),
        (
            "run.tmp_root".to_owned(),
            c.run.tmp_root.to_string(),
            &s.run_tmp_root,
        ),
        (
            "run.grace.interrupt".to_owned(),
            format_duration(c.run.grace.interrupt),
            &s.run_grace_interrupt,
        ),
        (
            "run.grace.terminate".to_owned(),
            format_duration(c.run.grace.terminate),
            &s.run_grace_terminate,
        ),
        (
            "run.grace.kill".to_owned(),
            format_duration(c.run.grace.kill),
            &s.run_grace_kill,
        ),
    ];

    if c.run.env.is_empty() {
        rows.push(("run.env".to_owned(), "{}".to_owned(), &s.run_env));
    } else {
        for key in c.run.env.keys() {
            let entry_src = s.run_env_keys.get(key).unwrap_or(&s.run_env);
            rows.push((
                format!("run.env.{key}"),
                REDACTED_VALUE.to_owned(),
                entry_src,
            ));
        }
    }

    rows.extend([
        (
            "policy.max_memory".to_owned(),
            format_size(c.policy.max_memory_bytes),
            &s.policy_max_memory,
        ),
        (
            "policy.max_timeout".to_owned(),
            format_duration(c.policy.max_timeout),
            &s.policy_max_timeout,
        ),
        (
            "policy.min_disk_floor".to_owned(),
            format_size(c.policy.min_disk_floor_bytes),
            &s.policy_min_disk_floor,
        ),
        (
            "policy.allow_project_env".to_owned(),
            c.policy.allow_project_env.to_string(),
            &s.policy_allow_project_env,
        ),
        (
            "check.max_agents".to_owned(),
            c.check.max_agents.to_string(),
            &s.check_max_agents,
        ),
        (
            "check.max_swap".to_owned(),
            c.check.max_swap.to_string(),
            &s.check_max_swap,
        ),
        (
            "check.agent_names".to_owned(),
            format_string_list(&c.check.agent_names),
            &s.check_agent_names,
        ),
        (
            "prune.older_than".to_owned(),
            format_duration(c.prune.older_than),
            &s.prune_older_than,
        ),
        (
            "prune.min_size".to_owned(),
            format_size(c.prune.min_size_bytes),
            &s.prune_min_size,
        ),
    ]);

    if c.prune.keep.is_empty() {
        rows.push(("prune.keep".to_owned(), "[]".to_owned(), &s.prune_keep));
    } else {
        for (idx, path) in c.prune.keep.iter().enumerate() {
            let entry_src = s.prune_keep_sources.get(idx).unwrap_or(&s.prune_keep);
            rows.push((
                format!("prune.keep[{idx}]"),
                format!("{:?}", path.to_string_lossy()),
                entry_src,
            ));
        }
    }

    rows.extend([
        (
            "prune.consumer_roots".to_owned(),
            format_path_list(&c.prune.consumer_roots),
            &s.prune_consumer_roots,
        ),
        (
            "hook.mode".to_owned(),
            c.hook.mode.to_string(),
            &s.hook_mode,
        ),
        (
            "hook.extra_heavy".to_owned(),
            format_string_list(&c.hook.extra_heavy),
            &s.hook_extra_heavy,
        ),
        (
            "hook.never_heavy".to_owned(),
            format_string_list(&c.hook.never_heavy),
            &s.hook_never_heavy,
        ),
        (
            "receipts.keep_runs".to_owned(),
            c.receipts.keep_runs.to_string(),
            &s.receipts_keep_runs,
        ),
        (
            "receipts.keep_days".to_owned(),
            c.receipts.keep_days.to_string(),
            &s.receipts_keep_days,
        ),
        (
            "receipts.max_total_logs".to_owned(),
            format_size(c.receipts.max_total_logs_bytes),
            &s.receipts_max_total_logs,
        ),
        (
            "receipts.record_args".to_owned(),
            c.receipts.record_args.to_string(),
            &s.receipts_record_args,
        ),
    ]);

    let mut out = String::new();
    for (key, value, source) in rows {
        let _ = writeln!(out, "{key:<26} = {value}  # {}", source.display_label());
    }
    out
}

/// Renders `runleash config show --json` with integer bytes, integer milliseconds,
/// and provenance source for every key.
pub fn format_config_show_json(
    resolved: &ResolvedConfig,
    paths: &ConfigPathInfo,
    all_warnings: &[String],
) -> Result<String, serde_json::Error> {
    let c = &resolved.config;
    let s = &resolved.sources;

    let mut values = Map::new();
    insert_entry(&mut values, "version", json!(c.version), &s.version);
    insert_entry(
        &mut values,
        "slots.count",
        json!(c.slots.count),
        &s.slots_count,
    );
    insert_entry(
        &mut values,
        "run.memory",
        json!(c.run.memory_bytes),
        &s.run_memory,
    );
    insert_entry(
        &mut values,
        "run.timeout",
        match c.run.timeout {
            Some(d) => json!(duration_to_ms_u64(d)),
            None => Value::Null,
        },
        &s.run_timeout,
    );
    insert_entry(
        &mut values,
        "run.queue_timeout",
        json!(duration_to_ms_u64(c.run.queue_timeout)),
        &s.run_queue_timeout,
    );
    insert_entry(
        &mut values,
        "run.disk_floor",
        json!(c.run.disk_floor_bytes),
        &s.run_disk_floor,
    );
    insert_entry(
        &mut values,
        "run.log_cap",
        json!(c.run.log_cap_bytes),
        &s.run_log_cap,
    );
    insert_entry(
        &mut values,
        "run.on_log_cap",
        json!(c.run.on_log_cap.as_str()),
        &s.run_on_log_cap,
    );
    insert_entry(
        &mut values,
        "run.threads",
        match c.run.threads {
            ThreadsSetting::Auto => json!("auto"),
            ThreadsSetting::Off => json!("off"),
            ThreadsSetting::Fixed(n) => json!(n),
        },
        &s.run_threads,
    );
    insert_entry(
        &mut values,
        "run.output",
        json!(c.run.output.as_str()),
        &s.run_output,
    );
    insert_entry(
        &mut values,
        "run.sample_interval",
        json!(duration_to_ms_u64(c.run.sample_interval)),
        &s.run_sample_interval,
    );
    insert_entry(
        &mut values,
        "run.tmp_root",
        match &c.run.tmp_root {
            TmpRoot::Auto => json!("auto"),
            TmpRoot::Path(p) => path_value_json(p),
        },
        &s.run_tmp_root,
    );
    insert_entry(
        &mut values,
        "run.grace.interrupt",
        json!(duration_to_ms_u64(c.run.grace.interrupt)),
        &s.run_grace_interrupt,
    );
    insert_entry(
        &mut values,
        "run.grace.terminate",
        json!(duration_to_ms_u64(c.run.grace.terminate)),
        &s.run_grace_terminate,
    );
    insert_entry(
        &mut values,
        "run.grace.kill",
        json!(duration_to_ms_u64(c.run.grace.kill)),
        &s.run_grace_kill,
    );
    let mut redacted_env = Map::new();
    let mut env_sources_json = Map::new();
    let mut env_entry_sources: Vec<&ConfigSource> = Vec::with_capacity(c.run.env.len());
    for key in c.run.env.keys() {
        redacted_env.insert(key.clone(), json!(REDACTED_VALUE));
        let entry_src = s.run_env_keys.get(key).unwrap_or(&s.run_env);
        env_sources_json.insert(key.clone(), source_json(entry_src));
        env_entry_sources.push(entry_src);
    }
    values.insert(
        "run.env".to_owned(),
        json!({
            "value": Value::Object(redacted_env),
            "source": aggregate_source_json(&env_entry_sources, &s.run_env),
            "sources": Value::Object(env_sources_json),
        }),
    );
    insert_entry(
        &mut values,
        "policy.max_memory",
        json!(c.policy.max_memory_bytes),
        &s.policy_max_memory,
    );
    insert_entry(
        &mut values,
        "policy.max_timeout",
        json!(duration_to_ms_u64(c.policy.max_timeout)),
        &s.policy_max_timeout,
    );
    insert_entry(
        &mut values,
        "policy.min_disk_floor",
        json!(c.policy.min_disk_floor_bytes),
        &s.policy_min_disk_floor,
    );
    insert_entry(
        &mut values,
        "policy.allow_project_env",
        json!(c.policy.allow_project_env),
        &s.policy_allow_project_env,
    );
    insert_entry(
        &mut values,
        "check.max_agents",
        match c.check.max_agents {
            MaxAgents::Auto => json!("auto"),
            MaxAgents::Fixed(n) => json!(n),
        },
        &s.check_max_agents,
    );
    insert_entry(
        &mut values,
        "check.max_swap",
        match c.check.max_swap {
            MaxSwap::Auto => json!("auto"),
            MaxSwap::Bytes(b) => json!(b),
        },
        &s.check_max_swap,
    );
    insert_entry(
        &mut values,
        "check.agent_names",
        json!(c.check.agent_names),
        &s.check_agent_names,
    );
    insert_entry(
        &mut values,
        "prune.older_than",
        json!(duration_to_ms_u64(c.prune.older_than)),
        &s.prune_older_than,
    );
    insert_entry(
        &mut values,
        "prune.min_size",
        json!(c.prune.min_size_bytes),
        &s.prune_min_size,
    );
    let keep_values: Vec<Value> = c.prune.keep.iter().map(|p| path_value_json(p)).collect();
    let keep_entry_sources: Vec<&ConfigSource> = (0..c.prune.keep.len())
        .map(|idx| s.prune_keep_sources.get(idx).unwrap_or(&s.prune_keep))
        .collect();
    let keep_sources_json: Vec<Value> = keep_entry_sources
        .iter()
        .map(|src| source_json(src))
        .collect();
    values.insert(
        "prune.keep".to_owned(),
        json!({
            "value": Value::Array(keep_values),
            "source": aggregate_source_json(&keep_entry_sources, &s.prune_keep),
            "sources": Value::Array(keep_sources_json),
        }),
    );
    insert_entry(
        &mut values,
        "prune.consumer_roots",
        Value::Array(
            c.prune
                .consumer_roots
                .iter()
                .map(|p| path_value_json(p))
                .collect(),
        ),
        &s.prune_consumer_roots,
    );
    insert_entry(
        &mut values,
        "hook.mode",
        json!(c.hook.mode.as_str()),
        &s.hook_mode,
    );
    insert_entry(
        &mut values,
        "hook.extra_heavy",
        json!(c.hook.extra_heavy),
        &s.hook_extra_heavy,
    );
    insert_entry(
        &mut values,
        "hook.never_heavy",
        json!(c.hook.never_heavy),
        &s.hook_never_heavy,
    );
    insert_entry(
        &mut values,
        "receipts.keep_runs",
        json!(c.receipts.keep_runs),
        &s.receipts_keep_runs,
    );
    insert_entry(
        &mut values,
        "receipts.keep_days",
        json!(c.receipts.keep_days),
        &s.receipts_keep_days,
    );
    insert_entry(
        &mut values,
        "receipts.max_total_logs",
        json!(c.receipts.max_total_logs_bytes),
        &s.receipts_max_total_logs,
    );
    insert_entry(
        &mut values,
        "receipts.record_args",
        json!(c.receipts.record_args),
        &s.receipts_record_args,
    );

    let doc = json!({
        "schema": CONFIG_SHOW_SCHEMA_V1,
        "values": Value::Object(values),
        "paths": paths_object(paths),
        "warnings": all_warnings,
        "degraded": paths.degraded,
    });
    serde_json::to_string_pretty(&doc)
}

/// Formats `runleash config path` for human consumption.
#[must_use]
pub fn format_config_path_human(paths: &ConfigPathInfo) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "state_dir: {} ({})",
        paths.state_dir.to_string_lossy(),
        paths.state_dir_source.as_str()
    );
    match &paths.global_config {
        Some(p) => {
            let status = if paths.global_config_exists {
                "exists"
            } else {
                "missing"
            };
            let _ = writeln!(
                out,
                "global_config: {} ({}, {status})",
                p.to_string_lossy(),
                paths.global_config_source.as_str()
            );
        }
        None => {
            let _ = writeln!(
                out,
                "global_config: none ({})",
                paths.global_config_source.as_str()
            );
        }
    }
    match &paths.project_config {
        Some(p) => {
            let status = if paths.project_config_exists {
                "exists"
            } else {
                "missing"
            };
            let _ = writeln!(out, "project_config: {} ({status})", p.to_string_lossy());
        }
        None => {
            let _ = writeln!(out, "project_config: none");
        }
    }
    if let Some(home) = &paths.home {
        let _ = writeln!(
            out,
            "home: {} ({})",
            home.path.to_string_lossy(),
            home.source.as_str()
        );
    }
    out
}

/// Renders `runleash config path --json`.
pub fn format_config_path_json(paths: &ConfigPathInfo) -> Result<String, serde_json::Error> {
    let mut obj = paths_object(paths);
    if let Some(map) = obj.as_object_mut() {
        map.insert("schema".to_owned(), json!(CONFIG_PATH_SCHEMA_V1));
        map.insert("degraded".to_owned(), json!(paths.degraded));
        map.insert("warnings".to_owned(), json!(paths.warnings));
    }
    serde_json::to_string_pretty(&obj)
}

/// Formats `runleash config validate` human output on success.
#[must_use]
pub fn format_config_validate_human(paths: &ConfigPathInfo) -> String {
    let mut out = String::from("config is valid\n");
    if let Some(global) = &paths.global_config {
        if paths.global_config_exists {
            let _ = writeln!(out, "  global:  {}", global.to_string_lossy());
        }
    }
    if let Some(project) = &paths.project_config {
        if paths.project_config_exists {
            let _ = writeln!(out, "  project: {}", project.to_string_lossy());
        }
    }
    out
}

/// Renders `runleash config validate --json`.
pub fn format_config_validate_json(
    valid: bool,
    errors: &[String],
    warnings: &[String],
    degraded: &[&str],
    paths: Option<&ConfigPathInfo>,
) -> Result<String, serde_json::Error> {
    let doc = json!({
        "schema": CONFIG_VALIDATE_SCHEMA_V1,
        "valid": valid,
        "errors": errors,
        "warnings": warnings,
        "degraded": degraded,
        "paths": paths.map(paths_object),
    });
    serde_json::to_string_pretty(&doc)
}

fn insert_entry(map: &mut Map<String, Value>, key: &str, value: Value, source: &ConfigSource) {
    map.insert(
        key.to_owned(),
        json!({
            "value": value,
            "source": source_json(source),
        }),
    );
}

fn aggregate_source_json(entry_sources: &[&ConfigSource], fallback: &ConfigSource) -> Value {
    let Some((first, rest)) = entry_sources.split_first() else {
        return source_json(fallback);
    };
    if rest.iter().all(|src| *src == *first) {
        source_json(first)
    } else {
        json!({ "kind": "merged" })
    }
}

fn source_json(source: &ConfigSource) -> Value {
    match source {
        ConfigSource::Default => json!({ "kind": "default" }),
        ConfigSource::GlobalFile(path) => {
            let mut m = Map::new();
            m.insert("kind".to_owned(), json!("global_file"));
            insert_path_fields(&mut m, "path", path);
            Value::Object(m)
        }
        ConfigSource::ProjectFile(path) => {
            let mut m = Map::new();
            m.insert("kind".to_owned(), json!("project_file"));
            insert_path_fields(&mut m, "path", path);
            Value::Object(m)
        }
        ConfigSource::Env(var) => json!({ "kind": "env", "var": var }),
        ConfigSource::Flag(flag) => json!({ "kind": "flag", "flag": flag }),
        ConfigSource::ClampedByPolicy => json!({ "kind": "clamped_by_policy" }),
    }
}

fn paths_object(paths: &ConfigPathInfo) -> Value {
    let mut m = Map::new();
    insert_path_fields(&mut m, "state_dir", &paths.state_dir);
    m.insert(
        "state_dir_source".to_owned(),
        json!(paths.state_dir_source.as_str()),
    );

    match &paths.global_config {
        Some(p) => insert_path_fields(&mut m, "global_config", p),
        None => {
            m.insert("global_config".to_owned(), Value::Null);
        }
    }
    m.insert(
        "global_config_exists".to_owned(),
        json!(paths.global_config_exists),
    );
    m.insert(
        "global_config_source".to_owned(),
        json!(paths.global_config_source.as_str()),
    );

    match &paths.project_config {
        Some(p) => insert_path_fields(&mut m, "project_config", p),
        None => {
            m.insert("project_config".to_owned(), Value::Null);
        }
    }
    m.insert(
        "project_config_exists".to_owned(),
        json!(paths.project_config_exists),
    );

    match &paths.home {
        Some(home) => {
            let mut hm = Map::new();
            insert_path_fields(&mut hm, "path", &home.path);
            hm.insert("source".to_owned(), json!(home.source.as_str()));
            m.insert("home".to_owned(), Value::Object(hm));
        }
        None => {
            m.insert("home".to_owned(), Value::Null);
        }
    }

    Value::Object(m)
}

fn insert_path_fields(map: &mut Map<String, Value>, field: &str, path: &Path) {
    let lossy = path.to_string_lossy().into_owned();
    map.insert(field.to_owned(), json!(lossy));
    if path.to_str().is_none() {
        let b64 = encode_base64(path.as_os_str().as_bytes());
        map.insert(format!("{field}_b64"), json!(b64));
    }
}

fn path_value_json(path: &Path) -> Value {
    if let Some(s) = path.to_str() {
        json!(s)
    } else {
        json!({
            "path": path.to_string_lossy().into_owned(),
            "path_b64": encode_base64(path.as_os_str().as_bytes()),
        })
    }
}

fn format_string_list(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| format!("{s:?}")).collect();
    format!("[{}]", parts.join(", "))
}

fn format_path_list(items: &[PathBuf]) -> String {
    let parts: Vec<String> = items
        .iter()
        .map(|p| format!("{:?}", p.to_string_lossy()))
        .collect();
    format!("[{}]", parts.join(", "))
}

/// Standard RFC 4648 base64 encoder for non-UTF-8 path bytes (section 3.1).
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_core::config::parse::{parse_global_toml, parse_project_toml};
    use runleash_core::config::{
        ALL_CONFIG_KEYS, ConfigSources, EnvOverrides, FlagOverrides, resolve_config,
    };

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn show_json_contains_every_config_key_with_source() {
        let cfg = Config::defaults_for_ram_bytes(16 * 1024 * 1024 * 1024);
        let resolved = ResolvedConfig {
            config: cfg,
            sources: ConfigSources::default(),
            warnings: Vec::new(),
        };
        let paths = ConfigPathInfo {
            state_dir: PathBuf::from("/tmp/state"),
            state_dir_source: StateDirSource::Env,
            global_config: None,
            global_config_exists: false,
            global_config_source: GlobalConfigPathSource::DisabledByEnv,
            project_config: None,
            project_config_exists: false,
            home: None,
            degraded: Vec::new(),
            warnings: Vec::new(),
        };

        let json_str = format_config_show_json(&resolved, &paths, &[]).unwrap();
        let doc: Value = serde_json::from_str(&json_str).unwrap();
        assert_eq!(doc["schema"], CONFIG_SHOW_SCHEMA_V1);

        let values = doc["values"].as_object().unwrap();
        for &key in ALL_CONFIG_KEYS {
            let entry = values
                .get(key)
                .unwrap_or_else(|| panic!("missing key `{key}` in config show JSON"));
            assert!(entry.get("value").is_some(), "missing value for `{key}`");
            assert_eq!(entry["source"]["kind"], "default");
        }
        assert_eq!(values["run.memory"]["value"], 4 * 1024 * 1024 * 1024u64);
        assert_eq!(values["run.timeout"]["value"], 30 * 60 * 1000u64);
    }

    #[test]
    fn show_human_contains_every_config_key() {
        let cfg = Config::defaults_for_ram_bytes(16 * 1024 * 1024 * 1024);
        let resolved = ResolvedConfig {
            config: cfg,
            sources: ConfigSources::default(),
            warnings: Vec::new(),
        };
        let rendered = format_config_show_human(&resolved);
        for &key in ALL_CONFIG_KEYS {
            assert!(
                rendered.contains(key),
                "expected human output to contain `{key}`"
            );
        }
    }

    #[test]
    fn show_renders_per_entry_sources_for_merged_env_and_keep_and_redacts_env_values() {
        let defaults = Config::defaults_for_ram_bytes(16 * 1024 * 1024 * 1024);
        let global = parse_global_toml(
            r#"
[policy]
allow_project_env = true

[run.env]
GLOBAL_TOKEN = "secret-global-token"

[prune]
keep = ["/tmp/global-keep"]
"#,
        )
        .unwrap();
        let project = parse_project_toml(
            r#"
[run.env]
PROJECT_TOKEN = "secret-project-token"

[prune]
keep = ["fixtures/venv"]
"#,
        )
        .unwrap();
        let global_path = PathBuf::from("/home/dev/.config/runleash/runleash.toml");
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

        let human = format_config_show_human(&resolved);
        assert!(
            human.contains("run.env.GLOBAL_TOKEN")
                && human.contains("<redacted>")
                && human.contains("global: /home/dev/.config/runleash/runleash.toml"),
            "unexpected human output:\n{human}"
        );
        assert!(
            human.contains("run.env.PROJECT_TOKEN")
                && human.contains("project: /work/repo/runleash.toml"),
            "unexpected human output:\n{human}"
        );
        assert!(
            !human.contains("secret-global-token") && !human.contains("secret-project-token"),
            "human output leaked run.env secrets:\n{human}"
        );
        assert!(
            human.contains("prune.keep[0]")
                && human.contains("/tmp/global-keep")
                && human.contains("prune.keep[1]")
                && human.contains("/work/repo/fixtures/venv"),
            "unexpected prune.keep human output:\n{human}"
        );

        // Verify per-line source matching in human output.
        let global_env_line = human
            .lines()
            .find(|l| l.starts_with("run.env.GLOBAL_TOKEN"))
            .unwrap();
        assert!(global_env_line.contains("# global: /home/dev/.config/runleash/runleash.toml"));
        let project_env_line = human
            .lines()
            .find(|l| l.starts_with("run.env.PROJECT_TOKEN"))
            .unwrap();
        assert!(project_env_line.contains("# project: /work/repo/runleash.toml"));

        let keep0_line = human
            .lines()
            .find(|l| l.starts_with("prune.keep[0]"))
            .unwrap();
        assert!(keep0_line.contains("# global: /home/dev/.config/runleash/runleash.toml"));
        let keep1_line = human
            .lines()
            .find(|l| l.starts_with("prune.keep[1]"))
            .unwrap();
        assert!(keep1_line.contains("# project: /work/repo/runleash.toml"));

        let paths = ConfigPathInfo {
            state_dir: PathBuf::from("/tmp/state"),
            state_dir_source: StateDirSource::Env,
            global_config: Some(global_path.clone()),
            global_config_exists: true,
            global_config_source: GlobalConfigPathSource::Env,
            project_config: Some(project_path.clone()),
            project_config_exists: true,
            home: None,
            degraded: Vec::new(),
            warnings: Vec::new(),
        };
        let json_str = format_config_show_json(&resolved, &paths, &[]).unwrap();
        assert!(
            !json_str.contains("secret-global-token") && !json_str.contains("secret-project-token"),
            "JSON output leaked run.env secrets:\n{json_str}"
        );
        let doc: Value = serde_json::from_str(&json_str).unwrap();
        let env_entry = &doc["values"]["run.env"];
        assert_eq!(env_entry["value"]["GLOBAL_TOKEN"], REDACTED_VALUE);
        assert_eq!(env_entry["value"]["PROJECT_TOKEN"], REDACTED_VALUE);
        assert_eq!(env_entry["source"]["kind"], "merged");
        assert_eq!(env_entry["sources"]["GLOBAL_TOKEN"]["kind"], "global_file");
        assert_eq!(
            env_entry["sources"]["PROJECT_TOKEN"]["kind"],
            "project_file"
        );

        let keep_entry = &doc["values"]["prune.keep"];
        assert_eq!(keep_entry["source"]["kind"], "merged");
        assert_eq!(keep_entry["sources"][0]["kind"], "global_file");
        assert_eq!(keep_entry["sources"][1]["kind"], "project_file");
    }
}
