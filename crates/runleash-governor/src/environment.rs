//! Workload thread caps, temp directory variables, and `RUNLEASH_RUN_ID` environment
//! preparation (sections 3.3.4, 3.3.5, and 3.3.6).

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::num::NonZeroUsize;
use std::path::Path;

use runleash_core::config::ThreadsSetting;
use runleash_core::tree::RUN_ID_ENV_VAR;

/// Numeric library thread variables capped to `1` in `auto` mode (section 3.3.5).
pub const NUMERIC_THREAD_VARS: &[&str] = &[
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "BLIS_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
];

/// Runtime and build tool thread variables capped to `max(1, available_cpus / slots)` in
/// `auto` mode (section 3.3.5).
pub const RUNTIME_THREAD_VARS: &[&str] = &[
    "RAYON_NUM_THREADS",
    "POLARS_MAX_THREADS",
    "GOMAXPROCS",
    "CARGO_BUILD_JOBS",
    "CMAKE_BUILD_PARALLEL_LEVEL",
    "PYTEST_XDIST_AUTO_NUM_WORKERS",
    "VITEST_MAX_WORKERS",
];

/// Returns the number of available CPUs respecting CPU affinity and cgroup quotas on Linux.
#[must_use]
pub fn available_cpus() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
}

/// Inputs for preparing the workload environment.
#[derive(Clone, Debug)]
pub struct WorkloadEnvInput<'a> {
    pub base_env: &'a [(OsString, OsString)],
    pub threads: ThreadsSetting,
    pub slots: usize,
    pub available_cpus: usize,
    pub tmp_dir: &'a Path,
    pub run_id: &'a str,
    pub overrides: &'a BTreeMap<String, String>,
}

/// Builds the workload environment pairs with thread caps, private temp directory
/// variables (`TMPDIR`, `TMP`, `TEMP`), `RUNLEASH_RUN_ID`, and explicit `[run.env]`/`--env`
/// overrides (sections 3.3.4, 3.3.5, and 3.3.6).
#[must_use]
pub fn build_workload_env(input: &WorkloadEnvInput<'_>) -> Vec<(OsString, OsString)> {
    let mut env: BTreeMap<OsString, OsString> = BTreeMap::new();
    for (k, v) in input.base_env {
        env.insert(k.clone(), v.clone());
    }

    match input.threads {
        ThreadsSetting::Off => {}
        ThreadsSetting::Auto => {
            let slots = input.slots.max(1);
            let runtime_cap = (input.available_cpus / slots).max(1);
            apply_thread_group(&mut env, NUMERIC_THREAD_VARS, 1);
            apply_thread_group(&mut env, RUNTIME_THREAD_VARS, runtime_cap);
        }
        ThreadsSetting::Fixed(n) => {
            let cap = n.max(1);
            apply_thread_group(&mut env, NUMERIC_THREAD_VARS, cap);
            apply_thread_group(&mut env, RUNTIME_THREAD_VARS, cap);
        }
    }

    let tmp_os = input.tmp_dir.as_os_str().to_os_string();
    for var in ["TMPDIR", "TMP", "TEMP"] {
        env.insert(OsString::from(var), tmp_os.clone());
    }

    // Explicit `[run.env]` and `--env` overrides beat thread caps and base env (section 3.3.5).
    for (k, v) in input.overrides {
        env.insert(OsString::from(k), OsString::from(v));
    }

    // Always tag the workload with this run's ID for tree tracking and nested detection.
    env.insert(OsString::from(RUN_ID_ENV_VAR), OsString::from(input.run_id));

    env.into_iter().collect()
}

/// Applies `cap` to every variable in `vars`, preserving any existing valid positive integer
/// strictly lower than `cap`, and replacing higher, zero, or non-numeric values (section 3.3.5).
fn apply_thread_group(env: &mut BTreeMap<OsString, OsString>, vars: &[&str], cap: usize) {
    let cap_str = OsString::from(cap.to_string());
    for &var in vars {
        let key = OsStr::new(var);
        let preserve_existing = env
            .get(key)
            .and_then(|val| val.to_str())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|existing| existing >= 1 && existing < cap);
        if !preserve_existing {
            env.insert(key.to_os_string(), cap_str.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn to_map(pairs: Vec<(OsString, OsString)>) -> BTreeMap<String, String> {
        pairs
            .into_iter()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.to_string_lossy().into_owned(),
                )
            })
            .collect()
    }

    #[test]
    fn auto_threads_sets_numeric_to_1_and_runtime_to_cpus_div_slots_preserving_lower() {
        let base = vec![
            (OsString::from("RAYON_NUM_THREADS"), OsString::from("2")),
            (OsString::from("GOMAXPROCS"), OsString::from("16")),
            (OsString::from("CARGO_BUILD_JOBS"), OsString::from("bogus")),
            (OsString::from("POLARS_MAX_THREADS"), OsString::from("0")),
            (OsString::from("OMP_NUM_THREADS"), OsString::from("8")),
        ];
        let tmp = PathBuf::from("/tmp/rl-test1234");
        let overrides = BTreeMap::new();
        let env = to_map(build_workload_env(&WorkloadEnvInput {
            base_env: &base,
            threads: ThreadsSetting::Auto,
            slots: 2,
            available_cpus: 8, // runtime cap = 4
            tmp_dir: &tmp,
            run_id: "01TEST",
            overrides: &overrides,
        }));

        // Numeric group -> 1
        for &var in NUMERIC_THREAD_VARS {
            assert_eq!(env.get(var).map(String::as_str), Some("1"), "var {var}");
        }
        // Lower valid value (2 < 4) preserved; higher (16), invalid ("bogus"), zero ("0") replaced.
        assert_eq!(env.get("RAYON_NUM_THREADS").map(String::as_str), Some("2"));
        assert_eq!(env.get("GOMAXPROCS").map(String::as_str), Some("4"));
        assert_eq!(env.get("CARGO_BUILD_JOBS").map(String::as_str), Some("4"));
        assert_eq!(env.get("POLARS_MAX_THREADS").map(String::as_str), Some("4"));
        assert_eq!(
            env.get("TMPDIR").map(String::as_str),
            Some("/tmp/rl-test1234")
        );
        assert_eq!(env.get("TMP").map(String::as_str), Some("/tmp/rl-test1234"));
        assert_eq!(
            env.get("TEMP").map(String::as_str),
            Some("/tmp/rl-test1234")
        );
        assert_eq!(env.get(RUN_ID_ENV_VAR).map(String::as_str), Some("01TEST"));
    }

    #[test]
    fn fixed_threads_off_and_env_overrides_precedence() {
        let base = vec![
            (OsString::from("OMP_NUM_THREADS"), OsString::from("2")),
            (OsString::from("RAYON_NUM_THREADS"), OsString::from("9")),
        ];
        let tmp = PathBuf::from("/tmp/rl-abcd1234");
        let mut overrides = BTreeMap::new();
        overrides.insert("OMP_NUM_THREADS".to_owned(), "12".to_owned());
        overrides.insert("CUSTOM".to_owned(), "ok".to_owned());

        // Fixed(4): OMP=2 preserved, then overridden to 12 by explicit override; RAYON=9 -> 4.
        let fixed = to_map(build_workload_env(&WorkloadEnvInput {
            base_env: &base,
            threads: ThreadsSetting::Fixed(4),
            slots: 2,
            available_cpus: 16,
            tmp_dir: &tmp,
            run_id: "01FIXED",
            overrides: &overrides,
        }));
        assert_eq!(fixed.get("OMP_NUM_THREADS").map(String::as_str), Some("12"));
        assert_eq!(
            fixed.get("RAYON_NUM_THREADS").map(String::as_str),
            Some("4")
        );
        assert_eq!(
            fixed.get("OPENBLAS_NUM_THREADS").map(String::as_str),
            Some("4")
        );
        assert_eq!(fixed.get("CUSTOM").map(String::as_str), Some("ok"));

        // Off: leaves thread vars untouched unless overridden.
        let off = to_map(build_workload_env(&WorkloadEnvInput {
            base_env: &base,
            threads: ThreadsSetting::Off,
            slots: 2,
            available_cpus: 16,
            tmp_dir: &tmp,
            run_id: "01OFF",
            overrides: &BTreeMap::new(),
        }));
        assert_eq!(off.get("OMP_NUM_THREADS").map(String::as_str), Some("2"));
        assert_eq!(off.get("RAYON_NUM_THREADS").map(String::as_str), Some("9"));
        assert!(!off.contains_key("GOMAXPROCS"));
    }
}
