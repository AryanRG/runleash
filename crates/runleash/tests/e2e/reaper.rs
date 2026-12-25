#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end reaper tests for Milestone 9 (P1, P3, P4, signatures, dependency graph,
//! hardened Git, `--save-plan`, `--explain`, `--json`).
//!
//! Note: the `git-baseline` CI job filters `e2e` with `reaper` on Debian 12 (Git 2.39),
//! so every test here must remain compatible with Git 2.39 as well as current Git on
//! Linux and macOS.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use runleash_core::reason::{ArtifactKind, PruneDecision, PruneReason};
use runleash_core::schema::PRUNE_SCHEMA_V1;
use runleash_core::schema::prune::{PruneItemDoc, PruneReport};
use runleash_core::traits::{FileId, JournalDirEntry, JournalRecord, JournalRecordKind};
use runleash_prune::journal::encode_record;
use runleash_testkit::env::TestEnv;

const CACHEDIR_TAG: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55\n# created by test\n";

fn run_prune(env: &TestEnv, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.arg("prune")
        .args(args)
        .output()
        .expect("run runleash prune")
}

fn run_prune_in_dir(env: &TestEnv, cwd: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.current_dir(cwd)
        .arg("prune")
        .args(args)
        .output()
        .expect("run runleash prune in cwd")
}

fn parse_and_validate_report(stdout: &[u8]) -> PruneReport {
    let value: serde_json::Value =
        serde_json::from_slice(stdout).expect("prune --json must emit valid JSON");
    let schema_json: serde_json::Value =
        serde_json::from_str(include_str!("../../../../schemas/prune.v1.json"))
            .expect("prune schema must be valid JSON");
    let validator = jsonschema::validator_for(&schema_json).expect("prune schema must compile");
    let errors: Vec<String> = validator
        .iter_errors(&value)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "prune JSON failed schema validation: {errors:?}\ndocument: {value}"
    );
    let report: PruneReport = serde_json::from_value(value).expect("deserialize PruneReport");
    assert_eq!(report.schema, PRUNE_SCHEMA_V1);
    report
}

fn find_item<'a>(report: &'a PruneReport, needle: &Path) -> &'a PruneItemDoc {
    let canonical = fs::canonicalize(needle).unwrap_or_else(|_| needle.to_path_buf());
    let canonical_str = canonical.to_string_lossy();
    report
        .items
        .iter()
        .find(|item| item.path == canonical_str.as_ref())
        .unwrap_or_else(|| {
            panic!(
                "expected item `{}` in report, got: {:?}",
                canonical.display(),
                report
                    .items
                    .iter()
                    .map(|i| (&i.path, i.kind, i.decision, &i.reasons))
                    .collect::<Vec<_>>()
            )
        })
}

fn has_reason(item: &PruneItemDoc, code: PruneReason) -> bool {
    item.reasons.iter().any(|r| r.code == code)
}

fn git_cmd(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run git {args:?}: {e}"));
    assert!(
        out.status.success(),
        "git {args:?} failed in {}:\nstdout: {}\nstderr: {}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_repo_with_origin(base: &Path) -> (PathBuf, PathBuf) {
    let origin = base.join("origin.git");
    let main_repo = base.join("main-repo");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&main_repo).unwrap();

    git_cmd(&origin, &["init", "--bare", "-b", "main"]);
    git_cmd(&main_repo, &["init", "-b", "main"]);
    fs::write(main_repo.join("README.md"), b"hello\n").unwrap();
    git_cmd(&main_repo, &["add", "README.md"]);
    git_cmd(&main_repo, &["commit", "-m", "initial"]);
    git_cmd(
        &main_repo,
        &["remote", "add", "origin", origin.to_str().unwrap()],
    );
    git_cmd(&main_repo, &["push", "-u", "origin", "main"]);
    (origin, main_repo)
}

fn add_pushed_worktree(main_repo: &Path, wt_path: &Path, branch: &str) {
    git_cmd(
        main_repo,
        &[
            "worktree",
            "add",
            "-b",
            branch,
            wt_path.to_str().unwrap(),
            "main",
        ],
    );
    git_cmd(wt_path, &["push", "-u", "origin", branch]);
}

fn create_venv_layout(dir: &Path, include_debian_local: bool, include_uv_extras: bool) {
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("lib/python3.12/site-packages/demo-1.0.0.dist-info")).unwrap();
    fs::write(
        dir.join("pyvenv.cfg"),
        b"home = /usr/bin\nversion_info = 3.12.3\n",
    )
    .unwrap();
    fs::write(dir.join("bin/python"), b"#!/bin/sh\n").unwrap();
    fs::write(
        dir.join("lib/python3.12/site-packages/demo-1.0.0.dist-info/METADATA"),
        b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0.0\n",
    )
    .unwrap();
    if include_debian_local {
        fs::create_dir_all(dir.join("local/lib/python3.12/dist-packages")).unwrap();
        fs::create_dir_all(dir.join("include")).unwrap();
        fs::create_dir_all(dir.join("share")).unwrap();
    }
    if include_uv_extras {
        fs::write(dir.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
        fs::write(dir.join(".gitignore"), b"*\n").unwrap();
        fs::write(dir.join(".lock"), b"").unwrap();
        fs::write(dir.join(".project"), b"/tmp/proj\n").unwrap();
    }
}

fn create_cargo_target(dir: &Path) {
    fs::create_dir_all(dir.join("debug/.fingerprint")).unwrap();
    fs::create_dir_all(dir.join("x86_64-unknown-linux-gnu/release/.fingerprint")).unwrap();
    fs::create_dir_all(dir.join("doc")).unwrap();
    fs::create_dir_all(dir.join("flycheck0")).unwrap();
    fs::write(dir.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();
    fs::write(dir.join(".rustc_info.json"), br#"{"rustc_fingerprint":42}"#).unwrap();
    fs::write(dir.join(".cargo-lock"), b"").unwrap();
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct EntrySnap {
    kind: &'static str,
    mode: u32,
    mtime: i64,
    mtime_nsec: i64,
    bytes: Option<Vec<u8>>,
    link_target: Option<PathBuf>,
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, EntrySnap> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, EntrySnap>) {
        let meta = fs::symlink_metadata(cur).unwrap();
        let rel = cur.strip_prefix(base).unwrap().to_path_buf();
        let ft = meta.file_type();
        let (kind, bytes, link_target) = if ft.is_symlink() {
            ("symlink", None, Some(fs::read_link(cur).unwrap()))
        } else if ft.is_dir() {
            ("dir", None, None)
        } else if ft.is_file() {
            ("file", Some(fs::read(cur).unwrap()), None)
        } else {
            ("other", None, None)
        };
        out.insert(
            rel,
            EntrySnap {
                kind,
                mode: meta.mode(),
                mtime: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                bytes,
                link_target,
            },
        );
        if ft.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(cur)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for entry in entries {
                walk(base, &entry, out);
            }
        }
    }
    walk(root, root, &mut out);
    out
}

#[test]
fn reaper_p1_dry_run_changes_nothing_and_validates_schema_and_save_plan() {
    let env = TestEnv::new().expect("create test env");
    let workspace = env.root_dir().join("work");
    fs::create_dir_all(&workspace).unwrap();

    // Create multiple valid artifacts + a clean pushed linked worktree.
    let venv_dir = workspace.join("pyapp/.venv");
    create_venv_layout(&venv_dir, true, true);

    let js_dir = workspace.join("jsapp");
    fs::create_dir_all(js_dir.join("node_modules/pkg")).unwrap();
    fs::write(js_dir.join("package.json"), br#"{"name":"jsapp"}"#).unwrap();
    fs::write(js_dir.join("package-lock.json"), b"{}").unwrap();
    fs::write(
        js_dir.join("node_modules/pkg/index.js"),
        b"module.exports=1;",
    )
    .unwrap();

    let rs_dir = workspace.join("rsapp");
    fs::create_dir_all(&rs_dir).unwrap();
    fs::write(rs_dir.join("Cargo.toml"), b"[package]\nname=\"rsapp\"\n").unwrap();
    create_cargo_target(&rs_dir.join("target"));

    let pycache = workspace.join("pyapp/__pycache__");
    fs::create_dir_all(&pycache).unwrap();
    fs::write(pycache.join("a.cpython-312.pyc"), b"\x00\x01").unwrap();

    let (_origin, main_repo) = init_repo_with_origin(&workspace);
    let clean_wt = workspace.join("wt-clean");
    add_pushed_worktree(&main_repo, &clean_wt, "feat-clean");

    let before = snapshot_tree(&workspace);
    assert!(!env.state_dir().exists());

    let plan_file = env.root_dir().join("saved-plan.json");
    let out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--kind",
            "venv,node-modules,cargo-target,cache,worktree",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--save-plan",
            plan_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report = parse_and_validate_report(&out.stdout);
    assert_eq!(
        find_item(&report, &venv_dir).decision,
        PruneDecision::Remove
    );
    assert_eq!(
        find_item(&report, &js_dir.join("node_modules")).decision,
        PruneDecision::Remove
    );
    assert_eq!(
        find_item(&report, &rs_dir.join("target")).decision,
        PruneDecision::Remove
    );
    assert_eq!(find_item(&report, &pycache).decision, PruneDecision::Remove);
    assert_eq!(
        find_item(&report, &clean_wt).decision,
        PruneDecision::Remove
    );
    assert_eq!(find_item(&report, &main_repo).decision, PruneDecision::Keep);
    assert!(has_reason(
        find_item(&report, &main_repo),
        PruneReason::MainWorktree
    ));

    // Invariant P1: full tree snapshot is byte-for-byte identical, and state dir was NOT created.
    let after = snapshot_tree(&workspace);
    assert_eq!(before, after, "dry run modified files in scanned tree!");
    assert!(
        !env.state_dir().exists(),
        "dry run must not create state directory"
    );

    // Saved plan exists, validates against schema, and refuses to overwrite if reused.
    let saved_bytes = fs::read(&plan_file).expect("read saved plan");
    let saved_report = parse_and_validate_report(&saved_bytes);
    assert_eq!(saved_report, report);

    let overwrite_out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--save-plan",
            plan_file.to_str().unwrap(),
        ],
    );
    assert_eq!(overwrite_out.status.code(), Some(2));

    // Default `--kind` must NOT include worktrees.
    let default_out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(default_out.status.code(), Some(0));
    let default_report = parse_and_validate_report(&default_out.stdout);
    assert!(
        default_report
            .items
            .iter()
            .all(|i| i.kind != ArtifactKind::Worktree)
    );

    // `--apply` without `--yes` on non-TTY stdin exits 2 (usage error) and changes nothing;
    // forbidden roots also exit 2.
    let apply_out = run_prune(&env, &[workspace.to_str().unwrap(), "--apply"]);
    assert_eq!(apply_out.status.code(), Some(2));
    assert!(
        !env.state_dir().exists(),
        "refused --apply must not create state dir"
    );
    let root_out = run_prune(&env, &["/"]);
    assert_eq!(root_out.status.code(), Some(2));
    let etc_out = run_prune(&env, &["/etc"]);
    assert_eq!(etc_out.status.code(), Some(2));
}

#[test]
fn reaper_signatures_all_kinds_workspaces_custom_target_and_adversarial_pyvenv() {
    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("sigs");
    fs::create_dir_all(&root).unwrap();

    // 1. Generic names `build`, `dist`, `out` are NEVER matched.
    for name in ["build", "dist", "out"] {
        let d = root.join("generic").join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("artifact.bin"), b"data").unwrap();
    }

    // 2. Venv: valid, non-empty `src`, unexpected entry, FIFO, symlink-to-/dev/zero, >1 MiB.
    create_venv_layout(&root.join("v-ok/.venv"), true, true);

    create_venv_layout(&root.join("v-src/.venv"), false, false);
    fs::create_dir_all(root.join("v-src/.venv/src/editable")).unwrap();

    create_venv_layout(&root.join("v-extra/.venv"), false, false);
    fs::write(root.join("v-extra/.venv/my-notes.txt"), b"keep").unwrap();

    // Adversarial pyvenv.cfg fixtures live in a separate scan root so H3's strict
    // incomplete-consumer-scan refusal (CHECK_FAILED) stays isolated from the valid items above.
    let adv_root = env.root_dir().join("sigs-adv");
    fs::create_dir_all(&adv_root).unwrap();

    // Adversarial pyvenv.cfg: symlink to /dev/zero
    let v_zero = adv_root.join("v-devzero/.venv");
    fs::create_dir_all(v_zero.join("bin")).unwrap();
    fs::write(v_zero.join("bin/python"), b"").unwrap();
    symlink("/dev/zero", v_zero.join("pyvenv.cfg")).unwrap();

    // Adversarial pyvenv.cfg: > 1 MiB regular file
    let v_big = adv_root.join("v-big/.venv");
    fs::create_dir_all(v_big.join("bin")).unwrap();
    fs::write(v_big.join("bin/python"), b"").unwrap();
    fs::write(v_big.join("pyvenv.cfg"), vec![b'x'; 1024 * 1024 + 64]).unwrap();

    // Adversarial pyvenv.cfg: FIFO created with `mkfifo`
    let v_fifo = adv_root.join("v-fifo/.venv");
    fs::create_dir_all(v_fifo.join("bin")).unwrap();
    fs::write(v_fifo.join("bin/python"), b"").unwrap();
    let mkfifo_status = Command::new("mkfifo")
        .arg(v_fifo.join("pyvenv.cfg"))
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");

    // 3. node_modules: missing lockfile, .pnpm_patches, pnpm workspace with scoped packages.
    let nm_nolock = root.join("nm-nolock");
    fs::create_dir_all(nm_nolock.join("node_modules")).unwrap();
    fs::write(nm_nolock.join("package.json"), br#"{"name":"nolock"}"#).unwrap();

    let nm_patches = root.join("nm-patches");
    fs::create_dir_all(nm_patches.join("node_modules")).unwrap();
    fs::create_dir_all(nm_patches.join(".pnpm_patches")).unwrap();
    fs::write(nm_patches.join("package.json"), br#"{"name":"patched"}"#).unwrap();
    fs::write(
        nm_patches.join("pnpm-lock.yaml"),
        b"lockfileVersion: '9.0'\n",
    )
    .unwrap();
    fs::write(nm_patches.join(".pnpm_patches/dep.patch"), b"diff\n").unwrap();

    let mono = root.join("pnpm-mono");
    fs::create_dir_all(mono.join("node_modules/.pnpm/dep")).unwrap();
    fs::create_dir_all(mono.join("packages/a/node_modules/@org")).unwrap();
    fs::create_dir_all(mono.join("packages/b/node_modules")).unwrap();
    fs::write(mono.join("package.json"), br#"{"name":"mono"}"#).unwrap();
    fs::write(
        mono.join("pnpm-workspace.yaml"),
        b"packages:\n  - 'packages/*'\n",
    )
    .unwrap();
    fs::write(mono.join("pnpm-lock.yaml"), b"lockfileVersion: '9.0'\n").unwrap();
    fs::write(
        mono.join("packages/a/package.json"),
        br#"{"name":"@org/a"}"#,
    )
    .unwrap();
    fs::write(
        mono.join("packages/b/package.json"),
        br#"{"name":"@org/b"}"#,
    )
    .unwrap();
    symlink(
        "../../../node_modules/.pnpm/dep",
        mono.join("packages/a/node_modules/dep"),
    )
    .unwrap();
    symlink(
        "../../../../packages/b",
        mono.join("packages/a/node_modules/@org/b"),
    )
    .unwrap();

    // 4. Cargo custom `target-dir` in `.cargo/config.toml` + unexpected entry target.
    let cargo_custom = root.join("cargo-custom");
    fs::create_dir_all(cargo_custom.join(".cargo")).unwrap();
    fs::write(cargo_custom.join("Cargo.toml"), b"[package]\nname=\"c\"\n").unwrap();
    fs::write(
        cargo_custom.join(".cargo/config.toml"),
        b"[build]\ntarget-dir = \"custom-out\"\n",
    )
    .unwrap();
    create_cargo_target(&cargo_custom.join("custom-out"));

    let cargo_bad = root.join("cargo-bad");
    fs::create_dir_all(&cargo_bad).unwrap();
    fs::write(cargo_bad.join("Cargo.toml"), b"[package]\nname=\"b\"\n").unwrap();
    create_cargo_target(&cargo_bad.join("target"));
    fs::write(cargo_bad.join("target/stray.txt"), b"unexpected").unwrap();

    // 5. Named caches: valid `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `__pycache__`, and bad cache.
    let pt = root.join("caches/.pytest_cache");
    fs::create_dir_all(pt.join("v")).unwrap();
    fs::write(pt.join("README.md"), b"# pytest cache directory #\n").unwrap();
    fs::write(pt.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();

    let mp = root.join("caches/.mypy_cache");
    fs::create_dir_all(mp.join("3.12")).unwrap();
    fs::write(mp.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();

    let rf = root.join("caches/.ruff_cache");
    fs::create_dir_all(rf.join("0.8.4")).unwrap();
    fs::write(rf.join("CACHEDIR.TAG"), CACHEDIR_TAG).unwrap();

    let bad_pyc = root.join("caches/__pycache__");
    fs::create_dir_all(&bad_pyc).unwrap();
    fs::write(bad_pyc.join("mod.pyc"), b"\x00").unwrap();
    fs::write(bad_pyc.join("notes.txt"), b"keep").unwrap();

    let start = Instant::now();
    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        elapsed < Duration::from_secs(5),
        "adversarial pyvenv.cfg scan took too long: {elapsed:?}"
    );

    let report = parse_and_validate_report(&out.stdout);

    // Generic dirs must not appear at all.
    for name in ["build", "dist", "out"] {
        assert!(
            !report
                .items
                .iter()
                .any(|i| i.path.ends_with(&format!("/{name}"))),
            "generic directory `{name}` should never be matched"
        );
    }

    assert_eq!(
        find_item(&report, &root.join("v-ok/.venv")).decision,
        PruneDecision::Remove
    );
    for bad in [&root.join("v-src/.venv"), &root.join("v-extra/.venv")] {
        let item = find_item(&report, bad);
        assert_eq!(item.decision, PruneDecision::Keep);
        assert!(has_reason(item, PruneReason::Signature));
    }

    let adv_start = Instant::now();
    let adv_out = run_prune(
        &env,
        &[
            adv_root.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    let adv_elapsed = adv_start.elapsed();
    assert_eq!(adv_out.status.code(), Some(0));
    assert!(
        adv_elapsed < Duration::from_secs(5),
        "adversarial pyvenv.cfg scan took too long: {adv_elapsed:?}"
    );
    let adv_report = parse_and_validate_report(&adv_out.stdout);
    for bad in [&v_zero, &v_big, &v_fifo] {
        let item = find_item(&adv_report, bad);
        assert_eq!(item.decision, PruneDecision::Keep);
        assert!(has_reason(item, PruneReason::Signature));
    }

    assert!(has_reason(
        find_item(&report, &nm_nolock.join("node_modules")),
        PruneReason::Signature
    ));
    assert!(has_reason(
        find_item(&report, &nm_patches.join("node_modules")),
        PruneReason::Signature
    ));

    // pnpm workspace grouped into ONE removable item with 3 directories.
    let mono_item = find_item(&report, &mono.join("node_modules"));
    assert_eq!(mono_item.decision, PruneDecision::Remove);
    assert_eq!(mono_item.directories.len(), 3);

    // Scanning ONLY `packages/a` refuses whole workspace item with `UNSAFE_PATH` naming workspace root!
    let sub_out = run_prune(
        &env,
        &[
            mono.join("packages/a").to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(sub_out.status.code(), Some(0));
    let sub_report = parse_and_validate_report(&sub_out.stdout);
    assert_eq!(sub_report.totals.remove_count, 0);
    assert_eq!(sub_report.items.len(), 1);
    assert!(has_reason(&sub_report.items[0], PruneReason::UnsafePath));
    assert!(
        sub_report.items[0]
            .reasons
            .iter()
            .any(|r| r.message.contains("pnpm-mono"))
    );

    // Cargo custom target selected; stray-file target refused.
    assert_eq!(
        find_item(&report, &cargo_custom.join("custom-out")).decision,
        PruneDecision::Remove
    );
    assert!(has_reason(
        find_item(&report, &cargo_bad.join("target")),
        PruneReason::Signature
    ));

    // Caches
    assert_eq!(find_item(&report, &pt).decision, PruneDecision::Remove);
    assert_eq!(find_item(&report, &mp).decision, PruneDecision::Remove);
    assert_eq!(find_item(&report, &rf).decision, PruneDecision::Remove);
    assert!(has_reason(
        find_item(&report, &bad_pyc),
        PruneReason::Signature
    ));
}

#[test]
fn reaper_p3_outer_index_checks_literal_directory_names_and_case() {
    let env = TestEnv::new().unwrap();
    let outer = env.root_dir().join("outer");
    let inner = outer.join("pkg[1]");
    let modules = inner.join("node_modules");
    fs::create_dir_all(&modules).unwrap();
    fs::create_dir_all(outer.join("pkg1/node_modules")).unwrap();
    fs::write(outer.join("pkg1/node_modules/other"), b"other").unwrap();
    fs::write(inner.join("package.json"), b"{}").unwrap();
    fs::write(inner.join("package-lock.json"), b"{}").unwrap();
    git_cmd(&outer, &["init", "-b", "main"]);
    git_cmd(&outer, &["add", "pkg1/node_modules/other"]);
    git_cmd(&outer, &["commit", "-m", "track sibling"]);
    git_cmd(&inner, &["init", "-b", "main"]);
    fs::write(inner.join(".gitignore"), b"node_modules/\n").unwrap();
    git_cmd(&inner, &["add", "."]);
    git_cmd(&inner, &["commit", "-m", "ignore modules"]);

    let scan = || {
        let out = run_prune(
            &env,
            &[
                inner.to_str().unwrap(),
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(out.status.code(), Some(0));
        parse_and_validate_report(&out.stdout)
    };
    // The brackets are literal. The similarly named sibling is unrelated.
    let clean = scan();
    assert_eq!(find_item(&clean, &modules).decision, PruneDecision::Remove);

    // Stage an index path without consulting the nested repository's ignore rules.
    let blob = git_cmd(&outer, &["hash-object", "-w", "pkg1/node_modules/other"]);
    let tracked = if cfg!(target_os = "macos") {
        "Pkg[1]/NODE_MODULES/tracked"
    } else {
        "pkg[1]/node_modules/tracked"
    };
    let entry = format!("100644,{},{tracked}", blob.trim());
    git_cmd(&outer, &["update-index", "--add", "--cacheinfo", &entry]);
    fs::write(modules.join("tracked"), b"unsaved edits").unwrap();
    let dirty = scan();
    let item = find_item(&dirty, &modules);
    assert_eq!(item.decision, PruneDecision::Keep);
    assert!(has_reason(item, PruneReason::TrackedFiles));
}

#[test]
fn reaper_p3_worktree_refusal_matrix_and_tracked_node_modules() {
    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("wt-matrix");
    fs::create_dir_all(&root).unwrap();

    let (_origin, main_repo) = init_repo_with_origin(&root);

    // 1. Clean & pushed linked worktree with small `__pycache__` (still eligible under default 1MiB min-size!).
    let wt_clean = root.join("wt-clean");
    add_pushed_worktree(&main_repo, &wt_clean, "clean");
    fs::write(wt_clean.join(".gitignore"), b"__pycache__/\n").unwrap();
    git_cmd(&wt_clean, &["add", ".gitignore"]);
    git_cmd(&wt_clean, &["commit", "-m", "ignore pycache"]);
    git_cmd(&wt_clean, &["push", "origin", "clean"]);
    fs::create_dir_all(wt_clean.join("__pycache__")).unwrap();
    fs::write(wt_clean.join("__pycache__/x.pyc"), b"\x00\x01").unwrap();

    // 2. Staged change -> DIRTY
    let wt_staged = root.join("wt-staged");
    add_pushed_worktree(&main_repo, &wt_staged, "staged");
    fs::write(wt_staged.join("staged.txt"), b"staged\n").unwrap();
    git_cmd(&wt_staged, &["add", "staged.txt"]);

    // 3. Modified tracked file -> DIRTY
    let wt_mod = root.join("wt-modified");
    add_pushed_worktree(&main_repo, &wt_mod, "modified");
    fs::write(wt_mod.join("README.md"), b"changed\n").unwrap();

    // 4. Untracked file WITH `status.showUntrackedFiles=no` -> STILL DIRTY!
    let wt_untracked = root.join("wt-untracked");
    add_pushed_worktree(&main_repo, &wt_untracked, "untracked");
    git_cmd(
        &wt_untracked,
        &["config", "status.showUntrackedFiles", "no"],
    );
    fs::write(wt_untracked.join("secret.txt"), b"untracked\n").unwrap();

    // 5. Ignored `.env` file -> IGNORED_FILES
    let wt_ignored = root.join("wt-ignored");
    add_pushed_worktree(&main_repo, &wt_ignored, "ignored");
    fs::write(wt_ignored.join(".gitignore"), b".env\n").unwrap();
    git_cmd(&wt_ignored, &["add", ".gitignore"]);
    git_cmd(&wt_ignored, &["commit", "-m", "ignore env"]);
    git_cmd(&wt_ignored, &["push", "origin", "ignored"]);
    fs::write(wt_ignored.join(".env"), b"SECRET=1\n").unwrap();

    // 6. Unpushed commit -> UNPUSHED_COMMITS
    let wt_unpushed = root.join("wt-unpushed");
    add_pushed_worktree(&main_repo, &wt_unpushed, "unpushed");
    fs::write(wt_unpushed.join("local.txt"), b"local\n").unwrap();
    git_cmd(&wt_unpushed, &["add", "local.txt"]);
    git_cmd(&wt_unpushed, &["commit", "-m", "local only"]);

    // 7. Locked worktree -> WORKTREE_LOCKED
    let wt_locked = root.join("wt-locked");
    add_pushed_worktree(&main_repo, &wt_locked, "locked");
    git_cmd(
        &main_repo,
        &[
            "worktree",
            "lock",
            "--reason",
            "testing",
            wt_locked.to_str().unwrap(),
        ],
    );

    // 8. Mid-rebase -> OPERATION_IN_PROGRESS
    let wt_rebase = root.join("wt-rebase");
    add_pushed_worktree(&main_repo, &wt_rebase, "rebase-branch");
    // Create a clean commit on `rebase-branch`, push it, and simulate an in-progress rebase marker
    // via an actual conflicting rebase.
    fs::write(wt_rebase.join("README.md"), b"branch version\n").unwrap();
    git_cmd(&wt_rebase, &["add", "README.md"]);
    git_cmd(&wt_rebase, &["commit", "-m", "branch edit"]);
    git_cmd(&wt_rebase, &["push", "origin", "rebase-branch"]);
    fs::write(main_repo.join("README.md"), b"main conflicting edit\n").unwrap();
    git_cmd(&main_repo, &["add", "README.md"]);
    git_cmd(&main_repo, &["commit", "-m", "main edit"]);
    git_cmd(&main_repo, &["push", "origin", "main"]);
    let rebase_out = Command::new("git")
        .current_dir(&wt_rebase)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "rebase",
            "main",
        ])
        .output()
        .unwrap();
    assert!(!rebase_out.status.success(), "expected rebase conflict");

    // 9. Assume-unchanged -> HIDDEN_CHANGES
    let wt_hidden = root.join("wt-hidden");
    add_pushed_worktree(&main_repo, &wt_hidden, "hidden");
    git_cmd(
        &wt_hidden,
        &["update-index", "--assume-unchanged", "README.md"],
    );

    // 10. Unborn HEAD (Git 2.39 compatible via `checkout --orphan`) -> UNBORN_HEAD
    let wt_unborn = root.join("wt-unborn");
    add_pushed_worktree(&main_repo, &wt_unborn, "unborn-seed");
    git_cmd(&wt_unborn, &["checkout", "--orphan", "empty-orphan"]);
    git_cmd(&wt_unborn, &["rm", "-rf", "."]);

    // 11. Tracked file inside `node_modules` -> TRACKED_FILES
    let wt_tracked_nm = root.join("wt-tracked-nm");
    add_pushed_worktree(&main_repo, &wt_tracked_nm, "tracked-nm");
    fs::create_dir_all(wt_tracked_nm.join("node_modules/vendored")).unwrap();
    fs::write(wt_tracked_nm.join("package.json"), br#"{"name":"t"}"#).unwrap();
    fs::write(wt_tracked_nm.join("package-lock.json"), b"{}").unwrap();
    fs::write(wt_tracked_nm.join("node_modules/vendored/lib.js"), b"1").unwrap();
    git_cmd(
        &wt_tracked_nm,
        &[
            "add",
            "-f",
            "node_modules/vendored/lib.js",
            "package.json",
            "package-lock.json",
        ],
    );
    git_cmd(&wt_tracked_nm, &["commit", "-m", "track node_modules"]);
    git_cmd(&wt_tracked_nm, &["push", "origin", "tracked-nm"]);

    // 12. Worktree with valid Cargo `target` selected together -> folded into worktree!
    let wt_with_target = root.join("wt-with-target");
    add_pushed_worktree(&main_repo, &wt_with_target, "with-target");
    fs::write(wt_with_target.join(".gitignore"), b"target/\n").unwrap();
    fs::write(
        wt_with_target.join("Cargo.toml"),
        b"[package]\nname=\"t\"\n",
    )
    .unwrap();
    git_cmd(&wt_with_target, &["add", ".gitignore", "Cargo.toml"]);
    git_cmd(&wt_with_target, &["commit", "-m", "cargo project"]);
    git_cmd(&wt_with_target, &["push", "origin", "with-target"]);
    create_cargo_target(&wt_with_target.join("target"));

    // Run prune with `--kind worktree` and DEFAULT `--min-size` (1MiB) to verify `wt-clean`
    // with small `__pycache__` is eligible!
    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--kind",
            "worktree,node-modules,cargo-target",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_and_validate_report(&out.stdout);

    assert_eq!(
        find_item(&report, &wt_clean).decision,
        PruneDecision::Remove
    );
    assert!(has_reason(
        find_item(&report, &main_repo),
        PruneReason::MainWorktree
    ));
    assert!(has_reason(
        find_item(&report, &wt_staged),
        PruneReason::Dirty
    ));
    assert!(has_reason(find_item(&report, &wt_mod), PruneReason::Dirty));
    assert!(has_reason(
        find_item(&report, &wt_untracked),
        PruneReason::Dirty
    ));
    assert!(has_reason(
        find_item(&report, &wt_ignored),
        PruneReason::IgnoredFiles
    ));
    assert!(has_reason(
        find_item(&report, &wt_unpushed),
        PruneReason::UnpushedCommits
    ));
    assert!(has_reason(
        find_item(&report, &wt_locked),
        PruneReason::WorktreeLocked
    ));
    assert!(has_reason(
        find_item(&report, &wt_rebase),
        PruneReason::OperationInProgress
    ));
    assert!(has_reason(
        find_item(&report, &wt_hidden),
        PruneReason::HiddenChanges
    ));
    assert!(has_reason(
        find_item(&report, &wt_unborn),
        PruneReason::UnbornHead
    ));

    // Tracked node_modules scanned as an artifact (`--kind node-modules`) is refused with TRACKED_FILES.
    let nm_only_out = run_prune(
        &env,
        &[
            wt_tracked_nm.to_str().unwrap(),
            "--kind",
            "node-modules",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(nm_only_out.status.code(), Some(0));
    let nm_only_report = parse_and_validate_report(&nm_only_out.stdout);
    let nm_item = find_item(&nm_only_report, &wt_tracked_nm.join("node_modules"));
    assert_eq!(nm_item.decision, PruneDecision::Keep);
    assert!(has_reason(nm_item, PruneReason::TrackedFiles));

    // Worktree with `target/` is selected AND `target/` is folded (not listed separately).
    assert_eq!(
        find_item(&report, &wt_with_target).decision,
        PruneDecision::Remove
    );
    let target_canon = fs::canonicalize(wt_with_target.join("target")).unwrap();
    assert!(
        !report
            .items
            .iter()
            .any(|i| i.path == target_canon.to_string_lossy().as_ref()),
        "target/ inside selected worktree should be folded into the worktree item"
    );

    // Also test `--kind worktree` alone with default `--min-size` (1MiB): `wt-clean` with
    // tiny `__pycache__` must STILL be selected!
    let wt_only_out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--kind",
            "worktree",
            "--older-than",
            "0",
            "--json",
        ],
    );
    assert_eq!(wt_only_out.status.code(), Some(0));
    let wt_only_report = parse_and_validate_report(&wt_only_out.stdout);
    assert_eq!(
        find_item(&wt_only_report, &wt_clean).decision,
        PruneDecision::Remove
    );
}

#[test]
fn reaper_p4_untrusted_git_config_forged_dotgit_submodules_and_partial_clone() {
    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("untrusted");
    fs::create_dir_all(&root).unwrap();

    let sentinel_dir = env.root_dir().join("sentinel");
    fs::create_dir_all(&sentinel_dir).unwrap();
    let sentinel_file = sentinel_dir.join("marker.txt");
    fs::write(&sentinel_file, b"untouched").unwrap();
    let pwn_flag = env.root_dir().join("PWNED");

    // 1. Repo with `core.worktree` set directly -> CHECK_FAILED, sentinel untouched.
    let repo_cw = root.join("repo-core-worktree");
    fs::create_dir_all(&repo_cw).unwrap();
    git_cmd(&repo_cw, &["init", "-b", "main"]);
    git_cmd(
        &repo_cw,
        &["config", "core.worktree", sentinel_dir.to_str().unwrap()],
    );
    create_venv_layout(&repo_cw.join(".venv"), false, false);

    // 2. Repo with `core.worktree` set via `[include]` -> CHECK_FAILED.
    let inc_file = env.root_dir().join("included.gitconfig");
    fs::write(
        &inc_file,
        format!("[core]\n\tworktree = {}\n", sentinel_dir.display()),
    )
    .unwrap();
    let repo_cw_inc = root.join("repo-core-worktree-inc");
    fs::create_dir_all(&repo_cw_inc).unwrap();
    git_cmd(&repo_cw_inc, &["init", "-b", "main"]);
    git_cmd(
        &repo_cw_inc,
        &["config", "include.path", inc_file.to_str().unwrap()],
    );
    create_venv_layout(&repo_cw_inc.join(".venv"), false, false);

    // 3. Forged `.git` file pointing to another repo's worktree admin dir, and `.git` symlink.
    let (_origin, real_main) = init_repo_with_origin(&root);
    let real_wt = root.join("real-wt");
    add_pushed_worktree(&real_main, &real_wt, "real-branch");

    let forged = root.join("forged-wt");
    fs::create_dir_all(&forged).unwrap();
    let real_dot_git = fs::read_to_string(real_wt.join(".git")).unwrap();
    fs::write(forged.join(".git"), &real_dot_git).unwrap();
    create_venv_layout(&forged.join(".venv"), false, false);

    let sym_git = root.join("symlink-git");
    fs::create_dir_all(&sym_git).unwrap();
    symlink(real_main.join(".git"), sym_git.join(".git")).unwrap();
    create_venv_layout(&sym_git.join(".venv"), false, false);

    // 4. Malicious `core.fsmonitor` & `filter.evil.clean` -> NEVER executed!
    let evil_filter_repo = root.join("evil-filter");
    fs::create_dir_all(&evil_filter_repo).unwrap();
    git_cmd(&evil_filter_repo, &["init", "-b", "main"]);
    fs::write(evil_filter_repo.join(".gitattributes"), b"* filter=evil\n").unwrap();
    fs::write(evil_filter_repo.join("a.txt"), b"hello\n").unwrap();
    git_cmd(&evil_filter_repo, &["add", ".gitattributes", "a.txt"]);
    git_cmd(&evil_filter_repo, &["commit", "-m", "init"]);
    git_cmd(
        &evil_filter_repo,
        &[
            "config",
            "filter.evil.clean",
            &format!("touch {}", pwn_flag.display()),
        ],
    );
    git_cmd(
        &evil_filter_repo,
        &[
            "config",
            "core.fsmonitor",
            &format!("touch {}", pwn_flag.display()),
        ],
    );
    create_venv_layout(&evil_filter_repo.join(".venv"), false, false);

    // 5. Submodule with a malicious `filter.evil.clean` inside submodule config -> NEVER executed,
    //    and linked worktree refused with `SUBMODULES`!
    let sub_src = env.root_dir().join("sub-src");
    fs::create_dir_all(&sub_src).unwrap();
    git_cmd(&sub_src, &["init", "-b", "main"]);
    fs::write(sub_src.join(".gitattributes"), b"* filter=evil\n").unwrap();
    fs::write(sub_src.join("s.txt"), b"sub\n").unwrap();
    git_cmd(&sub_src, &["add", ".gitattributes", "s.txt"]);
    git_cmd(&sub_src, &["commit", "-m", "sub init"]);

    let sub_parent_base = env.root_dir().join("sub-parent-base");
    fs::create_dir_all(&sub_parent_base).unwrap();
    let (_sub_origin, sub_main) = init_repo_with_origin(&sub_parent_base);
    git_cmd(
        &sub_main,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_src.to_str().unwrap(),
            "sub",
        ],
    );
    git_cmd(&sub_main, &["commit", "-m", "add submodule"]);
    git_cmd(&sub_main, &["push", "origin", "main"]);

    let wt_sub = root.join("wt-with-sub");
    add_pushed_worktree(&sub_main, &wt_sub, "with-sub");
    git_cmd(
        &wt_sub,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "update",
            "--init",
        ],
    );
    // Inject malicious filter into the submodule's git config.
    git_cmd(
        &wt_sub.join("sub"),
        &[
            "config",
            "filter.evil.clean",
            &format!("touch {}", pwn_flag.display()),
        ],
    );

    // 6. Partial clone with `protocol.file.allow=always` and missing promised object ->
    //    must NEVER fetch (neither on Git 2.39 nor on Git 2.45+).
    let partial_remote = env.root_dir().join("partial-remote.git");
    fs::create_dir_all(&partial_remote).unwrap();
    git_cmd(&partial_remote, &["init", "--bare", "-b", "main"]);
    let partial_seed = env.root_dir().join("partial-seed");
    fs::create_dir_all(&partial_seed).unwrap();
    git_cmd(&partial_seed, &["init", "-b", "main"]);
    fs::write(partial_seed.join("blob.txt"), b"promised-content\n").unwrap();
    git_cmd(&partial_seed, &["add", "blob.txt"]);
    git_cmd(&partial_seed, &["commit", "-m", "seed"]);
    git_cmd(
        &partial_seed,
        &["remote", "add", "origin", partial_remote.to_str().unwrap()],
    );
    git_cmd(&partial_seed, &["push", "-u", "origin", "main"]);

    let partial_repo = root.join("partial-repo");
    let clone_ok = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args([
            "-c",
            "protocol.file.allow=always",
            "clone",
            "--filter=blob:none",
            "--no-checkout",
            partial_remote.to_str().unwrap(),
            partial_repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_ok.status.success(), "partial clone setup failed");
    git_cmd(&partial_repo, &["config", "protocol.file.allow", "always"]);
    create_venv_layout(&partial_repo.join(".venv"), false, false);

    // Count objects in partial_repo before scan.
    let objects_before = snapshot_tree(&partial_repo.join(".git/objects"));

    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--kind",
            "venv,worktree",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_and_validate_report(&out.stdout);

    // Malicious filter / fsmonitor MUST NEVER HAVE RUN!
    assert!(
        !pwn_flag.exists(),
        "malicious Git filter or fsmonitor was executed!"
    );
    assert_eq!(fs::read(&sentinel_file).unwrap(), b"untouched");

    // Partial clone must NOT have fetched any missing promised objects.
    let objects_after = snapshot_tree(&partial_repo.join(".git/objects"));
    assert_eq!(
        objects_before, objects_after,
        "partial clone fetched objects during prune scan!"
    );

    // Verify all untrusted repos refused with CHECK_FAILED.
    for path in [
        repo_cw.join(".venv"),
        repo_cw_inc.join(".venv"),
        forged.join(".venv"),
        sym_git.join(".venv"),
        evil_filter_repo.join(".venv"),
    ] {
        let item = find_item(&report, &path);
        assert_eq!(item.decision, PruneDecision::Keep);
        assert!(
            has_reason(item, PruneReason::CheckFailed),
            "expected CHECK_FAILED for {}, got {:?}",
            path.display(),
            item.reasons
        );
    }

    // Worktree with initialized submodule refused with SUBMODULES.
    let sub_wt_item = find_item(&report, &wt_sub);
    assert_eq!(sub_wt_item.decision, PruneDecision::Keep);
    assert!(has_reason(sub_wt_item, PruneReason::Submodules));
}

#[test]
fn reaper_caller_cwd_exemption_dependencies_handles_and_interrupted_journal() {
    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("deps-and-handles");
    fs::create_dir_all(&root).unwrap();

    // 1. Caller CWD exemption: running `runleash prune` from inside `caller_proj` does NOT
    //    refuse `caller_proj/.venv` with `PROJECT_IN_USE`.
    let caller_proj = root.join("caller-proj");
    create_venv_layout(&caller_proj.join(".venv"), false, false);

    let caller_out = run_prune_in_dir(
        &env,
        &caller_proj,
        &["--older-than", "0", "--min-size", "0", "--json"],
    );
    assert_eq!(caller_out.status.code(), Some(0));
    let caller_report = parse_and_validate_report(&caller_out.stdout);
    assert_eq!(
        find_item(&caller_report, &caller_proj.join(".venv")).decision,
        PruneDecision::Remove
    );

    // 2. External dependencies:
    //    a) `objects/info/alternates`: repo-b borrows objects from repo-a's linked worktree / repo.
    let (_origin, alt_main) = init_repo_with_origin(&root);
    let alt_wt = root.join("alt-wt");
    add_pushed_worktree(&alt_main, &alt_wt, "alt-branch");

    //    b) External venv consumer pointing at `base-venv` and `alt-wt` via `direct_url.json`.
    let base_venv = root.join("base-proj/.venv");
    create_venv_layout(&base_venv, false, false);

    let consumer_venv = root.join("consumer-proj/.venv");
    create_venv_layout(&consumer_venv, false, false);
    fs::write(
        consumer_venv.join("pyvenv.cfg"),
        format!(
            "home = {}\nversion_info = 3.12.3\n",
            base_venv.join("bin").display()
        ),
    )
    .unwrap();
    fs::write(
        consumer_venv.join("lib/python3.12/site-packages/demo-1.0.0.dist-info/direct_url.json"),
        format!(r#"{{"url": "file://{}"}}"#, alt_wt.display()),
    )
    .unwrap();

    //    c) Shared `node_modules` symlink: `js-consumer/node_modules/shared` -> `js-shared/node_modules/shared`.
    let js_shared = root.join("js-shared");
    fs::create_dir_all(js_shared.join("node_modules/shared")).unwrap();
    fs::write(js_shared.join("package.json"), br#"{"name":"shared"}"#).unwrap();
    fs::write(js_shared.join("package-lock.json"), b"{}").unwrap();

    let js_consumer = root.join("js-consumer");
    fs::create_dir_all(js_consumer.join("node_modules")).unwrap();
    fs::write(js_consumer.join("package.json"), br#"{"name":"consumer"}"#).unwrap();
    fs::write(js_consumer.join("package-lock.json"), b"{}").unwrap();
    symlink(
        js_shared.join("node_modules/shared"),
        js_consumer.join("node_modules/shared"),
    )
    .unwrap();

    // 3. Open handle (`IN_USE`) via a real child process whose cwd is inside `busy/.venv`.
    //    Wait for its `ready` line on stdout so `chdir` is guaranteed complete before scanning.
    let busy_venv = root.join("busy/.venv");
    create_venv_layout(&busy_venv, false, false);
    let mut holder = Command::new("/bin/sh")
        .args(["-c", "echo ready; exec /bin/sleep 30"])
        .current_dir(&busy_venv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep holder");
    {
        use std::io::{BufRead, BufReader};
        let mut line = String::new();
        let stdout = holder.stdout.take().expect("holder stdout");
        let mut reader = BufReader::new(stdout);
        reader.read_line(&mut line).expect("read holder ready line");
        assert_eq!(line.trim(), "ready");
    }

    // 4. `--keep` passed via a symlink to `kept-proj`.
    let kept_proj = root.join("kept-proj");
    create_venv_layout(&kept_proj.join(".venv"), false, false);
    let kept_alias = env.root_dir().join("kept-alias");
    symlink(&kept_proj, &kept_alias).unwrap();

    // 5. Interrupted journal record in `<state_dir>/prune/journal/001.jsonl` (reported as warning!).
    let journal_dir = env.state_dir().join("prune/journal");
    fs::create_dir_all(&journal_dir).unwrap();
    let interrupted = JournalRecord {
        apply_id: "apply-99".to_owned(),
        item_id: "item-interrupted".to_owned(),
        kind: JournalRecordKind::Renaming,
        timestamp_utc: "2026-01-01T00:00:00Z".to_owned(),
        directories: vec![JournalDirEntry {
            original_path: PathBuf::from("/outside/interrupted/.venv"),
            trash_path: Some(PathBuf::from("/outside/interrupted/.runleash-trash-1")),
            id: FileId {
                device: 1,
                inode: 77,
            },
        }],
        worktree_branch: None,
        worktree_git_dir: None,
        message: None,
    };
    fs::write(
        journal_dir.join("001.jsonl"),
        format!("{}\n", encode_record(&interrupted).unwrap()),
    )
    .unwrap();

    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--kind",
            "venv,node-modules,worktree",
            "--keep",
            kept_alias.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    let _ = holder.kill();
    let _ = holder.wait();

    assert_eq!(out.status.code(), Some(0));
    let report = parse_and_validate_report(&out.stdout);

    assert!(has_reason(
        find_item(&report, &base_venv),
        PruneReason::ExternalDependency
    ));
    assert!(has_reason(
        find_item(&report, &alt_wt),
        PruneReason::ExternalDependency
    ));
    assert!(has_reason(
        find_item(&report, &js_shared.join("node_modules")),
        PruneReason::ExternalDependency
    ));
    assert!(has_reason(
        find_item(&report, &busy_venv),
        PruneReason::InUse
    ));
    assert!(has_reason(
        find_item(&report, &kept_proj.join(".venv")),
        PruneReason::Kept
    ));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("item-interrupted") && w.contains("apply-99")),
        "expected interrupted journal warning, got: {:?}",
        report.warnings
    );

    // Also verify human `--explain` output works cleanly.
    let explain_out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--keep",
            kept_alias.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--explain",
        ],
    );
    assert_eq!(explain_out.status.code(), Some(0));
    let human = String::from_utf8_lossy(&explain_out.stdout);
    assert!(human.contains("KEPT:"));
    assert!(human.contains("EXTERNAL_DEPENDENCY:"));
    assert!(human.contains("Dry run."));
}

#[test]
fn reaper_alternates_borrowed_objects_refuses_worktree() {
    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("alternates");
    fs::create_dir_all(&root).unwrap();

    let (_origin, main_repo) = init_repo_with_origin(&root);
    let target_wt = root.join("target-wt");
    add_pushed_worktree(&main_repo, &target_wt, "alt-target");

    // Create another repo whose `objects/info/alternates` points into `target-wt` (simulating a
    // repo borrowing objects stored inside a scanned directory).
    let borrower = root.join("borrower");
    fs::create_dir_all(&borrower).unwrap();
    git_cmd(&borrower, &["init", "-b", "main"]);
    fs::create_dir_all(borrower.join(".git/objects/info")).unwrap();
    fs::write(
        borrower.join(".git/objects/info/alternates"),
        format!("{}\n", target_wt.display()),
    )
    .unwrap();

    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--kind",
            "worktree",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(0));
    let report = parse_and_validate_report(&out.stdout);
    let item = find_item(&report, &target_wt);
    assert_eq!(item.decision, PruneDecision::Keep);
    assert!(has_reason(item, PruneReason::ExternalDependency));
}

#[test]
fn reaper_git_inspector_timeout_and_old_git_version_refusal() {
    use runleash_core::traits::{GitError, GitInspector};
    use runleash_prune::git::CliGitInspector;
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new().expect("create test env");
    let repo = env.root_dir().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_cmd(&repo, &["init", "-b", "main"]);

    // 1. Fake git older than 2.36 -> UnsupportedGitVersion naming "2.36".
    let old_git = env.root_dir().join("old-git.sh");
    fs::write(&old_git, "#!/bin/sh\necho 'git version 2.35.1'\n").unwrap();
    fs::set_permissions(&old_git, fs::Permissions::from_mode(0o755)).unwrap();
    let old_inspector = CliGitInspector::new(UnixSafeFs, current_euid()).with_git_bin(old_git);
    assert!(matches!(
        old_inspector.verify_identity(&repo),
        Err(GitError::UnsupportedGitVersion {
            required: "2.36",
            ..
        })
    ));

    // 2. Hanging git process -> GitError::Timeout within deadline.
    let slow_git = env.root_dir().join("slow-git.sh");
    fs::write(&slow_git, "#!/bin/sh\nexec sleep 10\n").unwrap();
    fs::set_permissions(&slow_git, fs::Permissions::from_mode(0o755)).unwrap();
    let slow_inspector = CliGitInspector::new(UnixSafeFs, current_euid())
        .with_git_bin(slow_git)
        .with_timeout(Duration::from_millis(150));
    let start = Instant::now();
    assert!(matches!(
        slow_inspector.verify_identity(&repo),
        Err(GitError::Timeout)
    ));
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "git timeout took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn reaper_config_keep_protects_path_regardless_of_home_env() {
    // Pass explicit absolute keep path in global config and override $HOME to another dir.
    let root = tempfile::TempDir::new().unwrap();
    let kept_project = root.path().join("protected-proj");
    create_venv_layout(&kept_project.join(".venv"), false, false);

    let cfg_toml = format!(
        "version = 1\n\n[prune]\nkeep = [\"{}\"]\n",
        kept_project.display()
    );
    let env = TestEnv::with_config(&cfg_toml).expect("create test env with config");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut cmd);
    cmd.env("HOME", env.root_dir().join("unrelated-home"));
    let out = cmd
        .args([
            "prune",
            root.path().to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ])
        .output()
        .expect("run prune with overridden HOME");

    assert_eq!(out.status.code(), Some(0));
    let report = parse_and_validate_report(&out.stdout);
    let item = find_item(&report, &kept_project.join(".venv"));
    assert_eq!(item.decision, PruneDecision::Keep);
    assert!(has_reason(item, PruneReason::Kept));
}

#[test]
fn reaper_cli_git_inspector_verifies_subdir_and_scans_rewritten_refs() {
    use runleash_core::traits::GitInspector;
    use runleash_prune::git::{BranchInspector, CliGitInspector};
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;

    let env = TestEnv::new().expect("create test env");
    let (_, main_repo) = init_repo_with_origin(env.root_dir());
    let subdir = main_repo.join("nested").join("pkg");
    fs::create_dir_all(&subdir).unwrap();
    fs::write(subdir.join("tracked.txt"), b"tracked\n").unwrap();
    git_cmd(&main_repo, &["add", "nested/pkg/tracked.txt"]);
    git_cmd(&main_repo, &["commit", "-m", "add nested tracked file"]);

    // Verify `CliGitInspector::verified_repo` works when given a subdirectory path directly
    // (previously looked up `&resolved.path` instead of `&id.worktree_root`).
    let inspector = CliGitInspector::new(UnixSafeFs, current_euid());
    assert!(
        inspector
            .tracks_files_in(&subdir, &subdir)
            .expect("tracks_files_in on subdir must succeed")
    );

    // Git's byte-oriented icase match alone cannot compare these two spellings.
    let unicode = main_repo.join("nested/école");
    fs::create_dir(&unicode).unwrap();
    fs::write(unicode.join("tracked"), b"keep").unwrap();
    git_cmd(&main_repo, &["add", "nested/école/tracked"]);
    let alias = main_repo.join("nested/ÉCOLE");
    if alias.is_dir() {
        assert!(inspector.tracks_files_in(&main_repo, &alias).unwrap());
    }
    assert!(inspector.tracks_files_in(&main_repo, &unicode).unwrap());

    // Query the verified common repository directly, including on Debian's Git 2.39.
    let repo = inspector.verify_identity(&main_repo).unwrap();
    let branch_exists = |name: &str| {
        inspector
            .branch_exists(&repo.common_dir, Some(repo.common_dir_id), name)
            .unwrap()
    };
    assert!(branch_exists("main"));
    assert!(!branch_exists("missing"));
    git_cmd(&main_repo, &["pack-refs", "--all"]);
    assert!(branch_exists("main"));
    assert!(!branch_exists("missing"));

    // Create a `refs/rewritten/demo` ref pointing at a commit not reachable from any branch/tag/remote,
    // and verify `status` + `unprotected_tips` include it.
    let wt_dir = env.root_dir().join("wt-rewritten");
    git_cmd(
        &main_repo,
        &[
            "worktree",
            "add",
            "--detach",
            wt_dir.to_str().unwrap(),
            "HEAD",
        ],
    );
    fs::write(wt_dir.join("ephemeral.txt"), b"rewrite\n").unwrap();
    git_cmd(&wt_dir, &["add", "ephemeral.txt"]);
    git_cmd(&wt_dir, &["commit", "-m", "ephemeral commit"]);
    let ephemeral_oid = git_cmd(&wt_dir, &["rev-parse", "HEAD"]).trim().to_owned();
    git_cmd(
        &wt_dir,
        &["update-ref", "refs/rewritten/demo", &ephemeral_oid],
    );
    // Reset HEAD back to main so `ephemeral_oid` is only referenced by `refs/rewritten/demo` and reflog.
    git_cmd(&wt_dir, &["reset", "--hard", "HEAD~1"]);

    let status = inspector.status(&wt_dir).expect("status on worktree");
    assert!(
        status
            .worktree_refs
            .iter()
            .any(|(name, oid)| name == "refs/rewritten/demo" && oid.as_str() == ephemeral_oid),
        "expected refs/rewritten/demo in worktree_refs, got: {:?}",
        status.worktree_refs
    );
    let unprotected = inspector
        .unprotected_tips(&wt_dir)
        .expect("unprotected_tips on worktree");
    assert!(
        unprotected.iter().any(|oid| oid.as_str() == ephemeral_oid),
        "expected ephemeral commit in unprotected_tips: {unprotected:?}"
    );
}

#[test]
fn reaper_m10_p2_symlink_sentinel_parent_swap_and_missing_keep_refused() {
    use runleash_core::reason::PruneApplyResult;
    use runleash_core::schema::prune::PruneModeDoc;

    let env = TestEnv::new().expect("create test env");
    let workspace = env.root_dir().join("work");
    let outside = env.root_dir().join("outside-sentinel");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let sentinel_file = outside.join("do-not-delete.txt");
    fs::write(&sentinel_file, b"precious").unwrap();

    // 1. Symlink inside `.venv` pointing to outside sentinel file (P2):
    //    `--apply --yes --json` removes `.venv`, leaves sentinel file untouched,
    //    validates against `schemas/prune.v1.json`, and writes a receipt.
    let venv_dir = workspace.join("pyapp/.venv");
    create_venv_layout(&venv_dir, false, false);
    symlink(&sentinel_file, venv_dir.join("lib/sentinel-link")).unwrap();

    let out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_and_validate_report(&out.stdout);
    assert_eq!(report.mode, PruneModeDoc::Apply);
    assert_eq!(report.items.len(), 1);
    assert_eq!(report.items[0].result, Some(PruneApplyResult::Removed));
    assert!(!venv_dir.exists(), "venv should be removed");
    assert_eq!(
        fs::read(&sentinel_file).unwrap(),
        b"precious",
        "sentinel pointed to by symlink inside artifact must be untouched"
    );

    // Verify receipt was written under `<state>/prune/receipts/*.json`.
    let receipts_dir = env.state_dir().join("prune/receipts");
    let receipts: Vec<PathBuf> = fs::read_dir(&receipts_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(receipts.len(), 1);
    let _ = parse_and_validate_report(&fs::read(&receipts[0]).unwrap());

    // 2. Parent replaced by symlink between `--save-plan` and `--apply --yes --plan` (P2):
    //    must be refused and target sentinel untouched!
    let swap_parent = workspace.join("swap-parent");
    let swap_venv = swap_parent.join(".venv");
    create_venv_layout(&swap_venv, false, false);

    let decoy_target = outside.join("decoy-target");
    create_venv_layout(&decoy_target.join(".venv"), false, false);
    fs::write(decoy_target.join("keep-me.txt"), b"decoy").unwrap();

    let plan_file = env.root_dir().join("swap-plan.json");
    let plan_out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--save-plan",
            plan_file.to_str().unwrap(),
        ],
    );
    assert_eq!(plan_out.status.code(), Some(0));

    // Replace `swap-parent` with a symlink pointing to `decoy-target`!
    fs::remove_dir_all(&swap_parent).unwrap();
    symlink(&decoy_target, &swap_parent).unwrap();

    let swap_apply = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--plan",
            plan_file.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(swap_apply.status.code(), Some(1));
    let _ = parse_and_validate_report(&swap_apply.stdout);
    assert!(
        decoy_target.join(".venv").exists(),
        "symlink swap target must NEVER be deleted"
    );
    assert_eq!(
        fs::read(decoy_target.join("keep-me.txt")).unwrap(),
        b"decoy"
    );

    // 3. Nonexistent `--keep` path refuses `prune --apply` with config error (exit 2).
    let bad_keep = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--keep",
            env.root_dir().join("does-not-exist").to_str().unwrap(),
        ],
    );
    assert_eq!(bad_keep.status.code(), Some(2));
}

#[test]
fn reaper_m10_p2_racing_thread_swaps_directories_during_deletion() {
    use std::ffi::OsStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use runleash_core::traits::{FileId, SafeFs};
    use runleash_sys::unix::safe_fs::UnixSafeFs;

    let env = TestEnv::new().expect("create test env");
    let arena = env.root_dir().join("race-arena");
    let sentinel_dir = env.root_dir().join("race-sentinel");
    fs::create_dir_all(&arena).unwrap();
    fs::create_dir_all(&sentinel_dir).unwrap();
    let sentinel_file = sentinel_dir.join("never-delete.txt");
    fs::write(&sentinel_file, b"intact").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let arena_bg = arena.clone();
    let sentinel_bg = sentinel_dir.clone();

    // Background thread repeatedly swaps a child `sub` entry between a real dir and a symlink
    // to `sentinel_dir` across 1,000 deletion rounds (section 7.2).
    let racer = std::thread::spawn(move || {
        let mut i = 0u64;
        while !stop_bg.load(Ordering::Relaxed) {
            let link_path = arena_bg.join(format!("round-{}", i % 32)).join("sub");
            if link_path.exists() || fs::symlink_metadata(&link_path).is_ok() {
                let _ = fs::remove_file(&link_path);
                let _ = fs::remove_dir_all(&link_path);
                let _ = symlink(&sentinel_bg, &link_path);
            }
            i = i.wrapping_add(1);
        }
    });

    let safe_fs = UnixSafeFs;
    let parent = safe_fs.open_root(&arena).unwrap();
    for round in 0..1_000u64 {
        let name = format!("round-{}", round % 32);
        let dir = arena.join(&name);
        let _ = fs::remove_file(&dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(dir.join("sub"));
        let _ = fs::write(dir.join("sub/file.txt"), b"x");
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            let expected = FileId {
                device: meta.dev(),
                inode: meta.ino(),
            };
            let _ = safe_fs.remove_tree(&parent, OsStr::new(&name), expected);
        }
    }

    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();

    assert_eq!(
        fs::read(&sentinel_file).unwrap(),
        b"intact",
        "outside sentinel must remain untouched after 1,000 swap-race rounds"
    );
}

#[test]
fn reaper_m10_concurrent_apply_lock_and_0555_parent_aborted() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new().expect("create test env");
    let workspace = env.root_dir().join("lock-work");
    fs::create_dir_all(&workspace).unwrap();
    let venv = workspace.join("app/.venv");
    create_venv_layout(&venv, false, false);

    // 1. Two concurrent `prune --apply --yes` invocations: second must exit 1!
    let ready_file = env.root_dir().join("lock-ready");
    let release_file = env.root_dir().join("lock-release");

    let mut first = Command::new(env!("CARGO_BIN_EXE_runleash"));
    env.apply_to_command(&mut first);
    first
        .env("RUNLEASH_TEST_PRUNE_LOCK_READY", &ready_file)
        .env("RUNLEASH_TEST_PRUNE_LOCK_RELEASE", &release_file)
        .args([
            "prune",
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let first_child = first.spawn().expect("spawn first prune --apply");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for first prune --apply to acquire prune.lock"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // Launch second concurrent apply while first holds `prune.lock`.
    let second = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--older-than",
            "0",
            "--min-size",
            "0",
        ],
    );
    assert_eq!(second.status.code(), Some(1));
    let second_stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        second_stderr.contains("another `prune --apply` is currently active"),
        "unexpected stderr from concurrent apply: {second_stderr}"
    );

    // Release first apply and confirm it succeeds cleanly.
    fs::write(&release_file, b"go").unwrap();
    let first_out = first_child.wait_with_output().unwrap();
    assert_eq!(
        first_out.status.code(),
        Some(0),
        "first apply stderr: {}",
        String::from_utf8_lossy(&first_out.stderr)
    );
    let _ = parse_and_validate_report(&first_out.stdout);
    assert!(!venv.exists());

    // 2. Rename fails because parent has mode 0555 -> ABORTED, second apply has nothing to recover.
    let ro_parent = workspace.join("ro-proj");
    let ro_venv = ro_parent.join(".venv");
    create_venv_layout(&ro_venv, false, false);
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();

    let ro_out = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    // Restore permissions right away so cleanup always succeeds even if assertions fail.
    fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(ro_out.status.code(), Some(1));
    let ro_report = parse_and_validate_report(&ro_out.stdout);
    assert_eq!(
        ro_report.items[0].result,
        Some(runleash_core::reason::PruneApplyResult::Refused)
    );
    assert!(ro_venv.exists(), "0555 parent must prevent deletion");

    // Dry run must show NO interrupted items (ABORTED closed the journal record!).
    let dry_after = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(dry_after.status.code(), Some(0));
    let dry_report = parse_and_validate_report(&dry_after.stdout);
    assert!(
        !dry_report
            .warnings
            .iter()
            .any(|w| w.contains("interrupted prune apply")),
        "ABORTED item must not remain interrupted: {:?}",
        dry_report.warnings
    );

    // Second apply now deletes `ro_venv` cleanly.
    let second_ro = run_prune(
        &env,
        &[
            workspace.to_str().unwrap(),
            "--apply",
            "--yes",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(second_ro.status.code(), Some(0));
    assert!(!ro_venv.exists());
}

#[test]
fn reaper_m10_crash_recovery_all_steps_and_dry_run_readonly() {
    let run_crash = |env: &TestEnv, root: &Path, crash: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_runleash"));
        env.apply_to_command(&mut cmd);
        cmd.env("RUNLEASH_TEST_PRUNE_CRASH", crash)
            .args([
                "prune",
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
            ])
            .output()
            .expect("run crashing prune --apply")
    };

    // 1. Crash after RENAMING (not moved) -> dry run only reports -> next apply recovers ABORTED & deletes.
    {
        let env = TestEnv::new().unwrap();
        let root = env.root_dir().join("c1");
        create_venv_layout(&root.join("p/.venv"), false, false);

        let c = run_crash(&env, &root, "after_renaming");
        assert_eq!(c.status.code(), Some(101));

        let snap_before_dry = snapshot_tree(&root);
        let dry = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(dry.status.code(), Some(0));
        let dry_rep = parse_and_validate_report(&dry.stdout);
        assert!(dry_rep.warnings.iter().any(|w| w.contains("interrupted")));
        assert_eq!(
            snap_before_dry,
            snapshot_tree(&root),
            "dry run must not modify disk during recovery"
        );

        let rec = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(rec.status.code(), Some(0));
        assert!(!root.join("p/.venv").exists());
    }

    // 2. Crash after rename to trash -> dry run leaves trash -> next apply recovers RESTORED & deletes.
    {
        let env = TestEnv::new().unwrap();
        let root = env.root_dir().join("c2");
        create_venv_layout(&root.join("p/.venv"), false, false);

        let c = run_crash(&env, &root, "after_rename_to_trash");
        assert_eq!(c.status.code(), Some(101));
        assert!(!root.join("p/.venv").exists());

        let snap_before_dry = snapshot_tree(&root);
        let dry = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(dry.status.code(), Some(0));
        assert_eq!(snap_before_dry, snapshot_tree(&root));

        let rec = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(rec.status.code(), Some(0));
        assert!(!root.join("p/.venv").exists());
    }

    // 3. Crash after rename to trash + original recreated -> RESTORE_BLOCKED keeps BOTH & later scan warns with original path.
    {
        let env = TestEnv::new().unwrap();
        let root = env.root_dir().join("c3");
        create_venv_layout(&root.join("p/.venv"), false, false);

        let c = run_crash(&env, &root, "recreate_orig_and_crash");
        assert_eq!(c.status.code(), Some(101));
        assert!(root.join("p/.venv").exists());

        let rec = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(rec.status.code(), Some(1));
        assert!(
            root.join("p/.venv").exists(),
            "recreated original must survive"
        );
        let trash_entries: Vec<PathBuf> = fs::read_dir(root.join("p"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".runleash-trash-"))
            })
            .collect();
        assert_eq!(
            trash_entries.len(),
            1,
            "trash dir must be kept on RESTORE_BLOCKED"
        );

        // Later scan must warn about remaining trash WITH its original path and NOT retry automatically.
        let dry = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(dry.status.code(), Some(0));
        let dry_rep = parse_and_validate_report(&dry.stdout);
        assert!(
            dry_rep
                .warnings
                .iter()
                .any(|w| w.contains(".runleash-trash-") && w.contains(".venv")),
            "expected remaining trash warning with original path, got: {:?}",
            dry_rep.warnings
        );
        // Second `--apply` has nothing to recover and leaves both untouched.
        let again = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(again.status.code(), Some(0));
        assert!(trash_entries[0].exists());
    }

    // 4. Multi-dir workspace crash during DELETING (`before_remove_dir_1`) -> recovery finishes remaining dir!
    {
        let env = TestEnv::new().unwrap();
        let root = env.root_dir().join("c4");
        let mono = root.join("mono");
        fs::create_dir_all(mono.join("node_modules/a")).unwrap();
        fs::create_dir_all(mono.join("packages/pkg/node_modules/b")).unwrap();
        fs::write(
            mono.join("package.json"),
            br#"{"name":"mono","workspaces":["packages/*"]}"#,
        )
        .unwrap();
        fs::write(mono.join("package-lock.json"), b"{}").unwrap();
        fs::write(mono.join("packages/pkg/package.json"), br#"{"name":"pkg"}"#).unwrap();

        let c = run_crash(&env, &root, "before_remove_dir_1");
        assert_eq!(c.status.code(), Some(101));

        let rec = run_prune(
            &env,
            &[
                root.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(rec.status.code(), Some(0));
        assert!(!mono.join("node_modules").exists());
        assert!(!mono.join("packages/pkg/node_modules").exists());
        // No leftover `.runleash-trash-*` directories in either parent!
        for dir in [&mono, &mono.join("packages/pkg")] {
            let leftovers: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with(".runleash-trash-")
                })
                .collect();
            assert!(
                leftovers.is_empty(),
                "leftover trash in {}: {:?}",
                dir.display(),
                leftovers
            );
        }
    }
}

#[test]
fn reaper_m10_p5_saved_plan_narrowing_added_and_altered_items() {
    use runleash_core::reason::PruneApplyResult;

    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("p5");
    create_venv_layout(&root.join("ok/.venv"), false, false);
    create_venv_layout(&root.join("altered/.venv"), false, false);
    create_venv_layout(&root.join("kept-proj/.venv"), false, false);
    fs::write(root.join("kept-proj/.venv/extra-file.txt"), b"unexpected").unwrap();

    let plan_file = env.root_dir().join("p5-plan.json");
    let save_out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--save-plan",
            plan_file.to_str().unwrap(),
        ],
    );
    assert_eq!(save_out.status.code(), Some(0));

    // Tamper saved plan:
    // 1. Alter `altered/.venv` mtime_ns.
    // 2. Flip `kept-proj/.venv` from KEEP to REMOVE.
    // 3. Add a fabricated REMOVE item pointing to a sentinel directory!
    let sentinel = root.join("important-data");
    fs::create_dir_all(&sentinel).unwrap();
    fs::write(sentinel.join("secret.txt"), b"keep").unwrap();

    let mut plan: PruneReport = serde_json::from_slice(&fs::read(&plan_file).unwrap()).unwrap();
    for item in &mut plan.items {
        if item.path.ends_with("altered/.venv") {
            item.directories[0].mtime_ns = 12345;
        }
        if item.path.ends_with("kept-proj/.venv") {
            item.decision = PruneDecision::Remove;
            item.reasons.clear();
        }
    }
    let sentinel_canon = fs::canonicalize(&sentinel).unwrap();
    let sentinel_meta = fs::symlink_metadata(&sentinel_canon).unwrap();
    plan.items.push(PruneItemDoc {
        id: "fabricated-item".to_owned(),
        path: sentinel_canon.to_string_lossy().into_owned(),
        path_b64: None,
        kind: ArtifactKind::Venv,
        decision: PruneDecision::Remove,
        reasons: Vec::new(),
        allocated_bytes: 0,
        last_activity: None,
        directories: vec![runleash_core::schema::prune::PruneDirDoc {
            path: sentinel_canon.to_string_lossy().into_owned(),
            path_b64: None,
            device: sentinel_meta.dev(),
            inode: sentinel_meta.ino(),
            mtime_ns: 0,
        }],
        repository: None,
        rebuild: None,
        result: None,
    });
    fs::write(&plan_file, serde_json::to_string_pretty(&plan).unwrap()).unwrap();

    // Also add a brand-new eligible artifact on disk AFTER the plan was saved.
    create_venv_layout(&root.join("brand-new/.venv"), false, false);

    let apply_out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--apply",
            "--yes",
            "--plan",
            plan_file.to_str().unwrap(),
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(apply_out.status.code(), Some(1));
    let report = parse_and_validate_report(&apply_out.stdout);

    // Only `ok/.venv` was deleted!
    assert!(!root.join("ok/.venv").exists());
    assert!(root.join("altered/.venv").exists());
    assert!(root.join("kept-proj/.venv").exists());
    assert!(root.join("brand-new/.venv").exists());
    assert_eq!(fs::read(sentinel.join("secret.txt")).unwrap(), b"keep");

    assert_eq!(
        find_item(&report, &root.join("altered/.venv")).result,
        Some(PruneApplyResult::Refused)
    );
    assert!(has_reason(
        find_item(&report, &root.join("altered/.venv")),
        PruneReason::ChangedSincePlan
    ));
    assert_eq!(
        find_item(&report, &root.join("kept-proj/.venv")).result,
        Some(PruneApplyResult::Refused)
    );
    assert_eq!(
        find_item(&report, &sentinel_canon).result,
        Some(PruneApplyResult::Refused)
    );
}

#[test]
fn reaper_m10_worktree_clean_pushed_rescue_refs_and_combined_target() {
    use runleash_core::reason::PruneApplyResult;

    let env = TestEnv::new().expect("create test env");
    let root = env.root_dir().join("wt-apply");
    fs::create_dir_all(&root).unwrap();

    let (_origin, main_repo) = init_repo_with_origin(&root);

    // 1. Clean pushed worktree on branch `feat-survive`: removed while branch survives!
    let wt_clean = root.join("wt-clean");
    add_pushed_worktree(&main_repo, &wt_clean, "feat-survive");

    // 2. Worktree with commits ONLY in `HEAD` reflog (amended) AND `refs/worktree/saved`:
    //    both commits must survive via `refs/runleash/rescue/...`!
    let wt_rescue = root.join("wt-rescue");
    add_pushed_worktree(&main_repo, &wt_rescue, "feat-rescue");
    fs::write(wt_rescue.join("work.txt"), b"v1\n").unwrap();
    git_cmd(&wt_rescue, &["add", "work.txt"]);
    git_cmd(&wt_rescue, &["commit", "-m", "v1 before amend"]);
    let reflog_only_oid = git_cmd(&wt_rescue, &["rev-parse", "HEAD"])
        .trim()
        .to_owned();

    fs::write(wt_rescue.join("work.txt"), b"v2\n").unwrap();
    git_cmd(&wt_rescue, &["add", "work.txt"]);
    git_cmd(&wt_rescue, &["commit", "--amend", "-m", "v2 amended"]);
    git_cmd(&wt_rescue, &["push", "-u", "origin", "feat-rescue"]);

    // Also create a commit reachable only from `refs/worktree/ephemeral`!
    let wt_ref_commit = git_cmd(
        &wt_rescue,
        &[
            "commit-tree",
            "HEAD^{tree}",
            "-p",
            "HEAD",
            "-m",
            "wt-ref-only",
        ],
    )
    .trim()
    .to_owned();
    git_cmd(
        &wt_rescue,
        &["update-ref", "refs/worktree/ephemeral", &wt_ref_commit],
    );

    // 3. Worktree containing BOTH `target/` (`cargo-target`) AND a tiny `__pycache__` (ignored):
    //    both target and worktree removed in one apply!
    let wt_combo = root.join("wt-combo");
    add_pushed_worktree(&main_repo, &wt_combo, "feat-combo");
    fs::write(wt_combo.join(".gitignore"), b"target/\n__pycache__/\n").unwrap();
    fs::write(wt_combo.join("Cargo.toml"), b"[package]\nname=\"demo\"\n").unwrap();
    git_cmd(&wt_combo, &["add", ".gitignore", "Cargo.toml"]);
    git_cmd(&wt_combo, &["commit", "-m", "add cargo and gitignore"]);
    git_cmd(&wt_combo, &["push", "origin", "feat-combo"]);
    create_cargo_target(&wt_combo.join("target"));
    fs::create_dir_all(wt_combo.join("__pycache__")).unwrap();
    fs::write(wt_combo.join("__pycache__/x.pyc"), b"\x00\x01").unwrap();

    // 4. Worktree with `status.showUntrackedFiles=no` and an untracked file: must be REFUSED!
    let wt_untracked = root.join("wt-untracked");
    add_pushed_worktree(&main_repo, &wt_untracked, "feat-untracked");
    git_cmd(&main_repo, &["config", "status.showUntrackedFiles", "no"]);
    fs::write(wt_untracked.join("unsaved.txt"), b"important").unwrap();

    let out = run_prune(
        &env,
        &[
            root.to_str().unwrap(),
            "--apply",
            "--yes",
            "--kind",
            "cargo-target,worktree",
            "--older-than",
            "0",
            "--min-size",
            "0",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_and_validate_report(&out.stdout);

    assert!(!wt_clean.exists());
    assert!(!wt_rescue.exists());
    assert!(!wt_combo.exists());
    assert!(
        wt_untracked.exists(),
        "untracked worktree must survive even with showUntrackedFiles=no"
    );
    assert_eq!(
        fs::read(wt_untracked.join("unsaved.txt")).unwrap(),
        b"important"
    );

    // Branches MUST still exist!
    for branch in ["feat-survive", "feat-rescue", "feat-combo"] {
        let ref_out = git_cmd(
            &main_repo,
            &["show-ref", "--verify", &format!("refs/heads/{branch}")],
        );
        assert!(
            !ref_out.trim().is_empty(),
            "branch {branch} must survive worktree removal"
        );
    }

    // Rescue refs MUST be listed in receipt and preserve BOTH reflog-only and refs/worktree commits!
    let rescue_item = report
        .items
        .iter()
        .find(|i| i.path.ends_with("wt-rescue"))
        .expect("wt-rescue item in report");
    assert_eq!(rescue_item.result, Some(PruneApplyResult::Removed));
    let rescue_refs = &rescue_item.repository.as_ref().unwrap().rescue_refs;
    assert!(
        rescue_refs.len() >= 2,
        "expected rescue refs for both reflog-only and refs/worktree commits, got: {rescue_refs:?}"
    );
    let mut rescued_oids = Vec::new();
    for r in rescue_refs {
        assert!(
            r.starts_with("refs/runleash/rescue/"),
            "unexpected rescue ref name: {r}"
        );
        let resolved = git_cmd(&main_repo, &["rev-parse", r]).trim().to_owned();
        rescued_oids.push(resolved);
    }
    assert!(
        rescued_oids.contains(&reflog_only_oid),
        "reflog-only commit {reflog_only_oid} missing from rescue refs {rescued_oids:?}"
    );
    assert!(
        rescued_oids.contains(&wt_ref_commit),
        "refs/worktree commit {wt_ref_commit} missing from rescue refs {rescued_oids:?}"
    );
}

#[test]
fn reaper_m10_post_scan_open_handle_and_detached_head_commit_during_apply() {
    use std::io::{BufRead, BufReader};

    use runleash_core::reason::PruneApplyResult;
    use runleash_core::traits::{Journal, JournalRecordKind, LiveRuns};
    use runleash_prune::apply::{
        ApplyFaultPoint, ApplyOptions, FaultAction, apply_plan_with_hooks,
    };
    use runleash_prune::git::CliGitInspector;
    use runleash_prune::scan::{ScanOptions, scan_roots_with_options};
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use runleash_testkit::fs::FakeJournal;

    #[derive(Default)]
    struct NoLiveRuns;
    impl LiveRuns for NoLiveRuns {
        fn working_directories(&self) -> std::io::Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }
    }

    #[cfg(target_os = "linux")]
    let handles = runleash_sys::linux::handles::LinuxHandleProbe;
    #[cfg(target_os = "macos")]
    let handles = runleash_sys::macos::handles::MacOsHandleProbe;

    // 1. Real process opens a handle inside the renamed directory after the first scan ->
    //    Step 6 detects IN_USE and restores contents intact!
    {
        let env = TestEnv::new().expect("create test env");
        let root = fs::canonicalize(env.root_dir())
            .unwrap()
            .join("post-handle");
        let venv = root.join("app/.venv");
        create_venv_layout(&venv, false, false);
        fs::write(venv.join("lib/sentinel.txt"), b"keep-intact").unwrap();

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&root),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 1);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-handle".to_owned(),
            roots: vec![root.clone()],
            scan_options: scan_opts,
        };

        let mut spawned_holder: Option<std::process::Child> = None;
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterRenameToTrash { trash_path, .. } = pt {
                let mut child = Command::new("/bin/sh")
                    .args(["-c", "echo ready; exec /bin/sleep 30"])
                    .current_dir(trash_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn handle holder");
                let mut line = String::new();
                let stdout = child.stdout.take().unwrap();
                let mut reader = BufReader::new(stdout);
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "ready");
                spawned_holder = Some(child);
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();

        if let Some(mut child) = spawned_holder {
            let _ = child.kill();
            let _ = child.wait();
        }

        assert!(out.any_issue);
        assert_eq!(out.report.items[0].result, Some(PruneApplyResult::Restored));
        assert_eq!(
            fs::read(venv.join("lib/sentinel.txt")).unwrap(),
            b"keep-intact"
        );
        assert!(journal.unfinished().unwrap().is_empty());
        assert!(
            journal
                .records
                .iter()
                .any(|r| r.kind == JournalRecordKind::Restored)
        );
    }

    // 2. Real commit on detached HEAD made during artifact removal refuses the worktree!
    {
        let env = TestEnv::new().expect("create test env");
        let root = fs::canonicalize(env.root_dir())
            .unwrap()
            .join("detached-race");
        fs::create_dir_all(&root).unwrap();
        let (_origin, main_repo) = init_repo_with_origin(&root);

        let wt = root.join("wt-detached");
        git_cmd(
            &main_repo,
            &[
                "worktree",
                "add",
                "--detach",
                wt.to_str().unwrap(),
                "origin/main",
            ],
        );
        fs::write(wt.join(".gitignore"), b".venv/\n").unwrap();
        git_cmd(&wt, &["add", ".gitignore"]);
        git_cmd(&wt, &["commit", "-m", "add gitignore"]);
        git_cmd(&wt, &["push", "origin", "HEAD:refs/heads/detached-base"]);
        create_venv_layout(&wt.join(".venv"), false, false);

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            kinds: vec![ArtifactKind::Worktree],
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&root),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(find_item(&plan, &wt).decision, PruneDecision::Remove);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-detached".to_owned(),
            roots: vec![root.clone()],
            scan_options: scan_opts,
        };

        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterWorktreeArtifactsRemoved { worktree_root, .. } = pt {
                fs::write(
                    worktree_root.join("new-work.txt"),
                    b"commit on detached HEAD\n",
                )
                .unwrap();
                git_cmd(worktree_root, &["add", "new-work.txt"]);
                git_cmd(
                    worktree_root,
                    &["commit", "-m", "concurrent detached commit"],
                );
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();

        assert!(out.any_issue);
        let wt_res = find_item(&out.report, &wt);
        assert_eq!(wt_res.decision, PruneDecision::Keep);
        assert_eq!(wt_res.result, Some(PruneApplyResult::Refused));
        assert!(
            wt.exists(),
            "worktree with concurrent detached commit must survive!"
        );
        assert_eq!(
            fs::read(wt.join("new-work.txt")).unwrap(),
            b"commit on detached HEAD\n"
        );
    }
}

#[test]
fn reaper_m10_worktree_symlink_swap_sentinel_refused_in_git_and_apply() {
    use runleash_core::reason::PruneApplyResult;
    use runleash_core::traits::{GitError, GitInspector, JournalRecordKind, LiveRuns};
    use runleash_prune::apply::{
        ApplyFaultPoint, ApplyOptions, FaultAction, apply_plan_with_hooks,
    };
    use runleash_prune::git::CliGitInspector;
    use runleash_prune::scan::{ScanOptions, scan_roots_with_options};
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use runleash_testkit::fs::FakeJournal;

    #[derive(Default)]
    struct NoLiveRuns;
    impl LiveRuns for NoLiveRuns {
        fn working_directories(&self) -> std::io::Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }
    }

    #[cfg(target_os = "linux")]
    let handles = runleash_sys::linux::handles::LinuxHandleProbe;
    #[cfg(target_os = "macos")]
    let handles = runleash_sys::macos::handles::MacOsHandleProbe;

    // 1. Direct `CliGitInspector::remove_worktree` refuses symlinked worktree and
    //    parent-symlinked worktree pointing to an outside clean linked sentinel worktree.
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let outside = base.join("outside-repo");
        fs::create_dir_all(&outside).unwrap();
        let (_origin_b, main_b) = init_repo_with_origin(&outside);
        let sentinel_wt = outside.join("sentinel-wt");
        git_cmd(
            &main_b,
            &[
                "worktree",
                "add",
                "-b",
                "sentinel-branch",
                sentinel_wt.to_str().unwrap(),
                "origin/main",
            ],
        );
        fs::write(sentinel_wt.join("sentinel.txt"), b"outside-sentinel").unwrap();
        git_cmd(&sentinel_wt, &["add", "sentinel.txt"]);
        git_cmd(&sentinel_wt, &["commit", "-m", "add sentinel"]);
        git_cmd(&sentinel_wt, &["push", "origin", "sentinel-branch"]);

        let roots = base.join("roots");
        fs::create_dir_all(&roots).unwrap();
        let swapped_wt = roots.join("wt1");
        symlink(&sentinel_wt, &swapped_wt).unwrap();

        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let err = git.remove_worktree(&swapped_wt).unwrap_err();
        assert!(
            matches!(err, GitError::IdentityCheckFailed(_)),
            "expected IdentityCheckFailed for symlink worktree, got: {err:?}"
        );
        assert!(sentinel_wt.exists());
        assert_eq!(
            fs::read(sentinel_wt.join("sentinel.txt")).unwrap(),
            b"outside-sentinel"
        );

        // Also swap the parent directory with a symlink to `outside` so `roots-link/sentinel-wt`
        // resolves to a different canonical path than passed.
        let parent_link = base.join("roots-link");
        symlink(&outside, &parent_link).unwrap();
        let err2 = git
            .remove_worktree(&parent_link.join("sentinel-wt"))
            .unwrap_err();
        assert!(
            matches!(err2, GitError::IdentityCheckFailed(_)),
            "expected IdentityCheckFailed for symlinked parent, got: {err2:?}"
        );
        assert!(sentinel_wt.exists());
        assert_eq!(
            fs::read(sentinel_wt.join("sentinel.txt")).unwrap(),
            b"outside-sentinel"
        );
    }

    // 2. Full `apply_plan_with_hooks`: swap `roots/wt1` with a symlink to an outside clean
    //    linked sentinel worktree of another repo right after step 6 (`AfterWorktreeRecord`),
    //    immediately before step 7 (`git.remove_worktree`). Must refuse and leave sentinel untouched.
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let roots = base.join("roots");
        let outside = base.join("outside");
        let moved_aside = base.join("moved-aside");
        fs::create_dir_all(&roots).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (_origin_a, main_a) = init_repo_with_origin(&roots);
        let wt1 = roots.join("wt1");
        git_cmd(
            &main_a,
            &[
                "worktree",
                "add",
                "-b",
                "feat-a",
                wt1.to_str().unwrap(),
                "origin/main",
            ],
        );
        git_cmd(&wt1, &["push", "origin", "feat-a"]);

        let (_origin_b, main_b) = init_repo_with_origin(&outside);
        let sentinel_wt = outside.join("sentinel-wt");
        git_cmd(
            &main_b,
            &[
                "worktree",
                "add",
                "-b",
                "sentinel-b",
                sentinel_wt.to_str().unwrap(),
                "origin/main",
            ],
        );
        fs::write(sentinel_wt.join("sentinel.txt"), b"must-not-delete").unwrap();
        git_cmd(&sentinel_wt, &["add", "sentinel.txt"]);
        git_cmd(&sentinel_wt, &["commit", "-m", "commit sentinel"]);
        git_cmd(&sentinel_wt, &["push", "origin", "sentinel-b"]);

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            kinds: vec![ArtifactKind::Worktree],
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&roots),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(find_item(&plan, &wt1).decision, PruneDecision::Remove);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-wt-symlink-swap".to_owned(),
            roots: vec![roots.clone()],
            scan_options: scan_opts,
        };

        let sentinel_for_hook = sentinel_wt.clone();
        let moved_for_hook = moved_aside.clone();
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterWorktreeRecord { worktree_root, .. } = pt {
                fs::rename(worktree_root, &moved_for_hook).unwrap();
                symlink(&sentinel_for_hook, worktree_root).unwrap();
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();

        assert!(out.any_issue);
        let wt_path_str = wt1.to_string_lossy().into_owned();
        let wt_res = out
            .report
            .items
            .iter()
            .find(|i| i.path == wt_path_str)
            .expect("wt1 item in report");
        assert_eq!(wt_res.result, Some(PruneApplyResult::Failed));
        assert!(
            journal
                .records
                .iter()
                .any(|r| r.kind == JournalRecordKind::Failed),
            "journal must close with FAILED after refusing symlink swap"
        );
        assert!(
            sentinel_wt.exists(),
            "outside sentinel worktree must NEVER be deleted!"
        );
        assert_eq!(
            fs::read(sentinel_wt.join("sentinel.txt")).unwrap(),
            b"must-not-delete"
        );
    }
}

#[test]
fn reaper_m10_pinned_root_descriptor_survives_root_symlink_swap_and_refuses_target_eq_root() {
    use runleash_core::reason::PruneApplyResult;
    use runleash_core::traits::LiveRuns;
    use runleash_prune::apply::{
        ApplyFaultPoint, ApplyOptions, FaultAction, TRASH_DIR_PREFIX, apply_plan_with_hooks,
    };
    use runleash_prune::git::CliGitInspector;
    use runleash_prune::scan::{ScanOptions, scan_roots_with_options};
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use runleash_testkit::fs::FakeJournal;

    #[derive(Default)]
    struct NoLiveRuns;
    impl LiveRuns for NoLiveRuns {
        fn working_directories(&self) -> std::io::Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }
    }

    #[cfg(target_os = "linux")]
    let handles = runleash_sys::linux::handles::LinuxHandleProbe;
    #[cfg(target_os = "macos")]
    let handles = runleash_sys::macos::handles::MacOsHandleProbe;

    // 1. CLI `prune --apply` with `target == root` (`/tmp/.../work/.venv`) refuses with
    //    UNSAFE_PATH, exits 1, leaves `.venv` intact, and writes NO sibling trash outside root.
    {
        let env = TestEnv::new().expect("create test env");
        let work = fs::canonicalize(env.root_dir()).unwrap().join("work");
        let venv = work.join(".venv");
        create_venv_layout(&venv, false, false);
        fs::write(venv.join("lib/sentinel.txt"), b"root-eq-intact").unwrap();

        let out = run_prune(
            &env,
            &[
                venv.to_str().unwrap(),
                "--apply",
                "--yes",
                "--older-than",
                "0",
                "--min-size",
                "0",
                "--json",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "target == root must be refused with exit code 1; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report = parse_and_validate_report(&out.stdout);
        let item = find_item(&report, &venv);
        assert_eq!(item.decision, PruneDecision::Keep);
        assert_eq!(item.result, Some(PruneApplyResult::Refused));
        assert!(
            item.reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath),
            "expected UNSAFE_PATH for target == root, got: {:?}",
            item.reasons
        );
        assert!(venv.exists());
        assert_eq!(
            fs::read(venv.join("lib/sentinel.txt")).unwrap(),
            b"root-eq-intact"
        );
        // No sibling `.runleash-trash-*` directory created in `work/`.
        let trash_siblings: Vec<_> = fs::read_dir(&work)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(TRASH_DIR_PREFIX)
            })
            .collect();
        assert!(
            trash_siblings.is_empty(),
            "must not create sibling trash outside requested root: {trash_siblings:?}"
        );
    }

    // 2. Root path swapped with a symlink to `outside` AFTER startup (during multi-dir
    //    workspace apply right after dir 0 rename): pinned root descriptor keeps dir 1
    //    descent inside the original root and leaves `outside` sentinel untouched!
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let roots = base.join("roots");
        let roots_moved = base.join("roots-moved");
        let outside = base.join("outside");

        // Multi-directory pnpm workspace inside `roots`.
        let mono = roots.join("mono");
        fs::create_dir_all(mono.join("node_modules")).unwrap();
        fs::create_dir_all(mono.join("packages/pkg-a/node_modules")).unwrap();
        fs::write(mono.join("package.json"), b"{}\n").unwrap();
        fs::write(
            mono.join("pnpm-workspace.yaml"),
            b"packages:\n  - packages/*\n",
        )
        .unwrap();
        fs::write(mono.join("pnpm-lock.yaml"), b"lockfileVersion: '9.0'\n").unwrap();
        fs::write(
            mono.join("node_modules/.modules.yaml"),
            b"hoistPattern: []\n",
        )
        .unwrap();
        fs::write(mono.join("packages/pkg-a/package.json"), b"{}\n").unwrap();
        fs::write(mono.join("packages/pkg-a/node_modules/a.js"), b"a").unwrap();

        // Matching layout inside `outside` containing sentinel files that must never be touched.
        let out_mono = outside.join("mono");
        fs::create_dir_all(out_mono.join("node_modules")).unwrap();
        fs::create_dir_all(out_mono.join("packages/pkg-a/node_modules")).unwrap();
        fs::write(out_mono.join("node_modules/sentinel.txt"), b"outside-root").unwrap();
        fs::write(
            out_mono.join("packages/pkg-a/node_modules/sentinel.txt"),
            b"outside-pkg",
        )
        .unwrap();

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&roots),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 1);
        assert_eq!(plan.items[0].directories.len(), 2);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-root-swap-multidir".to_owned(),
            roots: vec![roots.clone()],
            scan_options: scan_opts,
        };

        let roots_for_hook = roots.clone();
        let moved_for_hook = roots_moved.clone();
        let outside_for_hook = outside.clone();
        let mut swapped = false;
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterRenameToTrash { dir_index: 0, .. } = pt {
                if !swapped {
                    swapped = true;
                    fs::rename(&roots_for_hook, &moved_for_hook).unwrap();
                    symlink(&outside_for_hook, &roots_for_hook).unwrap();
                }
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();
        assert!(swapped);
        assert!(out.any_issue);
        // Outside sentinel directories must be completely untouched, with no trash created inside `outside`.
        assert_eq!(
            fs::read(out_mono.join("node_modules/sentinel.txt")).unwrap(),
            b"outside-root"
        );
        assert_eq!(
            fs::read(out_mono.join("packages/pkg-a/node_modules/sentinel.txt")).unwrap(),
            b"outside-pkg"
        );
        let outside_trash: Vec<_> = fs::read_dir(out_mono.join("packages/pkg-a"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(TRASH_DIR_PREFIX)
            })
            .collect();
        assert!(
            outside_trash.is_empty(),
            "pinned root descriptor must prevent touching outside dir: {outside_trash:?}"
        );
    }

    // 3. Root path swapped with a symlink to `outside` between item 1 and item 2:
    //    item 2 is refused with UNSAFE_PATH and outside sentinel venv is untouched!
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let roots = base.join("roots2");
        let roots_moved = base.join("roots2-moved");
        let outside = base.join("outside2");

        create_venv_layout(&roots.join("a/.venv"), false, false);
        create_venv_layout(&roots.join("b/.venv"), false, false);
        create_venv_layout(&outside.join("b/.venv"), false, false);
        fs::write(outside.join("b/.venv/lib/sentinel.txt"), b"outside-venv").unwrap();

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&roots),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(plan.totals.remove_count, 2);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-root-swap-item2".to_owned(),
            roots: vec![roots.clone()],
            scan_options: scan_opts,
        };

        let roots_for_hook = roots.clone();
        let moved_for_hook = roots_moved.clone();
        let outside_for_hook = outside.clone();
        let mut swapped = false;
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterDeletingRecord { .. } = pt {
                if !swapped {
                    swapped = true;
                    fs::rename(&roots_for_hook, &moved_for_hook).unwrap();
                    symlink(&outside_for_hook, &roots_for_hook).unwrap();
                }
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();
        assert!(swapped);
        assert!(out.any_issue);
        let b_path_str = roots.join("b/.venv").to_string_lossy().into_owned();
        let item_b = out
            .report
            .items
            .iter()
            .find(|i| i.path == b_path_str)
            .expect("item b in report");
        assert_eq!(item_b.decision, PruneDecision::Keep);
        assert_eq!(item_b.result, Some(PruneApplyResult::Refused));
        assert!(
            item_b
                .reasons
                .iter()
                .any(|r| r.code == PruneReason::UnsafePath)
        );
        assert_eq!(
            fs::read(outside.join("b/.venv/lib/sentinel.txt")).unwrap(),
            b"outside-venv"
        );
    }
}

#[test]
fn reaper_m10_real_dir_root_swap_repaired_worktree_refused() {
    use runleash_core::reason::PruneApplyResult;
    use runleash_core::traits::{GitError, GitInspector, JournalRecordKind, LiveRuns};
    use runleash_prune::apply::{
        ApplyFaultPoint, ApplyOptions, FaultAction, apply_plan_with_hooks,
    };
    use runleash_prune::git::CliGitInspector;
    use runleash_prune::scan::{ScanOptions, scan_roots_with_options};
    use runleash_sys::unix::flock::current_euid;
    use runleash_sys::unix::safe_fs::UnixSafeFs;
    use runleash_testkit::fs::FakeJournal;

    #[derive(Default)]
    struct NoLiveRuns;
    impl LiveRuns for NoLiveRuns {
        fn working_directories(&self) -> std::io::Result<Vec<PathBuf>> {
            Ok(Vec::new())
        }
    }

    #[cfg(target_os = "linux")]
    let handles = runleash_sys::linux::handles::LinuxHandleProbe;
    #[cfg(target_os = "macos")]
    let handles = runleash_sys::macos::handles::MacOsHandleProbe;

    // 1. Direct `CliGitInspector::remove_worktree`: after verifying Repo A's `roots/wt1`,
    //    swap `roots` with a real directory holding a repaired Repo B sentinel worktree at
    //    `roots/wt1`. Must refuse with `IdentityCheckFailed` and leave the sentinel intact.
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let roots = base.join("roots");
        let roots_moved = base.join("roots-moved");
        let outside = base.join("outside");
        fs::create_dir_all(&roots).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (_origin_a, main_a) = init_repo_with_origin(&roots);
        let wt1 = roots.join("wt1");
        git_cmd(
            &main_a,
            &[
                "worktree",
                "add",
                "-b",
                "feat-a",
                wt1.to_str().unwrap(),
                "origin/main",
            ],
        );
        git_cmd(&wt1, &["push", "origin", "feat-a"]);

        let (_origin_b, main_b) = init_repo_with_origin(&outside);
        let sentinel_wt = outside.join("sentinel-wt");
        git_cmd(
            &main_b,
            &[
                "worktree",
                "add",
                "-b",
                "sentinel-b",
                sentinel_wt.to_str().unwrap(),
                "origin/main",
            ],
        );
        fs::write(sentinel_wt.join("sentinel.txt"), b"direct-repo-b-sentinel").unwrap();
        git_cmd(&sentinel_wt, &["add", "sentinel.txt"]);
        git_cmd(&sentinel_wt, &["commit", "-m", "add repo b sentinel"]);
        git_cmd(&sentinel_wt, &["push", "origin", "sentinel-b"]);

        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let verified_a = git.verify_identity(&wt1).unwrap();
        assert!(verified_a.is_linked_worktree);

        // Swap `roots` with a fresh real directory containing Repo B's repaired sentinel worktree.
        fs::rename(&roots, &roots_moved).unwrap();
        fs::create_dir(&roots).unwrap();
        fs::rename(&sentinel_wt, &wt1).unwrap();
        git_cmd(&main_b, &["worktree", "repair", wt1.to_str().unwrap()]);

        let err = git.remove_worktree(&wt1).unwrap_err();
        assert!(
            matches!(err, GitError::IdentityCheckFailed(_)),
            "expected IdentityCheckFailed when worktree identity changed, got: {err:?}"
        );
        assert!(
            wt1.exists(),
            "repaired outside sentinel worktree must remain untouched"
        );
        assert_eq!(
            fs::read(wt1.join("sentinel.txt")).unwrap(),
            b"direct-repo-b-sentinel"
        );
    }

    // 2. Full `apply_plan_with_hooks`: at `AfterWorktreeRecord`, rename `roots` -> `roots-moved`,
    //    create a real directory `roots`, move an outside clean linked sentinel worktree of Repo B
    //    into `roots/wt1`, and run `git -C <repo_b> worktree repair /base/roots/wt1`.
    //    Must fail closed with `PruneApplyResult::Failed` and leave the sentinel worktree intact.
    {
        let env = TestEnv::new().expect("create test env");
        let base = fs::canonicalize(env.root_dir()).unwrap();
        let roots = base.join("roots");
        let roots_moved = base.join("roots-moved");
        let outside = base.join("outside");
        fs::create_dir_all(&roots).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let (_origin_a, main_a) = init_repo_with_origin(&roots);
        let wt1 = roots.join("wt1");
        git_cmd(
            &main_a,
            &[
                "worktree",
                "add",
                "-b",
                "feat-a",
                wt1.to_str().unwrap(),
                "origin/main",
            ],
        );
        git_cmd(&wt1, &["push", "origin", "feat-a"]);

        let (_origin_b, main_b) = init_repo_with_origin(&outside);
        let sentinel_wt = outside.join("sentinel-wt");
        git_cmd(
            &main_b,
            &[
                "worktree",
                "add",
                "-b",
                "sentinel-b",
                sentinel_wt.to_str().unwrap(),
                "origin/main",
            ],
        );
        fs::write(sentinel_wt.join("sentinel.txt"), b"outside-repo-b-sentinel").unwrap();
        git_cmd(&sentinel_wt, &["add", "sentinel.txt"]);
        git_cmd(&sentinel_wt, &["commit", "-m", "commit repo b sentinel"]);
        git_cmd(&sentinel_wt, &["push", "origin", "sentinel-b"]);

        let safe_fs = UnixSafeFs;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            kinds: vec![ArtifactKind::Worktree],
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };
        let plan = scan_roots_with_options(
            &safe_fs,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&roots),
            &scan_opts,
        )
        .unwrap();
        assert_eq!(find_item(&plan, &wt1).decision, PruneDecision::Remove);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "e2e-real-dir-root-swap-wt".to_owned(),
            roots: vec![roots.clone()],
            scan_options: scan_opts,
        };

        let roots_for_hook = roots.clone();
        let moved_for_hook = roots_moved.clone();
        let sentinel_for_hook = sentinel_wt.clone();
        let main_b_for_hook = main_b.clone();
        let mut swapped = false;
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterWorktreeRecord { worktree_root, .. } = pt {
                swapped = true;
                fs::rename(&roots_for_hook, &moved_for_hook).unwrap();
                fs::create_dir(&roots_for_hook).unwrap();
                fs::rename(&sentinel_for_hook, worktree_root).unwrap();
                git_cmd(
                    &main_b_for_hook,
                    &["worktree", "repair", worktree_root.to_str().unwrap()],
                );
            }
            FaultAction::Continue
        };

        let out = apply_plan_with_hooks(
            &safe_fs,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .unwrap();

        assert!(swapped);
        assert!(out.any_issue);
        let wt_path_str = wt1.to_string_lossy().into_owned();
        let wt_res = out
            .report
            .items
            .iter()
            .find(|i| i.path == wt_path_str)
            .expect("wt1 item in report");
        assert_eq!(wt_res.result, Some(PruneApplyResult::Failed));
        assert!(
            journal
                .records
                .iter()
                .any(|r| r.kind == JournalRecordKind::Failed),
            "journal must close with FAILED after refusing real-directory root swap"
        );
        assert!(
            wt1.exists(),
            "outside sentinel worktree moved into swapped real root must NEVER be deleted"
        );
        assert_eq!(
            fs::read(wt1.join("sentinel.txt")).unwrap(),
            b"outside-repo-b-sentinel"
        );
        assert!(
            roots_moved.join("wt1").exists(),
            "original worktree in moved-aside root must also remain untouched"
        );
    }
}
