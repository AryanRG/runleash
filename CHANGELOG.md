# Changelog

All notable changes to `runleash` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- A crates.io quickstart and a CI example showing how a failing MCP policy test reaches the caller.

## [0.1.0] - 2026-12-26

Initial v0.1.0 release of `runleash`, a single-binary CLI for macOS (13+) and Linux (5.4+) that governs heavy commands from parallel coding agents and safely removes leftover build artifacts.

### Added

- **`runleash run`**:
  - Cross-process FIFO slot queue using `flock` locks in `<state>/slots/` with `--queue-timeout`. A nested run reuses the enclosing slot and outer limits, ignores nested limit flags, and rejects nested `--json`.
  - Physical memory cap enforcement (`ri_phys_footprint` and `ri_lifetime_max_phys_footprint` on macOS; `smaps_rollup` `Pss_Anon + Pss_Shmem + SwapPss` on Linux) with adaptive sampling.
  - Wall-clock timeout (`--timeout`), disk-space floor (`--disk-floor`), output log cap (`--log-cap` with `truncate` or `kill`), thread-count environment caps (`--threads`), and private short-path `TMPDIR` lifecycle cleanup.
  - Isolated process session (`setsid`), identity-verified (PID and start time) graceful-to-hard reap sequence (`SIGINT` -> `SIGTERM` + `SIGCONT` -> `SIGKILL`), guardian-backed orphan cleanup when the supervisor dies unexpectedly, and stale leftover recovery.
  - Structured JSON run receipts (`runleash.run/v1`), disk-full receipt fallback, and automatic receipt/log retention.
- **`runleash check`**:
  - Machine-readable `GO` or `HOLD` capacity gate (`--for agent` or `--for run`, human and `--json` `runleash.check/v1`) combining OS memory pressure, swap usage, Linux cgroup v2 limits, free disk space, active agents, and active slots, with explicit `degraded` sensor reporting.
- **`runleash status`**:
  - Live view of active slots, queued waiters, orphaned runs, recent receipts, and system pressure (`runleash.status/v1`), with terminal-control escaping on untrusted fields.
- **`runleash config`**:
  - `show`, `path`, and `validate` subcommands supporting layered defaults, global `~/.config/runleash/runleash.toml`, restricted project `runleash.toml`, `RUNLEASH_*` environment variables, CLI flags, and `[policy]` ceilings.
- **`runleash prune`**:
  - Dry-run-by-default safe workspace reaper (`runleash.prune/v1`) for Python virtual environments (`venv`), workspace-grouped `node_modules`, Cargo targets (`cargo-target`), named test/lint caches (`cache`), and clean, pushed Git linked worktrees (`worktree`).
  - `--apply` mode with exclusive `prune.lock`, descriptor-based `SafeFs` operations (`openat` + `O_NOFOLLOW`, mount-boundary and same-device Linux bind-mount checks, component + `FileId` path matching), atomic rename staging, crash-recovery journal, 7-edge external dependency graph, open-handle inspection, hardened Git invocation, and pre-removal rescue refs for per-worktree reflogs and refs.
- **`runleash hook`**:
  - Fail-open `pre-tool-use` integration for Claude Code and Codex in `steer`, `observe`, and `off` modes, plus `print-config` with stable binary path resolution and sandbox writable-directory reporting.
- **Invariants and security audits**:
  - Enforces binding invariants R1 to R7 (governor), P1 to P5 (prune), and H1 to H2 (hook) with unit, property, contract, end-to-end, and privileged Linux mount tests.
  - Completed both mandatory independent security audits specified in `docs/design.md` section 7.6: signal-path audit prior to Milestone 7 merge and deletion-path audit prior to Milestone 10 merge.
- **Release and compliance infrastructure**:
  - Prebuilt release workflow for `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-musl`, and `aarch64-unknown-linux-musl` with `SHA256SUMS` and build provenance attestations.
  - Crates.io publishing workflow in dependency order (`runleash-core`, `runleash-sys`, `runleash-governor`, `runleash-prune`, `runleash-hook`, `runleash`).
  - `deny.toml` and scheduled `cargo-deny` audit workflow.
  - User documentation (`docs/configuration.md`, `docs/agents.md`, `docs/prune-safety.md`, `docs/limitations.md`), curated presets and Colab playground (`examples/`), and measured Linux x86_64 VM binary size (`4.78 MB` stripped) and runtime overhead budgets.
