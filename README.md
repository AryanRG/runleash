<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
  <img alt="runleash: Local resource governor and safe workspace reaper for parallel coding agents" src="assets/hero-light.svg" width="100%">
</picture>

<br>

[![CI](https://github.com/AryanRG/runleash/actions/workflows/ci.yml/badge.svg)](https://github.com/AryanRG/runleash/actions/workflows/ci.yml)
[![Rust 1.85+](https://img.shields.io/badge/Rust-1.85%2B-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Platform: macOS & Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-0F172A?style=flat-square)](#install)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-10B981?style=flat-square)](#license)
[![Zero Telemetry](https://img.shields.io/badge/telemetry-none-38BDF8?style=flat-square)](#limits-and-non-goals)
[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/AryanRG/runleash/blob/main/examples/colab-demo.ipynb)

**[Quickstart](#quickstart) · [Architecture](#architecture) · [Live Walkthrough](#concurrent-runs-in-action) · [Install](#install) · [Agent Hooks](#agent-hook-setup) · [Benchmarks](#measured-performance-and-binary-size) · [Docs](#documentation)**

</div>

---

Coding agents are cheap while they type. They get expensive when four of them launch `cargo test`, `pytest`, and `npm test` at the same time on one laptop.

**`runleash`** gives heavy commands a shared FIFO slot queue, a sampled process-tree memory cap, a wall-clock timeout, guardian process-tree reaping, and atomic run receipts. It checks whether unused build artifacts such as `.venv`, `node_modules`, and `target/` can be regenerated. For linked Git worktrees, it also checks for unsaved changes and verifies that a local remote-tracking ref contains `HEAD`.

One static Rust binary. macOS and Linux. No daemon, no account, no telemetry.

## Quickstart

```sh
runleash run -- cargo test       # waits for a slot, then runs under memory & time caps
runleash check --for run         # GO or HOLD for another heavy run
runleash status                  # live slots, queued waiters, memory, swap, and disk
# Preview build artifacts and opt in to linked worktree checks (dry run)
runleash prune ~/code --kind venv,node-modules,cargo-target,cache,worktree
```

| Capability | What `runleash` enforces |
| --- | --- |
| **Shared FIFO Queue** | Kernel-released `flock` slot locks serialize heavy builds across shells and agents with zero background daemon. |
| **Tree Limits & Reaping** | Runs workloads in an isolated session (`setsid`) with a private `TMPDIR`, adaptive memory sampling, timeout, disk floor, and guardian reaping. |
| **Agent Hooks** | `runleash hook pre-tool-use` steers unwrapped heavy commands from Claude Code and Codex into `runleash run`. It always exits `0` and never emits `allow`. |
| **Verified Prune (`P1` to `P5`)** | Descriptor-based `SafeFs` deletion, hardened Git worktree checks with rescue refs, and a 7-edge dependency graph before removing a single byte. |

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img alt="runleash execution, guardian reaping, and workspace pruning architecture" src="assets/architecture-light.svg" width="100%">
</picture>

## Concurrent runs in action

Three coding agents start test suites on a machine with two slots. This abbreviated illustration shows one possible ordering. `status` shows the first eight characters of each 26-character Crockford Base32 run ID.

```text
# Terminal 1 (agent A, acquires slot 0)
$ runleash run --label "cargo test" --memory 4GiB -- cargo test
...
runleash: stopped: MEMORY_CAP. The process tree reached 4301MiB (cap 4GiB) after 14s.
runleash: this is a resource limit, not a test failure. Lower the worker count or run fewer tests, then retry.
runleash: receipt: /home/dev/.local/state/runleash/runs/01JFW3N0R2C6Y4X7P9Q3K5T8AZ/receipt.json
# exits 121 after reaping the tracked process tree and private TMPDIR

# Terminal 2 (agent B, acquires slot 1)
$ runleash run -- pytest
================ 184 passed in 21.4s ================

# Terminal 3 (agent C, queued while slots 0 and 1 are busy)
$ runleash run --label "npm test" -- npm test
runleash: waiting for a slot (2 of 2 busy, position 1). Do not cancel or retry.
# acquires slot 0 as soon as agent A is reaped and finishes cleanly

# Snapshot before agent A hits the memory cap
$ runleash status
System   pressure normal   swap 512 MiB   disk 48 GiB free   agents 3/8

ACTIVE (2 of 2 slots)
  slot 0  01JFW3N0  cargo test        12s of 30m      2.8 GiB of 4.0 GiB  /home/dev/code/api
  slot 1  01JFW3N2  pytest            10s of 30m      1.4 GiB of 4.0 GiB  /home/dev/code/ml

WAITING (1)
  1       01JFW3N4  npm test          8s              /home/dev/code/web

RECENT
  (none)
```

## Measured performance and binary size

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/benchmarks-light.svg">
  <img alt="runleash v0.1 measured performance versus release budgets on Linux x86_64 VM" src="assets/benchmarks-light.svg" width="100%">
</picture>

Section 2.4 of [docs/design.md](docs/design.md) sets the release budgets for v0.1. The measurements here come from a **Linux x86_64 VM** (Ubuntu 24.04, kernel `6.18.65`, release build without `test-hooks`). The GitHub release notes will include macOS binary sizes and smoke test results.

| Metric | v0.1 budget | Measured (Linux x86_64 VM) | Headroom |
| --- | --- | --- | --- |
| Stripped release binary size | `< 6 MB` | `4.78 MB` (`4,782,600` bytes; `5.64 MB` unstripped) | `-20.3%` |
| `runleash run -- true` median overhead (`tmpfs`) | `<= 100 ms` | `45.46 ms` | `-54.5%` |
| `runleash run -- true` median overhead (`overlayfs`) | `<= 100 ms` | `70.45 ms` | `-29.6%` |
| 20-process tree sampling CPU at 500 ms | `< 2%` of 1 core | `1.58%` of 1 core | `-21.0%` |

## Install

### Install from Git (Rust 1.85+)

Install directly from the repository while v0.1.0 is in development. This is also the recommended method on macOS because the planned binaries will lack Apple notarization.

```sh
cargo install --git https://github.com/AryanRG/runleash.git --locked runleash
```

### Planned prebuilt binaries (GitHub Releases)

The v0.1.0 [GitHub release](https://github.com/AryanRG/runleash/releases) will include `SHA256SUMS` and archives for four targets.

- `aarch64-apple-darwin` (Apple Silicon macOS 13+)
- `x86_64-apple-darwin` (Intel macOS 13+)
- `x86_64-unknown-linux-musl` (static Linux x86_64)
- `aarch64-unknown-linux-musl` (static Linux arm64)

After publication, run these commands in an empty directory on Linux x86_64.

```sh
set -e
VERSION="0.1.0"
TARGET="x86_64-unknown-linux-musl"
ARCHIVE="runleash-v${VERSION}-${TARGET}.tar.gz"
URL="https://github.com/AryanRG/runleash/releases/download/v${VERSION}"
curl -fsSLO "$URL/$ARCHIVE"
curl -fsSLO "$URL/SHA256SUMS"
awk -v file="$ARCHIVE" '$2 == file' SHA256SUMS | sha256sum -c -
tar -xzf "$ARCHIVE" runleash
mkdir -p ~/.local/bin
install -m 0755 runleash ~/.local/bin/runleash
```

## Configuration

`runleash` derives safe defaults from your machine's memory (or Linux cgroup v2 limit). To override them, create `~/.config/runleash/runleash.toml`:

```toml
version = 1

[slots]
count = 2

[run]
memory = "4GiB"
timeout = "30m"
disk_floor = "10GiB"

[prune]
older_than = "7d"
consumer_roots = ["~/code"]
```

Inspect effective settings and provenance with `runleash config show` and `runleash config validate`.

## Agent hook setup

`runleash hook pre-tool-use` steers unwrapped heavy commands (such as `cargo test`, `pytest`, or `npm test`) into `runleash run` for Claude Code and Codex. It always exits `0`, fails open on errors, and never emits `allow`. The separate `hook print-config` command can return an error.

```sh
runleash hook print-config --agent claude
runleash hook print-config --agent codex
```

Paste the snippet into `~/.claude/settings.json` (Claude Code) or `~/.codex/hooks.json` (Codex). See [docs/agents.md](docs/agents.md) for `steer` vs `observe` modes and Seatbelt/Landlock writable-path setup.

## Limits and non-goals

- **Sampled memory enforcement:** the memory cap is checked on a sampling interval, so a fast allocator can briefly exceed the cap between samples.
- **Not a sandbox:** `runleash` governs cooperative workloads and does not contain hostile code.
- **Opt-in execution:** only commands started through `runleash` (or steered by `runleash hook`) are governed.
- **macOS detached escapees:** on macOS, a child process that completely detaches itself (new session, closed inherited pipes, scrubbed environment) within one sampling interval can escape cleanup (see [docs/limitations.md](docs/limitations.md)).

## Related tools

`runleash` builds on ideas from earlier tools in this space, including `heavy-gate` and `agent-throttle`, combining slot-based heavy-command queueing with process-tree memory caps, guardian reaping, agent hooks, and safe workspace pruning in one binary.

## Documentation

| Guide | Covers |
| --- | --- |
| [docs/configuration.md](docs/configuration.md) | Configuration reference, precedence, `[policy]` ceilings, and state layout |
| [docs/agents.md](docs/agents.md) | Claude Code and Codex `PreToolUse` hooks, `steer` vs `observe`, and sandbox allowlists |
| [docs/prune-safety.md](docs/prune-safety.md) | Invariants `P1` to `P5`, artifact signatures, 7-edge dependency graph, Git checks, and rescue refs |
| [docs/limitations.md](docs/limitations.md) | Architectural limits, build-tool daemon caveats, and detailed VM measurements |
| [docs/design.md](docs/design.md) | Complete v0.1 architecture and design specification |
| Project docs | [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) |

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
