# Known Limitations and Measured Performance

`runleash` v0.1 is designed to be honest about what it can and cannot guarantee. This document records the architectural limits of v0.1, common build-tool caveats, and measured release-criteria numbers.

## Fundamental scope and guarantees

1. **Sampling-based memory cap (not a hard kernel limit)**: `runleash run --memory` samples the process tree periodically (100 ms during the first second and when above 70% of the cap or growing rapidly; 500 ms steady-state by default). A process can briefly allocate past the cap between samples before being stopped. On macOS, `ri_lifetime_max_phys_footprint` catches single-process spikes between samples; on Linux, `smaps_rollup` provides point-in-time `Pss_Anon + Pss_Shmem + SwapPss` (no same-unit lifetime peak exists in `/proc`). Hard kernel enforcement via delegated Linux cgroup v2 is planned for v0.2; v0.1 only **reads** cgroup v2 limits for `check` and machine defaults. cgroup v1 memory limits are not read (reported as `cgroup_v1_unsupported` in `degraded`).
2. **Not a security sandbox**: `runleash` guards against accidental resource exhaustion and runaway parallel agents, not hostile code. An agent running under your user account can edit `~/.config/runleash/runleash.toml`, pass custom environment variables (including `RUNLEASH_RUN_ID`), or spawn commands directly without `runleash`. Use an OS sandbox (macOS Seatbelt, Linux Landlock, containers, or VMs) when running untrusted code.
3. **Only governed commands are managed**: `runleash` never kills unrelated processes on the machine (invariant R3). Commands started outside `runleash run` do not consume slots and are not subject to memory or time caps. The agent `PreToolUse` hook is a guardrail with incomplete coverage, not an enforcement boundary.
4. **Interactive terminal programs are out of scope**: the workload runs in its own session (`setsid`) so process groups can be isolated and reaped reliably. When stdin is a TTY, `runleash run` connects the workload's stdin to `/dev/null` because a child in another session cannot read the caller's controlling terminal.
5. **Platforms**: macOS 13+ (`arm64`, `x86_64`) and Linux 5.4+ (`x86_64`, `aarch64`). Windows is not planned; WSL2 uses the Linux build.

## Process tracking and macOS caveats

- **Apple binaries withhold environment variables (`KERN_PROCARGS2`)**: on macOS, `sysctl(KERN_PROCARGS2)` returns arguments with an empty environment for Apple-shipped binaries (`/bin/sh`, `/bin/bash`, `/bin/sleep`, `/usr/bin/git`, `/usr/bin/python3`, `make`, `clang`, `swift`, `xcodebuild`) and hardened-runtime binaries. `runleash` never relies on `RUNLEASH_RUN_ID` alone on macOS; instead, the guardian and stale-run cleaners confirm the session using stored process identities and output pipe handles (`PROC_PIDFDPIPEINFO`).
- **Rapid double-fork + `setsid` gap on macOS**: if a workload process on macOS double-forks **and** calls `setsid()` between two memory samples, and its environment is unreadable (Apple binary or cleared environment), `runleash` cannot recognize it as belonging to the run and it can escape cleanup. On Linux, `PR_SET_CHILD_SUBREAPER` adopts orphaned descendants to the supervisor while the supervisor lives, closing this gap during normal runs.
- **Both supervisor and guardian killed simultaneously**: if both processes are killed, the leader and all previously recorded processes have already exited, and remaining descendants have both unreadable environments and redirected stdout/stderr (no longer holding the run's output pipes), the cleaner cannot prove the session belongs to the run. Rather than risking signalling an unrelated process (invariant R3), it refuses to signal the session, records the members as `unverified` survivors, and emits the `SESSION_UNCONFIRMED` warning.
- **PID reuse microsecond window on macOS**: while the supervisor is alive, the leader's zombie reserves its PID (`waitid(..., WEXITED | WNOWAIT)`). For processes that have escaped the leader's process group on macOS, there is no public `pidfd_send_signal` equivalent, leaving a microsecond window between identity verification and `kill`.
- **Privilege escalation (`sudo`) inside a workload**: a child running as another user cannot be sampled or signalled by an unprivileged supervisor; `runleash` reports `MEMORY_PROBE` or `REAP_INCOMPLETE` instead of hiding the failure.

## Daemonized build tools and external services

If a governed command delegates work to an already-running background daemon (container engines, build daemons, or system services), that daemon is not a descendant of the workload. Its memory is **not** counted toward `--memory`, and it is **not** reaped when the run ends.

Note that a daemon **started by** the governed run itself is tracked and stopped during post-exit lingering cleanup (which is intentional). To ensure accurate memory caps and clean reaping for tools that normally reuse a persistent daemon, disable daemon mode when running under `runleash`:

| Tool | Recommended invocation under `runleash run` |
| --- | --- |
| Gradle | `./gradlew --no-daemon test` (or `org.gradle.daemon=false`) |
| Bazel | `bazel --batch test //...` (or use a dedicated `--output_user_root` and stop the server) |
| Docker / Podman | Container engines run builds in a separate daemon/VM; enforce container limits directly with `docker run --memory=...` in addition to queuing with `runleash`. |
| `sccache` / `ccache` | `sccache` uses a persistent server process; disable or unset `RUSTC_WRAPPER` if you want all compiler memory accounted strictly inside the run. |
| Kotlin / TypeScript watch servers | Run one-shot builds (`tsc --noEmit`, `vite build`) rather than persistent watch daemons. |

## Open-handle inspection limits (`runleash prune`)

- **Other users' processes**: `runleash prune` inspects processes without elevated privileges, so open handles held by other users (including `root`) cannot be seen. Dry runs always print this limitation.
- **Protected same-user processes**: some processes owned by the current user (password agents on Linux, SIP/hardened apps on macOS) reject descriptor inspection. To avoid making `prune` unusable while staying safe, an unreadable process causes a refusal only if its executable or truncated process name matches a configured agent or a known interpreter, shell, compiler, build tool, test runner, or editor; all other unreadable processes are reported as warnings.
- **Idle tools without handles**: a tool or editor that holds neither an open descriptor, memory mapping, nor working directory inside a project cannot be detected by handle scans. The `--older-than` age threshold (default `7d`) is the defense for this case.

## Filesystem, Git, and `prune` caveats

- **Git version requirements**: `runleash prune` requires **Git 2.36+** (for `git worktree list --porcelain -z`). Partial clones (`extensions.partialclone` or `remote.*.promisor`) additionally require **Git 2.45+** so `GIT_NO_LAZY_FETCH=1` prevents lazy network fetches. Repositories using the **Git 2.45+ reftable** backend are supported for ref and reflog inspection because `prune` queries refs and reflogs through hardened Git CLI plumbing (`git rev-parse`, `git for-each-ref`, `git log -g`, `git update-ref`) rather than parsing loose `.git/refs/` files directly, while still validating `.git`, `worktrees/<name>/gitdir`, and `commondir` layout via `SafeFs`.
- **Offline push detection**: `prune --kind worktree` judges whether `HEAD` is pushed solely from local remote-tracking refs and never touches the network. A squash-merged branch whose remote branch was deleted is therefore refused with `UNPUSHED_COMMITS`; remove it manually with `git worktree remove <path>` once confirmed.
- **Nested files inside `target/`**: `cargo-target` validates top-level entries inside Cargo's target directory. Files manually saved deep inside `target/release` or `target/debug` cannot be distinguished from compiler artifacts.
- **Global Git filters**: repository-local `filter.*.clean` and `filter.*.process` definitions that do not match the user's global config are refused (`CHECK_FAILED`), but filters defined identically in the user's own global Git config (such as Git LFS) may still run during `git status`.
- **`git worktree remove` window**: see [docs/prune-safety.md](prune-safety.md#documented-edge-cases) for the step 3 artifact-removal ordering and the short window between step 5 verification and step 7 `git worktree remove`.
- **Consumer graph scope**: external dependencies are only detected within the requested roots, worktrees of repositories found there, and `[prune] consumer_roots`. Consumers elsewhere on disk are invisible.
- **Config and state paths**: `XDG_CONFIG_HOME` and `XDG_STATE_HOME` are intentionally not honored so agent wrappers that override XDG or `HOME` variables cannot split one user's machine into separate slot queues.
- **macOS notarization**: v0.1 release binaries are not Apple-notarized; Homebrew and `cargo install` are the recommended installation methods on macOS.

## Section 2.4 measured performance and binary size

The release criteria in section 2.4 of [docs/design.md](design.md) set three quantitative budgets:

- Stripped release binary size under **6 MB** (built without `test-hooks`).
- Median wall-clock overhead of `runleash run -- true` at most **100 ms** on an idle machine.
- Sampling CPU overhead on a 20-process tree at the default **500 ms** interval under **2%** of one core.

### Linux x86_64 VM measurements

Measured in a Linux x86_64 virtual machine (Ubuntu 24.04, Linux kernel `6.18.65`, release build `cargo build --release --locked -p runleash` without `test-hooks`):

| Metric | Criterion (section 2.4) | Measured (Linux x86_64 VM) | Status |
| --- | --- | --- | --- |
| Release binary size (unstripped) | Informational | `5,639,920` bytes (`5.38 MiB` / `5.64 MB`) | Pass |
| Release binary size (stripped via `strip`) | `< 6 MB` | `4,782,600` bytes (`4.56 MiB` / `4.78 MB`) | Pass |
| `runleash run -- true` median overhead (15 runs vs plain `/bin/true`) | `<= 100 ms` | **`70.45 ms`** (`72.95 ms` vs `2.50 ms`; min `67.24 ms`, max `77.47 ms` on overlayfs; `45.46 ms` median on `tmpfs`) | Pass |
| 20-process tree sampling CPU at 500 ms interval (`1 /bin/sh` + `19 /bin/sleep`, `linux-pss-anon-shmem-swap`, 32 samples) | `< 2%` of 1 core | **`1.58%`** of 1 core (`150.0 ms` supervisor CPU over `9.50 s` steady-state window) | Pass |

Note: the numbers above are **Linux x86_64 VM measurements** only. macOS (`aarch64-apple-darwin` and `x86_64-apple-darwin`) binary sizes and runtime overheads are measured on macOS CI/release runners and recorded in the release notes.
