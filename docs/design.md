# runleash: architecture and design specification, v0.1

| | |
| --- | --- |
| Status | Ready for implementation |
| Target release | v0.1.0 |
| Repository | `AryanRG/runleash` |
| Platforms | macOS 13+ (arm64, x86_64), Linux 5.4+ (x86_64, aarch64) |
| Language | Rust, edition 2024, MSRV 1.85 |
| License | MIT OR Apache-2.0 |

In this document, "must" marks a requirement that needs a test. "Should" marks a strong default that an implementer can change with a written reason. "Workload" means the command that `runleash run` starts, plus every process descended from it. "Supervisor" means the `runleash run` process itself.

## Contents

1. [Executive summary and positioning](#1-executive-summary-and-positioning)
2. [Scope discipline](#2-scope-discipline)
3. [CLI and configuration](#3-cli-and-configuration)
4. [Cross-platform system architecture](#4-cross-platform-system-architecture)
5. [Core invariants and edge cases](#5-core-invariants-and-edge-cases)
6. [Repository and crate layout](#6-repository-and-crate-layout)
7. [Verification, CI and cloud-agent workflow](#7-verification-ci-and-cloud-agent-workflow)
8. [Open tradeoffs](#8-open-tradeoffs)
9. [References](#9-references)

---

## 1. Executive summary and positioning

### 1.1 Problem

Coding agents are light while they read and edit. They become heavy when they validate their work. Several agents that finish at about the same time each start a full test suite or build, and each test runner sizes its worker pool as if it owned the machine. On a 16 to 32 GB laptop the result is swap exhaustion on macOS, or an OOM kill or a long freeze on Linux.

The second problem is slower. Each agent task tends to get its own worktree, and each worktree gets its own `.venv`, `node_modules` or `target/`. The tasks end and the directories stay. Deleting them by hand is risky, because an agent may still be using one, and a worktree may hold work that was never pushed.

`runleash` is one binary that handles both:

- **Govern:** heavy commands wait for a machine-wide slot, then run under memory, time, disk and log limits. The whole process tree is cleaned up at the end.
- **Reap:** regenerable directories and finished worktrees are found, checked and removed, with a dry run by default.

### 1.2 Why existing tools do not cover it

| Tool | What it does well | What is missing here |
| --- | --- | --- |
| `ulimit` | Per-process limits, always available | Limits apply per process, not per tree. `RLIMIT_AS` limits address space, which runtimes such as Node, Go and the JVM reserve far beyond what they use. There is no queue. |
| `systemd-run --user --scope` | Real cgroup limits on Linux | No macOS support. No cross-agent queue, agent-readable receipt or workspace cleanup. |
| `npkill` | Fast interactive removal of `node_modules` | One ecosystem and human-driven. It does not decide whether a worktree holds unpushed work. |
| `cargo-sweep` | Removes old Cargo artifacts | Cargo only. No process governance. |
| Agent-specific queues, such as `heavy-gate` and `agent-throttle` | Machine-wide slots, heavy-command detection and agent hooks | Closest in purpose. See below. |

`heavy-gate` and `agent-throttle` are Python projects that already offer a machine-wide queue and a Claude Code hook. `heavy-gate` also has a guard daemon that kills the largest test process when memory is low, and `agent-throttle` has a cleanup command. The README must credit them and must not claim that `runleash` is the first tool in this area. Its distinct combination is:

1. A memory cap **for each run**, measured across the whole process tree, using physical footprint rather than resident size.
2. A **guardian** process that cleans up the workload even when the agent harness kills the supervisor with `SIGKILL`.
3. A **receipt** for every run that states why it ended, so an agent does not mistake a memory kill for a test failure.
4. A workspace reaper that refuses by default and explains each refusal.
5. One static binary, with no interpreter and no background service.

Comparisons with other projects must be checked again on release day, because these projects are young and change quickly.

### 1.3 README pitch

The top of the README should read as follows.

> # runleash
>
> **Run many coding agents on one laptop without freezing it.**
>
> ```sh
> runleash run -- cargo test       # waits for a slot, then runs under limits
> runleash check                   # GO or HOLD: is there room for more work?
> runleash prune ~/code            # what could be deleted safely (dry run)
> ```
>
> Agents are cheap while they type. They get expensive when four of them run the test suite at once. `runleash` gives heavy commands a shared queue, a memory cap, a timeout and guaranteed cleanup. It also finds the `.venv`, `node_modules`, `target/` and worktrees that finished tasks left behind, and deletes only what it can show is regenerable, unused and pushed.
>
> One binary. macOS and Linux. No daemon, no account, no telemetry.

The README then shows a terminal recording of three concurrent runs with one stopped at its memory cap, the install command, a 10-line config, the hook setup, and a "Limits of this tool" section. That last section must say:

- The memory cap is enforced by sampling. A process can exceed it briefly between samples.
- `runleash` is not a sandbox and does not contain hostile code.
- Only commands started through `runleash` are governed.
- On macOS, a process that detaches itself completely within one sampling interval can escape cleanup (section 5.2).

### 1.4 Design principles

1. **Never signal a process that runleash did not start.** There is no system-wide killer.
2. **Refuse when unsure about deletion.** An unreadable marker, an unknown file or a failed Git command means the item is kept.
3. **Do not break the agent when unsure about hooks.** A hook error lets the original command continue through the normal permission flow.
4. **Say why.** Every kill, wait and refusal has a stable machine-readable reason code.
5. **Do not hide degraded readings.** If a sensor is unavailable, the output says so.

---

## 2. Scope discipline

### 2.1 In v0.1

| Area | Included |
| --- | --- |
| `run` | Slot queue, private temp directory, thread caps, new session, tree memory cap, disk floor, timeout, log cap, graceful-to-hard reap, guardian, receipt |
| `check` | GO or HOLD for an agent launch or a heavy run, human and JSON output |
| `prune` | Python environments, `node_modules`, Cargo targets, named test caches, clean and pushed linked worktrees |
| `status` | Active runs, waiters, recent receipts, pressure |
| `hook` | Claude Code and Codex `PreToolUse` in `observe` and `steer` modes, plus a command that prints the config snippet |
| Config | Global file, project file, environment, flags |
| Release | Four prebuilt binaries, checksums, crates.io, Homebrew tap |

### 2.2 Not in v0.1

| Feature | Planned | Reason |
| --- | --- | --- |
| Hook command rewriting | v0.2 | It interacts with each agent's permission rules (section 3.8.5) |
| cgroup v2 enforcement on Linux | v0.2 | It needs delegated cgroups, which vary by distribution. The trait boundary is ready for it. v0.1 only **reads** cgroup v2 limits, for `check` and for default sizes (section 4.4). |
| Weighted slots or a shared memory budget | v0.2 | Equal slots are predictable and simple to explain |
| Runner-specific argument caps, for example for `node --test` or Jest | v0.2 | Every runner version differs. v0.1 uses environment variables only. |
| Stopping the newest run when system pressure is critical | v0.2 | It needs field data to choose safe thresholds |
| More prune kinds (CMake, Gradle, Maven, Go, `.next`, package manager stores) | v0.2+ | Each needs its own signature and dependency rules. CMake is left out on purpose: it writes its cache into whatever directory it is run from, so its marker does not prove that the other files there are generated. |
| Editing agent settings files | v0.2 | v0.1 prints a snippet for the user to paste |
| Live TUI, MCP server, desktop notifications | Later | Useful, not needed for the core promise |
| Windows | Not planned | It needs a separate design with job objects. WSL2 uses the Linux build. |
| Containers, remote runners, network limits, CPU quotas, a daemon | Not planned | Different products |

### 2.3 Scope rule

A feature enters v0.1 only if removing it would make `run` unsafe, `prune` unsafe, or the hook unusable. Everything else becomes a `v0.2` issue.

### 2.4 Release criteria

- Every required test in section 7 passes on Linux and macOS.
- No known case leaves a workload process alive after `run` returns, except those listed in section 5.2.
- No known case makes `prune` delete a tracked file, a dirty worktree or a path outside the requested roots, apart from the gaps stated in sections 3.5.8 and 5.7.
- `runleash run -- true` adds at most 100 ms at the median on an idle machine. Sampling a tree of 20 processes uses under 2 percent of one core at the default interval. Both are measured on CI runners and recorded in the release notes.
- Each stripped binary is under 6 MB.

---

## 3. CLI and configuration

### 3.1 Command overview

```text
runleash run    [OPTIONS] -- COMMAND [ARGS...]
runleash run    [OPTIONS] --shell -- 'SHELL STRING'
runleash check  [--for agent|run] [--json]
runleash prune  [PATH...] [--apply] [OPTIONS]
runleash status [--json] [--recent N]
runleash hook   pre-tool-use --agent claude|codex
runleash hook   print-config --agent claude|codex
runleash config show|path|validate [--json]
```

Global flags are `--config PATH`, `--no-global-config`, `--no-project-config`, `--color auto|always|never`, `-q/--quiet`, `-v/--verbose`, `--version` and `--help`.

Conventions:

- Diagnostics from `runleash` go to stderr, prefixed with `runleash:`.
- JSON documents carry a `schema` field such as `runleash.run/v1`. Adding a field is compatible. Removing or changing one needs a new version number.
- Sizes accept `512MiB`, `4GiB` or `4G`. All units are binary. JSON always uses integer bytes.
- Durations accept `90s`, `30m` or `2h`. JSON always uses integer milliseconds.
- Timestamps are UTC in RFC 3339 format.
- Paths that are not valid UTF-8 are shown lossily in human output. In JSON, the lossy path is accompanied by a `path_b64` field that holds the exact bytes.

### 3.2 Exit codes

#### `runleash run`

| Code | Meaning | Retry advice |
| --- | --- | --- |
| Workload's code | The workload finished without hitting a limit | As usual for that command |
| `128 + N` | The workload's leader died from signal N, or `runleash` was cancelled by signal N | Check the receipt |
| `2` | Invalid flags or config. Nothing was started. | Fix the call |
| `75` | Not started: the queue timed out, or capacity stayed at HOLD | Retry later |
| `121` | Memory cap exceeded | Reduce workers or raise the cap |
| `122` | Disk floor reached, before or during the run | Free disk space |
| `123` | Log cap reached with `on_log_cap = "kill"` | Reduce output |
| `124` | Timeout | Split the work or raise the timeout |
| `125` | `runleash` internal failure, a failed memory probe, or an incomplete reap after an otherwise normal run | Inspect the receipt |
| `126` | Command found but not executable | Fix the command |
| `127` | Command not found | Fix the command |

A workload can return any of these numbers itself. The receipt's `outcome` field is authoritative, and stderr carries a final `runleash:` line whenever `runleash` caused the exit.

#### Other commands

| Command | 0 | 1 | 2 | 125 |
| --- | --- | --- | --- | --- |
| `check` | GO | HOLD | Usage or config error | Internal failure |
| `prune` | Dry run finished, or every selected item was removed | At least one selected item changed, was refused or failed during `--apply` | Usage or config error | Internal failure |
| `status` | Report printed | Not used | Usage or config error | State directory unreadable |
| `config`, `hook print-config` | Output printed, or config valid | Not used | Usage error, or config invalid | Internal failure |
| `hook pre-tool-use` | Always, including on errors | Never | **Never** | Never |

The hook must never exit with 2. Both supported agents treat 2 as "block this tool call", and 2 is also the default usage-error code of the argument parser. A typo in a hook command would otherwise block every shell call. `main` must therefore recognize a hook call from the raw arguments **before** it calls the argument parser, and every failure on that path must become exit 0 with a message on stderr. Section 3.8.6 defines this entry point.

### 3.3 `runleash run`

#### 3.3.1 Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--memory SIZE` | From config | Physical memory cap for the whole tree |
| `--timeout DURATION` | `30m` | Wall time after the workload starts. `0` disables it. |
| `--queue-timeout DURATION` | `30m` | Maximum wait for a slot and for capacity. `0` means try once. |
| `--disk-floor SIZE` | `10GiB` | Minimum free space on the watched volumes |
| `--log-cap SIZE` | `64MiB` | Maximum log file size |
| `--on-log-cap truncate\|kill` | `truncate` | What to do at the log cap |
| `--threads N\|auto\|off` | `auto` | Runtime thread caps |
| `--cwd PATH` | Current directory | Workload directory |
| `--output stream\|log\|both` | `both` | Where workload output goes |
| `--receipt PATH` | None | Also write the receipt here. The path must not exist. |
| `--label TEXT` | Program name | Name shown in `status` |
| `--shell[=PATH]` | Off | Run one string through a shell with `-c`. The default shell is `bash` if present, otherwise `sh`. |
| `--env KEY=VALUE` | None | Repeatable workload environment override |
| `--keep-tmp` | Off | Keep the private temp directory for debugging and print its path |
| `--json` | Off | Print only the final receipt on stdout. Implies `--output log`. |

#### 3.3.2 Lifecycle

1. Parse flags, load config, and resolve the command and directory. Failures exit here without queueing.
2. If this process is inside a live `runleash` run, use nested mode (section 5.6).
3. Install signal handlers.
4. Join the queue. At its head, clean up leftovers of dead runs (section 5.3), then wait for a slot and for capacity.
5. Create the run record, the temp directory, the log, the output pipes and the receipt reserve. Record the identity of the temp directory and of the pipes in `run.json`.
6. Start the guardian, then the workload, in new sessions. Wait for the result of `exec` (section 4.6).
7. Relay output and sample limits until the leader exits, a limit trips or a cancel signal arrives.
8. Reap everything that is left.
9. Remove the temp directory, write the receipt and set the phase to `finished`.
10. Release the slot last, so that the next run starts on a clean machine.

#### 3.3.3 Slot queue

Slots are files locked with `flock(LOCK_EX | LOCK_NB)`. The kernel releases a lock when the last descriptor closes, so a crashed holder cannot leak a slot.

```text
<state>/
  admission.lock           short critical sections only
  ticket.counter           last ticket number issued
  queue/<ticket>.json      one per waiter, locked by the waiter, 20-digit zero-padded number
  slots/<n>.lock           locked by an active run, reused by later runs
  runs/<run_id>/           run.lock, phase.<name>, run.json, output.log, receipt.json, reserve
  prune.lock               held for a whole prune --apply
  prune/journal/<id>.jsonl one per apply, append only
  prune/receipts/<id>.json result of each apply (runleash.prune/v1)
  hook/events.jsonl        matches in observe mode, rotated at 1 MiB, one old file kept
```

The queue is first in, first out:

1. The waiter takes `admission.lock`, issues itself the next ticket number (see below), creates its ticket file exclusively, locks that file and releases `admission.lock`.
2. Every 250 ms, plus up to 50 ms of jitter, it takes `admission.lock` and tests the tickets ahead of it. A ticket whose lock can be acquired belongs to a dead waiter and is removed.
3. Only the first live ticket may continue. If any stale run record exists, it claims and cleans that first (section 5.3) and then starts this step again. It counts the held slot files. If fewer than `slots.count` are held, it checks capacity as in step 4. If capacity allows, it locks a free slot file, creates the run directory, locks `run.lock`, writes `run.json` and `phase.running`, and removes its ticket. All of this happens in one critical section.
4. Free disk below the floor fails at once with code 122, because waiting rarely fixes it. A pressure HOLD keeps the waiter at the head of the queue until capacity returns or the queue timeout passes.

Rules:

- `admission.lock` is held only for file operations and one capacity reading, never while sleeping or reaping.
- `admission.lock` is acquired with `LOCK_NB` in a short polling loop that also watches for signals and the queue deadline. A blocking call would delay cancellation.
- `run.lock` belongs to one run only. A slot lock cannot show that a run is alive, because the next run reuses the same slot file. A run is **alive** only if its `run.lock` is held **and** its `phase` file says `running`. The phases are `running`, `reaping` (claimed by a cleaner) and `finished`.
- Ticket files are named with exactly 20 decimal digits, for example `queue/00000000000000000042.json`, which holds any `u64`. Readers parse the number and sort numerically. A file with any other name is not a ticket. It is ignored and reported.
- The next ticket number is `max(ticket.counter, highest number in queue/) + 1`, computed on every issue and not only after an error. The counter is updated by writing a temporary file and renaming it, before the ticket file is created. A missing or corrupt counter counts as 0. It is renamed with the suffix `.corrupt` if present, and the numbers in `queue/` keep the order correct. A new waiter can therefore never pass a live one.
- The phase is an empty file named `phase.running`, `phase.reaping` or `phase.finished`, changed by renaming it. A rename needs no new data blocks, so it is the operation most likely to work on a full disk.
- Phases only move forward: from `running` to `finished`, either directly or through `reaping`. A reader must test for the files in that same order: `running`, then `reaping`, then `finished`. Any other order, or a directory listing, can miss a file that is renamed during the check. If all three are absent, the reader repeats the check once. If they are still absent, the record is corrupt only if its `run.lock` is free and `admission.lock` is held by the reader. A record that has disappeared entirely is skipped.
- Slot files are never deleted. After locking one, the holder must compare `fstat` of the descriptor with `stat` of the path and retry if the inode differs. This covers an external cleaner that removed the file.
- Counting held files, rather than trying only the first N, keeps the limit correct after the user lowers `slots.count` during active runs.
- `status`, `check` and `prune` open `admission.lock` read-only and take it with `LOCK_SH`. They probe slot, ticket and run locks with `LOCK_SH | LOCK_NB`. Readers then need no write access and do not block each other. A probe outside `admission.lock` could make a waiter see a slot as busy.
- `finished` is final, so a waiter remembers the run IDs it has already seen in that phase and does not check them again on every poll.
- A waiter prints one line when it starts to wait, one when it gets a slot, and at most one per minute between them.

```text
runleash: waiting for a slot (2 of 2 busy, position 1). Do not cancel or retry.
runleash: started after 41s (slot 0, cap 4.0 GiB, timeout 30m)
```

#### 3.3.4 Private temp directory

- The path is `<root>/rl-XXXXXXXX`, with 8 random characters, mode `0700`, created with `mkdir` so that an existing path fails.
- The root is fully resolved first. On macOS `/tmp` is a symlink, so the result is `/private/tmp/rl-XXXXXXXX`, which has 24 characters. `sun_path` holds 104 bytes including the terminator, so a socket name may use 78 bytes after the separator.
- On Linux, the first of `/tmp` and `/var/tmp` that is writable and not `tmpfs` or `ramfs` is used. Files in a memory-backed `/tmp` use RAM that per-process sampling does not see. If neither qualifies, for example because a sandbox blocks `/var/tmp`, a writable `/tmp` is used and the receipt gets the `TMP_IN_MEMORY` warning.
- A configured `tmp_root` that would leave fewer than 60 bytes for a socket name is rejected as a config error.
- `TMPDIR`, `TMP` and `TEMP` point to this directory.
- It is removed after the reap on every exit path. Removal uses the same descriptor-based deletion as `prune` (section 4.7), including restoring owner write permission on read-only directories, which some module caches create.
- `--keep-tmp` is the only way to keep it. The choice is stored in `run.json` with the path, device and inode of the directory, so the guardian and a later cleaner follow it too. Nobody deletes a directory whose device and inode differ from the record.

#### 3.3.5 Thread caps

Two groups of variables are set. A valid lower number already in the environment is preserved. A higher or invalid one is replaced. `--env` and `[run.env]` override everything.

| Group | Value for `auto` | Variables |
| --- | --- | --- |
| Numeric libraries | `1` | `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`, `MKL_NUM_THREADS`, `BLIS_NUM_THREADS`, `NUMEXPR_NUM_THREADS`, `VECLIB_MAXIMUM_THREADS` |
| Runtimes and build tools | `max(1, available_cpus / slots)` | `RAYON_NUM_THREADS`, `POLARS_MAX_THREADS`, `GOMAXPROCS`, `CARGO_BUILD_JOBS`, `CMAKE_BUILD_PARALLEL_LEVEL`, `PYTEST_XDIST_AUTO_NUM_WORKERS`, `VITEST_MAX_WORKERS` |

`available_cpus` comes from `std::thread::available_parallelism`, which respects CPU affinity and cgroup quotas on Linux. Numeric libraries get 1 because test runners multiply them by their own worker count. With `--threads N`, both groups get N. With `off`, neither is touched. The implementer must confirm each variable name against current upstream documentation and remove any that is no longer read.

#### 3.3.6 Process setup

- The workload leader calls `setsid()` before `exec`. Its PID, process group ID and session ID are then equal.
- `RUNLEASH_RUN_ID` is set in its environment. It supports nested-run detection and escaped-process discovery.
- stdin is passed through when it is a pipe, file or `/dev/null`. When it is a terminal, the workload receives `/dev/null`, because a process in another session cannot read the caller's terminal. Interactive programs are out of scope, and the help text says so.
- stdout and stderr are separate pipes, created for this run only. Their kernel identities are recorded before the start, because they later help to recognize the workload's session (section 4.5).
- stdout and stderr use one relay each. The relay preserves their separation toward the caller and writes both to one log. Exact ordering between the two streams is not guaranteed.
- If the caller closes its stdout, the supervisor closes the matching workload pipe. The workload then sees `SIGPIPE` or `EPIPE`, as it would without `runleash`.

#### 3.3.7 Limits

The sampler takes its first sample directly after a successful `exec` and samples every 100 ms during the first second, so that short runs get real readings. After that it runs every 500 ms by default. It switches back to 100 ms when memory is above 70 percent of the cap, or when recent growth would reach the cap within one second.

Growth is computed only between values of the same kind: the difference of two full `sum_now` readings, divided by the time between them. Linux also has a cheaper estimate (section 4.4). It may trigger a full reading, but it is never mixed into the growth rate, compared with the cap or reported as a peak.

| Limit | Condition | Reason code |
| --- | --- | --- |
| Memory | Enforced value above `memory` | `MEMORY_CAP` |
| Time | Monotonic elapsed time at or above `timeout` | `TIMEOUT` |
| Disk | Free space for the current user below `disk_floor` on the volume of the directory, temp root or state directory | `DISK_FLOOR` |
| Log | Log file reaches `log_cap` with `on_log_cap = "kill"` | `LOG_CAP` |
| Probe | Memory of a live, unchanged, non-zombie process is unreadable for three consecutive samples | `MEMORY_PROBE` |

Zombies are removed from the list before the memory probe runs, because they hold no memory. `ProbeError::Gone` means that the process contributes 0 to this sample. It never counts toward `MEMORY_PROBE`.

The enforced memory value is:

```text
sum_now  = sum over live tracked processes of physical_now(p)
peak_one = max over tracked processes of lifetime_peak(p), where the OS reports it
enforced = max(sum_now, peak_one)
```

Both terms are values the tree really reached. The formula therefore catches a spike of one process between two samples without causing false kills. Adding the lifetime peaks of all processes would overstate the total, because workers often peak at different times.

In `truncate` mode the relay stops writing the log at the cap, keeps the most recent 256 KiB in memory, and appends that tail with a marker when the run ends. Output to the caller continues in full. The file can exceed the cap only by the tail and the marker.

#### 3.3.8 Reap sequence

| Step | Signal | Default grace |
| --- | --- | --- |
| 1 | `SIGINT` | 2 s |
| 2 | `SIGTERM`, then `SIGCONT` | 3 s |
| 3 | `SIGKILL` | 5 s to confirm |

- `SIGCONT` lets a stopped process handle the pending `SIGTERM`.
- Every step re-enumerates the tree and signals the process group, plus each tracked process that has left the group.
- The sequence depends on whether any tracked process is alive, not on whether the leader is alive.
- A cancel signal starts at step 1. A second one goes to step 3 immediately.
- A memory breach goes straight to step 3 if the value exceeds 125 percent of the cap or system pressure is critical, since waiting could freeze the machine.
- When the leader exits normally and others remain, `runleash` waits 500 ms and then reaps them. The workload's exit code is kept. The receipt lists the processes under `lingering`, and stderr prints one notice. This also stops build daemons that the run started, which is intended.
- Processes that survive `SIGKILL` for 5 seconds, or that cannot be signalled because they run as another user, are listed under `survivors` with `REAP_INCOMPLETE`. Section 3.3.9 defines the exit code.
- If the tree has more than 4,096 processes, the reaper sends `SIGSTOP` to the group and to every other verified process first, lists the tree again, and only then sends `SIGKILL`. A fork bomb cannot then create processes faster than they are killed.
- Completion is judged only by live, non-zombie tracked processes. The error from a group signal is not evidence. On macOS, for example, signalling a group that holds only zombies returns `EPERM`.

#### 3.3.9 Receipt

The receipt is written to `<state>/runs/<run_id>/receipt.json` with mode `0600`, and to `--receipt` if given.

```json
{
  "schema": "runleash.run/v1",
  "run_id": "01JFW3N0V6Y2M7Q4K8T5B9C1DE",
  "runleash_version": "0.1.0",
  "label": "cargo test",
  "command": ["cargo", "test", "--workspace"],
  "cwd": "/home/dev/project",
  "outcome": "limit",
  "reason": "MEMORY_CAP",
  "exit_code": 121,
  "workload": { "exit_code": null, "signal": 9 },
  "queued_at": "2026-01-15T10:00:00Z",
  "started_at": "2026-01-15T10:00:41Z",
  "finished_at": "2026-01-15T10:02:13Z",
  "queue_ms": 41000,
  "elapsed_ms": 92000,
  "slot": 0,
  "limits": {
    "memory_bytes": 4294967296,
    "timeout_ms": 1800000,
    "disk_floor_bytes": 10737418240,
    "log_cap_bytes": 67108864
  },
  "memory": {
    "peak_enforced_bytes": 5511234567,
    "peak_sum_bytes": 5511234567,
    "peak_process_bytes": 2011234567,
    "samples": 214,
    "probe": "macos-phys-footprint",
    "degraded": false,
    "top_at_peak": [
      { "pid": 4242, "name": "rustc", "bytes": 2011234567 }
    ]
  },
  "disk": { "min_free_bytes": 52613349376 },
  "log": {
    "path": "/home/dev/.local/state/runleash/runs/01JFW3N0V6Y2M7Q4K8T5B9C1DE/output.log",
    "bytes": 1048576,
    "truncated": false
  },
  "reap": {
    "signals": ["SIGKILL"],
    "lingering": [],
    "survivors": [],
    "tmp_removed": true
  },
  "warnings": []
}
```

- `memory.samples` counts full readings. If it is 0, because the workload ended before the first one, the peak fields are null and not 0.
- Only the supervisor writes the `--receipt` copy. If the supervisor is lost, that path is not created. The guardian and cleaners write only to the run directory. The help text says so.
- `outcome` is one of `success`, `failed`, `signaled`, `limit`, `cancelled`, `not_started`, `internal_error` or `supervisor_lost`.
- `reason` is null unless `runleash` caused the outcome. Its values are `MEMORY_CAP`, `TIMEOUT`, `DISK_FLOOR`, `LOG_CAP`, `MEMORY_PROBE`, `QUEUE_TIMEOUT`, `CAPACITY_HOLD`, `CANCELLED`, `REAP_INCOMPLETE`, `SPAWN_FAILED`, `INTERNAL` and `SUPERVISOR_LOST`.
- The first cause sets `reason`, `outcome` and the exit code. Later problems are added to `warnings`. The table below is the full mapping.
- Environment values are never recorded. Arguments can contain secrets, so state files are private to the user, and `receipts.record_args = false` stores only the program name.

| Situation | `outcome` | `reason` | Exit | Receipt location |
| --- | --- | --- | --- | --- |
| Workload exits with 0 | `success` | null | 0 | Run directory |
| Workload exits with another code | `failed` | null | That code | Run directory |
| Workload leader dies from a signal `runleash` did not send | `signaled` | null | `128 + N` | Run directory |
| Memory, time or log limit | `limit` | `MEMORY_CAP`, `TIMEOUT`, `LOG_CAP` | 121, 124, 123 | Run directory |
| Disk floor during the run | `limit` | `DISK_FLOOR` | 122 | Run directory |
| Memory probe fails | `internal_error` | `MEMORY_PROBE` | 125 | Run directory |
| Cancelled after the start | `cancelled` | `CANCELLED` | `128 + N` | Run directory |
| Survivors after a normal finish | `internal_error` | `REAP_INCOMPLETE` | 125 | Run directory |
| Survivors after a limit or cancel | As for the first cause | As for the first cause, plus a `REAP_INCOMPLETE` warning | As for the first cause | Run directory |
| Temp directory cannot be removed | Unchanged | Unchanged, plus a `CLEANUP_FAILED` warning | Unchanged | Run directory |
| Command missing or not executable | `not_started` | `SPAWN_FAILED` | 127 or 126 | None |
| Queue timeout while slots are busy | `not_started` | `QUEUE_TIMEOUT` | 75 | None |
| Queue timeout during a pressure HOLD | `not_started` | `CAPACITY_HOLD` | 75 | None |
| Disk floor before the start | `not_started` | `DISK_FLOOR` | 122 | None |
| Cancelled while queued | `not_started` | `CANCELLED` | `128 + N` | None |
| Guardian or other setup failure, including a failure in the child before `exec` | `not_started` | `INTERNAL` | 125 | Run directory if it exists |
| Supervisor lost | `supervisor_lost` | `SUPERVISOR_LOST` | Not observable | Run directory, written by the guardian or the next cleaner |

"None" means that nothing is stored in the state directory. The document is still produced for `--json` and `--receipt`. In a `not_started` document, `started_at`, `slot`, `memory`, `disk`, `log`, `reap` and `workload` are null. If `exec` fails after the run directory was created, the directory is removed after the guardian has exited. A workload that itself exits with 126 or 127 is `failed`, not `not_started`. The `exec` result pipe in section 4.6 is what tells the two apart. In a `supervisor_lost` document, `exit_code` and `workload` are null, and `memory` holds the last values from `run.json`.

When `runleash` stops a run, the message must be useful to an agent:

```text
runleash: stopped: MEMORY_CAP. The process tree reached 5.1 GiB (cap 4.0 GiB) after 1m32s.
runleash: this is a resource limit, not a test failure. Lower the worker count or run fewer tests, then retry.
runleash: receipt: /home/dev/.local/state/runleash/runs/01JFW3N0V6Y2M7Q4K8T5B9C1DE/receipt.json
```

### 3.4 `runleash check`

`check` answers one question for a script or an agent: is there room for more work now? It takes one reading and does not wait or reserve anything.

- `--for agent` (default) asks whether another agent can start. Busy slots are reported but do not cause a HOLD, because agents are light until they validate.
- `--for run` asks whether a heavy command would start at once. It also holds when no slot is free or others are waiting.

| Rule | macOS | Linux |
| --- | --- | --- |
| Critical pressure: HOLD | `kern.memorystatus_vm_pressure_level` is 4 | In any memory scope: PSI memory `full avg10` at or above 10, or available memory below 5 percent of the scope's total |
| Warning pressure | Level 2, and used swap at or above `max_swap`: HOLD | In any memory scope: PSI memory `some avg10` at or above 10, or available memory below 15 percent. If the scope has no swap, this alone is a HOLD. Otherwise it is a HOLD when used swap is at or above the scope's swap limit. |
| Swap without pressure | Never a HOLD, because macOS keeps swap allocated after the load ends | Never a HOLD |
| Disk | Free space below `disk_floor` | Same |
| Agents | Root agent processes at or above `max_agents` | Same |

Details:

- **Memory scopes on Linux.** The host is one scope. Every cgroup v2 ancestor of the process with a finite memory limit is another. A container, a devcontainer or a capped cloud VM often shows the host's values in `/proc/meminfo`, so the host scope alone could report GO just before the cgroup is OOM-killed. The rules are applied to each scope with its own total, available memory, PSI and swap, and one failing scope is enough for a HOLD. The reason message names the scope. Section 4.4 defines the readings. macOS has only the host scope.
- **Swap limit.** On macOS, `max_swap = "auto"` is half of physical RAM. The system creates swap files on demand, so a swap total of 0 there does not mean that swap is off. On Linux, the limit is computed for each scope:

  ```text
  if swap_total == 0:        no swap gate, so warning pressure is a HOLD
  elif max_swap is "auto":   limit = min(ram * 0.5, swap_total * 0.75)
  else:                      limit = min(max_swap, swap_total * 0.75)
  ```

  `ram` is the total memory of the scope. The last line keeps a configured value from being larger than the swap that exists, which would disable the rule. A 32 GiB laptop with a 4 GiB swap file gets a limit of 3 GiB.
- Default sizes for slots, `run.memory`, `policy.max_memory` and `max_agents` use the smallest scope total, not the host's RAM. An 8 GiB container on a 256 GiB host therefore gets 1 slot with a 4 GiB cap.
- An agent process is matched by exact executable name, or by the script's base name when the executable is an interpreter such as Node. The default list is `claude`, `codex`, `cursor-agent`, `gemini`, `opencode` and `aider`, and is configurable. Users add other agents by name. A matched process that has a matched ancestor is not counted, so one agent with helpers counts once.
- `max_agents` defaults to `max(2, round(RAM in GiB / 2))`. Models run remotely, so this is a guard against runaway launching and not a precise memory model.
- If a primary sensor fails, the fallback is used and named in `degraded`. PSI is absent on some kernels, so `MemAvailable` alone is a valid fallback. If neither a pressure nor an available-memory reading can be obtained for a scope, the verdict is HOLD with `SENSOR_UNAVAILABLE`. An unreadable swap value counts as high. A memory limit in cgroup v1 is not read. If the process is in a cgroup v1 memory controller other than the root, `degraded` contains `cgroup_v1_unsupported`.

Human output:

```text
GO    pressure=normal  swap=3.0GiB  disk=129GiB free  slots=1/2  waiting=0  agents=4/8
HOLD  pressure=warning swap=9.1GiB  disk=41GiB free   slots=2/2  waiting=3  agents=6/8
      MEMORY_PRESSURE: pressure is at warning and swap use is 9.1 GiB (limit 8.0 GiB)
```

JSON output:

```json
{
  "schema": "runleash.check/v1",
  "verdict": "HOLD",
  "for": "agent",
  "reasons": [
    { "code": "MEMORY_PRESSURE", "message": "pressure is at warning and swap use is 9.1 GiB (limit 8.0 GiB)" }
  ],
  "readings": {
    "pressure": "warning",
    "psi_some_avg10": null,
    "psi_full_avg10": null,
    "memory_scope": "host",
    "memory_total_bytes": 17179869184,
    "memory_available_bytes": null,
    "swap_used_bytes": 9771050598,
    "swap_limit_bytes": 8589934592,
    "disk_free_bytes": 44023414784,
    "slots": { "active": 2, "total": 2, "waiting": 3 },
    "agents": { "active": 6, "max": 8 }
  },
  "degraded": []
}
```

This example is from macOS, which has no PSI and no comparable available-memory value. On Linux those fields are filled in, so that a user can see how close a reading is to its threshold. `memory_scope` is `host` or `cgroup`. The memory, pressure and swap fields describe the scope that decided the verdict or, for GO, the one with the smallest share of available memory. `swap_limit_bytes` is null when the scope has no swap.

Reason codes are `MEMORY_PRESSURE`, `DISK_FLOOR`, `AGENT_LIMIT`, `NO_FREE_SLOT` and `SENSOR_UNAVAILABLE`.

### 3.5 `runleash prune`

#### 3.5.1 Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `PATH...` | Current directory | Roots to scan. `/`, a system directory or the home directory itself is refused. Subdirectories of home are fine. |
| `--apply` | Off | Delete. Without it, nothing is changed. |
| `--yes` | Off | Skip confirmation. Required with `--apply` when stdin is not a terminal. |
| `--kind LIST` | All artifact kinds | `venv`, `node-modules`, `cargo-target`, `cache`, `worktree` |
| `--older-than DURATION` | `7d` | Minimum time since last observed activity |
| `--min-size SIZE` | `1MiB` | Ignore smaller artifacts |
| `--plan FILE` | None | With `--apply`, restrict deletion to the items in a saved plan |
| `--save-plan FILE` | None | Write the dry-run plan. The path must not exist. |
| `--keep PATH` | None | Repeatable. Protects a path, everything below it and everything above it. |
| `--explain` | Off | Show every refused item with all reasons |
| `--json` | Off | Print a `runleash.prune/v1` document |

`--kind` and `--min-size` only select which items are listed. They do not change how the contents of a worktree are classified (section 3.5.5).

Worktrees are not in the default set. They need `--kind worktree`, because removing a checkout is a bigger decision than removing a cache.

#### 3.5.2 Artifact signatures

A name alone never qualifies a directory.

| Kind | Required signature | Extra refusals |
| --- | --- | --- |
| `venv` | A regular `pyvenv.cfg` with a `home` key, plus `bin/python` | Top-level entries outside the known environment layout |
| `node-modules` | Name is `node_modules`, a sibling `package.json` exists, and a lockfile exists beside it or in the enclosing workspace root | Only a manifest and no lockfile, since versions could not be restored. A non-empty `.pnpm_patches`, which holds unsaved patch edits. |
| `cargo-target` | `CACHEDIR.TAG` with the standard signature line, plus `.rustc_info.json` | Any top-level entry that Cargo or a known tool does not create |
| `cache` | Name is `.pytest_cache`, `.mypy_cache` or `.ruff_cache` with its tool's marker, or `__pycache__` holding only `.pyc` files | Any unexpected top-level entry |

Known top-level entries of a `venv` are `pyvenv.cfg`, `bin`, `include`, `lib`, `lib64`, `share`, `etc`, `local`, `man`, `src`, `CACHEDIR.TAG`, `.gitignore`, `.lock` and `.project`. A non-empty `src` is a refusal, because editable installs put real checkouts there. The list must be tested against environments from `venv`, `uv`, `virtualenv`, `poetry` and the Python packages of Debian and Ubuntu.

Known top-level entries of a Cargo target are its marker files, `doc`, `package`, `tmp`, `criterion`, `nextest`, `cargo-timings`, `flycheck*`, `rust-analyzer`, profile directories and target-triple directories. A profile directory is recognized by its `.fingerprint` directory, and a target-triple directory by a profile directory inside it. The implementer must confirm this list against real output. A file that a user saved deeper, for example in `target/release`, cannot be told apart from build output. The documentation must say so.

All `node_modules` directories that belong to one lockfile form **one item**. They are planned, checked and removed together. This is needed for workspaces, where the package directories link into the root one. The scan finds the members from the directory that holds the lockfile, reading only, even when that directory is above the requested root. If **any** existing member directory lies outside the requested roots, the whole item is refused with `UNSAFE_PATH`, and the message names the workspace root to pass instead. `runleash prune ~/code/mono/packages/a` must never delete `~/code/mono/node_modules`, and must not delete only part of the item either.

All marker, manifest and config files are read through `SafeFs` (section 4.7): regular files only, no symlinks, at most 1 MiB. A repository can contain a `pyvenv.cfg` that is a FIFO, a link to `/dev/zero` or a 4 GiB file. A signature file that fails this read is a `SIGNATURE` refusal. Any other file needed for a check is `CHECK_FAILED`.

Generic names such as `build`, `dist` and `out` are never matched by name.

For a `venv`, the plan and receipt record the interpreter version and each installed distribution's name, version and direct URL. For the other kinds they record the lockfile path or the tool that regenerates the directory. This gives the user a way to rebuild.

#### 3.5.3 Safety rules for every artifact

An item is removed only if **all** of these hold, both at plan time and again immediately before deletion.

| Rule | Refusal code |
| --- | --- |
| The path is a real directory under a requested root, and no component below the root is a symlink | `UNSAFE_PATH` |
| It is on the same filesystem as its parent, and contains no mount point | `MOUNT_BOUNDARY` |
| It is owned by the current user | `NOT_OWNER` |
| Its signature matches | `SIGNATURE` |
| It is not protected by `--keep` or config | `KEPT` |
| It is older than the threshold | `RECENT` |
| It contains no `.git` file or directory | `NESTED_REPO` |
| The enclosing repository tracks no file inside it | `TRACKED_FILES` |
| No process has a file open, a mapping, an executable or a working directory inside it | `IN_USE` |
| No process has a working directory anywhere in the owning project or worktree, apart from the exemption below | `PROJECT_IN_USE` |
| No live `runleash` run or waiter uses the owning project | `PROJECT_IN_USE` |
| No external consumer depends on it | `EXTERNAL_DEPENDENCY` |
| Every check completed | `CHECK_FAILED` |

`runleash` itself and its own ancestors (the shell, terminal or agent that called it) are exempt from the project-level working directory rule. Otherwise `runleash prune` could never work from inside a project. The exemption does not cover the `IN_USE` rule, and it does not apply to worktree removal.

**Comparing paths.** `--keep`, `LiveRuns` directories, `pyvenv.cfg` values, a Cargo `target-dir`, handle paths and Git output come from different sources. They can differ in case on a case-insensitive APFS volume, or pass through a symlink such as `/tmp`. Comparing the raw text would miss a match and delete something that is protected. Both sides of every comparison are therefore prepared in the same way:

1. Resolve the path with `realpath`, then on macOS with `fcntl(F_GETPATH)` on an open descriptor, which returns the case stored on disk. If the path does not exist, resolve its nearest existing ancestor and append the rest.
2. Collect the `FileId` (device and inode) of the path and of each of its ancestors.
3. A path is inside a directory if the resolved components match, **or** if the directory's `FileId` is among the collected ones. On macOS, components are also compared without regard to case.

For a protection rule (`KEPT`, `IN_USE`, `PROJECT_IN_USE`, `EXTERNAL_DEPENDENCY`), either kind of match is enough to refuse. For permission to delete, which means being inside a requested root, both must agree. A path that cannot be resolved because of an error other than "not found" is `CHECK_FAILED`.

The age rule uses the value from the scan. On the recheck, only the signals that `runleash` did not change itself are compared, because removing one item updates the modification time of its parent.

"Last activity" is the newest modification time among the artifact root, its signature files, the project manifest and lockfile, and the owning worktree's `HEAD`, index and `HEAD` reflog. Access times are not used, because many systems do not maintain them.

#### 3.5.4 Dependency graph

The scan builds edges from consumer to target. If a consumer exists outside the candidate and its target is inside, the candidate is refused.

| Edge | Source |
| --- | --- |
| Linked worktree to its administrative directory | `.git` file, `worktrees/*/gitdir`, `commondir` |
| Repository to borrowed objects | `objects/info/alternates`, resolved relative to the `objects` directory and followed recursively |
| Environment to base interpreter | `home`, `executable`, `base-executable`, `base-prefix` and `base-exec-prefix` in `pyvenv.cfg`, plus `bin/python` symlinks |
| Environment to source trees | Absolute lines in `*.pth`, and `file:` URLs in `direct_url.json` |
| Project to shared dependencies | Symlinks named `.venv`, `venv`, `node_modules` or `target` |
| `node_modules` item to linked packages | Symlinks at the top level of each `node_modules` and one level down in `@scope` directories. The consumer is the item, not the project. |
| Cargo project to shared target | `build.target-dir` in `.cargo/config.toml` |

An edge within one item, or from a project to its own artifact, is not external. A project whose Cargo config names its own `target` directory is a common example.

If two candidates depend on each other, both are refused. v0.1 does not order deletions around dependencies.

The graph covers the requested roots, all worktrees registered by the repositories found there, and `prune.consumer_roots` from the global config. A consumer elsewhere on disk cannot be seen. The dry run prints this limit.

#### 3.5.5 Worktree rules

A linked worktree is removable only if all of these hold, in addition to the path, age, handle and dependency rules above.

| Rule | Refusal code |
| --- | --- |
| It is a linked worktree. The main worktree is never eligible. | `MAIN_WORKTREE` |
| It is not locked with `git worktree lock` | `WORKTREE_LOCKED` |
| No merge, rebase, cherry-pick, revert or bisect is in progress | `OPERATION_IN_PROGRESS` |
| No staged, modified, conflicted or untracked files | `DIRTY` |
| No index entries marked assume-unchanged, and none marked skip-worktree unless sparse checkout is on. A skip-worktree entry whose file exists on disk is always refused. | `HIDDEN_CHANGES` |
| Every **ignored** file belongs to an artifact that passes its own rules, whatever `--kind` and `--min-size` say | `IGNORED_FILES` |
| It has no initialized submodules | `SUBMODULES` |
| `HEAD` is reachable from at least one remote-tracking ref | `UNPUSHED_COMMITS` |
| `HEAD` exists and resolves | `UNBORN_HEAD` |
| Its links to the repository are consistent in both directions (section 3.5.6) | `CHECK_FAILED` |

Notes:

- The ignored-files rule matters because `git worktree remove` deletes ignored files without asking. A local `.env` or database would be lost. The refusal lists the first 10 files.
- "Pushed" is judged from local remote-tracking refs. `prune` never uses the network. A squash-merged branch whose remote branch was deleted is therefore refused as unpushed. The message says so and shows the manual command.
- Removal deletes the worktree's `HEAD` reflog and its per-worktree refs. Some commits may be reachable only from there, such as the originals of amended commits or work committed on a detached `HEAD`. Before removal, `runleash` creates a ref under `refs/runleash/rescue/<apply_id>/` for each tip that no branch, tag or remote-tracking ref can reach. Git then keeps those commits. If a rescue ref cannot be created, the worktree is refused with `CHECK_FAILED`. The receipt lists the refs, and the documentation shows how to inspect and delete them.
- The branch is never deleted.
- Artifacts inside a selected worktree are part of the worktree item and are not listed separately.
- Section 3.5.8 defines the removal steps. Registered worktrees whose directory no longer exists are listed with a suggestion to run `git worktree prune`. v0.1 does not run it.

#### 3.5.6 Git invocation

`prune` requires Git 2.36 or later, the first version with `git worktree list --porcelain -z`. This covers the Git versions in Ubuntu 24.04 (2.43), Debian 12 (2.39), RHEL 9 and the macOS 13 command line tools (2.39). CI tests a 2.39 build and the runner's current version. With an older Git, every item inside a repository is refused with `CHECK_FAILED`, and the message names the required version.

Only **partial clones** need Git 2.45, because older versions ignore `GIT_NO_LAZY_FETCH` and could try to fetch missing objects. A repository is a partial clone if its config sets `extensions.partialclone` or any `remote.*.promisor`. With Git before 2.45, items in such a repository are refused with `CHECK_FAILED`, and other repositories are not affected.

Repository config can make Git run programs, and a scan may reach repositories the user has not reviewed. Every call must therefore:

- Start with `git --no-pager -c protocol.allow=never -c core.fsmonitor=false -c core.hooksPath=/dev/null -c status.showUntrackedFiles=all`. The last setting matters even for `git worktree remove`. With `status.showUntrackedFiles=no` in the user's config, Git's own check would not see untracked files and would delete them.
- Pass arguments directly, never through a shell, and use `-z` output.
- Clear inherited `GIT_*` variables, then set `GIT_ALLOW_PROTOCOL` to the empty string, `GIT_OPTIONAL_LOCKS=0`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0` and `LC_ALL=C`. The empty `GIT_ALLOW_PROTOCOL` is needed as well as `protocol.allow=never`: a repository can set `protocol.file.allow=always`, which overrides the general setting, but no config can override the variable.
- Call status as `git status --porcelain=v2 -z --untracked-files=all --ignored=matching`, with the submodule option described below.
- Before the first status call, list submodules with `git ls-files -s -z` (mode 160000). Status would start Git inside each checked-out submodule and read that submodule's own config. A worktree candidate with initialized submodules is refused here with `SUBMODULES`. For other repositories, use `--ignore-submodules=dirty`, which does not enter submodules. A candidate inside a submodule is refused with `CHECK_FAILED`, because Git connects a submodule through `core.worktree`, which the identity check below does not accept.
- Before the first status call, also read the repository and worktree config, including its includes, for `filter.*.clean` and `filter.*.process`. If the repository defines a filter that the user's global config does not define identically, refuse with `CHECK_FAILED`.
- Leave `safe.directory` checks active, and treat a rejection as `CHECK_FAILED`.
- Have a 30 second timeout if it is read-only. A timeout is `CHECK_FAILED`. `git worktree remove` has no timeout, because stopping it halfway would leave a partial checkout.

**Repository identity.** A repository that the user has not reviewed can point Git at another directory. A `core.worktree` setting makes Git inspect, or remove, a tree outside the scan root. A forged `.git` file can name the administrative directory of a different repository. Before any call other than `git --version` and reading config, `prune` must establish the identity of the repository without relying on Git:

1. Find the nearest `.git` entry, walking up from the candidate with `SafeFs`. A symlink is refused.
2. If `.git` is a directory, it is the common Git directory. It must be owned by the current user.
3. If `.git` is a file, only the form of a linked worktree is accepted. Read `gitdir:` with the capped reader. For a worktree at `W`, all of these must hold:
   - The value resolves, with no symlink below the common directory, to `<common>/worktrees/<name>`.
   - `<common>/worktrees/<name>/gitdir` resolves back to `W/.git`, and `commondir` there resolves to `<common>`. Either file can hold a relative path, which is resolved from the directory that holds the file.
   - `<common>` and `<common>/worktrees/<name>` are directories owned by the current user.
4. Read the config with `git config --list --includes -z`. If `core.worktree` is set at any level, refuse.
5. Run `git rev-parse --show-toplevel` and `git rev-parse --absolute-git-dir`. Both results must match the directories found above, by resolved path **and** `FileId`.

Any failure is `CHECK_FAILED` for every item of that repository. This also refuses submodules and repositories made with `--separate-git-dir`, which is acceptable for v0.1. The check runs again immediately before a deletion and before `git worktree remove`.

Filters from the user's global config, such as Git LFS, can still run during `git status`. The security notes must state this.

#### 3.5.7 Applying a plan: artifacts

`prune --apply` always scans again. With `--plan`, the new result is intersected with the saved plan, and an item whose device, inode, kind or modification time changed is refused as `CHANGED_SINCE_PLAN`. A plan file can only narrow a deletion, never authorize one.

`prune --apply` holds `prune.lock` from recovery until it finishes. A second one exits with 1 and says that another apply is active. A dry run does not take the lock.

For each directory in an item:

1. Repeat every rule.
2. Open the parent directory by walking down from the root descriptor without following symlinks.
3. Append `RENAMING` to the journal, with the path, trash name, device and inode, and sync it.
4. Atomically rename the artifact to `.runleash-trash-<id>` in the same parent, using `rename_exclusive`. If this fails, for example because the parent has mode `0555`, nothing has moved. Restore any other directories of the item as in step 6, close the item with a final record and refuse.
5. Open the renamed directory without following symlinks and compare device and inode with the plan. On Linux, read `/proc/self/mountinfo` again and look for a mount point at or below the trash path.
6. Scan open handles again. If the identity differs, a mount point is present or anything is in use, restore the directory with `rename_exclusive` and refuse. If the original path exists again, because a watcher or installer recreated it, keep both directories and report both paths. Never overwrite either.
7. Sync the parent directories. Then append one `DELETING` record for the whole item, listing every directory in it, and sync it. Nothing is deleted before this record is durable.
8. Delete the tree through descriptors (section 4.7).
9. Compare `git status` of the owning worktree with the reading from step 1. A tracked file that is now missing stops all further deletion in that repository.
10. Append the final record and add the result to the receipt.

An item with several directories completes steps 1 to 6 for all of them before step 7. If one is refused, all are restored. Steps 8 to 10 then cover the whole item.

**Journal records.** Every item that has a first record must end with exactly one final record, on every path: success, refusal, error and recovery. An item without one is interrupted.

| Record | Final | Meaning | Result in the receipt |
| --- | --- | --- | --- |
| `RENAMING`, `DELETING`, `WORKTREE` | No | Work has started | None yet |
| `DONE` | Yes | Everything in the item was deleted | `removed` |
| `ABORTED` | Yes | Stopped before any directory had moved | `refused` |
| `RESTORED` | Yes | Every directory that had moved is back at its original path | `restored` |
| `RESTORE_BLOCKED` | Yes | At least one original path was taken or could not be restored. Both paths are recorded. | `failed` |
| `FAILED` | Yes | The deletion stopped with an error, a tracked file is missing or the identity did not match. The remaining trash paths are recorded. | `failed` |

If a final record cannot be written, the apply stops at once with exit code 1. The item stays interrupted, and the next apply handles it. A trash directory that remains after `RESTORE_BLOCKED` or `FAILED` is not retried automatically. Every later scan lists it as a warning with its original path, so that it is not forgotten.

The rename closes the window in which a new process could open the directory by its normal path.

**Recovery.** Only `prune --apply` performs recovery, before it scans. A dry run only reports interrupted items, because it must not change the project. Recovery works on whole items, never on single directories. It handles an item only if **all** of its directories lie under the roots of the current call. Otherwise it leaves the whole item untouched and prints a command with all the roots needed to recover it. For each interrupted item, after checking device and inode:

| Last record | State on disk | Action | Final record |
| --- | --- | --- | --- |
| `RENAMING` | No directory had moved | None | `ABORTED` |
| `RENAMING` | Trash exists and the original path is free | Rename it back with `rename_exclusive` | `RESTORED` |
| `RENAMING` | Trash exists and the original path exists again | Keep both and report them. Never overwrite either. | `RESTORE_BLOCKED` |
| `DELETING` | Any listed trash directory remains | Finish the deletion of every one, because a partial environment is worse than none | `DONE`, or `FAILED` on an error |
| `DELETING` | None remains | None | `DONE` |
| Any | A directory is missing under both names, or its identity does not match | Touch nothing and report it | `FAILED` |
| `WORKTREE` | See section 3.5.8 | See section 3.5.8 | `DONE` or `FAILED` |

If the directories of one item are in different states, all possible restores are done first, and the most severe final record applies: `FAILED`, then `RESTORE_BLOCKED`, then `RESTORED`, then `ABORTED`. The last row applies to `DELETING` only for an identity that does not match, since a missing trash directory there means that it was already deleted.

#### 3.5.8 Applying a plan: worktrees

Git must update its own records, so a worktree is removed by Git rather than by renaming it. To limit what Git can delete, `runleash` first reduces the worktree to files that Git already has.

1. Repeat every worktree rule, including the full handle and working directory checks.
2. Record `HEAD`, the tips of its reflog and the per-worktree refs.
3. Remove the artifacts inside the worktree with the procedure in section 3.5.7. Each has its own journal entry and final record.
4. Run the status and ignored-file checks again. The worktree must now contain only tracked, unmodified files and empty directories. Otherwise refuse. The result lists the artifacts that were already removed.
5. Create the rescue refs from a fresh reading. Then check again the repository identity (section 3.5.6), the device and inode of the worktree root, the handles, `HEAD`, the reflog tips, the per-worktree refs, the lock state and operations in progress. If anything differs from step 2, refuse.
6. Append `WORKTREE` to the journal and sync it.
7. Run `git worktree remove` without `--force`. Git repeats its own cleanliness check.
8. Confirm that the directory and its administrative entry are gone, and that the branch still exists. Append `DONE`. If Git failed or one of these checks fails, append `FAILED`.

Step 3 comes before the last checks. If the worktree changes during the apply, it is kept but its regenerable artifacts may already be gone. The dry run and the confirmation prompt must say this for `--kind worktree`.

This is the one exception to the rule against deleting by path. The remaining risk is a change in the short time between steps 5 and 7: a new file, a swapped path or a new commit. A new untracked file makes Git refuse. A new ignored file, or a commit made on a detached `HEAD` in that time, does not. The handle and working directory checks make this unlikely, and the documentation must state it.

If `runleash` or Git stops during step 7, recovery does not retry and never uses `--force`. If the directory and its administrative entry are both gone and the branch exists, it appends `DONE`. Otherwise it appends `FAILED`, reports the item as `failed` and prints the commands to inspect it and finish by hand. All remaining content is in the repository's object database.

#### 3.5.9 Output

```text
$ runleash prune ~/code --kind venv,node-modules,cargo-target,worktree

  REMOVE     1.1 GiB  node-modules  ~/code/site-redesign/node_modules idle 33d
  REMOVE     6.4 GiB  worktree      ~/code/parser-fix-a               idle 19d, clean, pushed (6.2 GiB in target)
  KEEP       3.4 GiB  venv          ~/code/api/.venv                  PROJECT_IN_USE (pid 5120 codex)
  KEEP       0.3 GiB  worktree      ~/code/parser-fix-b               UNPUSHED_COMMITS (2)

Dry run. 7.5 GiB in 2 items could be removed. 2 items kept.
Consumers outside the scanned roots cannot be detected.
Run again with --apply to delete.
```

- Sizes use allocated blocks and count a hard-linked file once. Package managers that use hard links or copy-on-write clones can free less than the listed size. The apply receipt therefore also reports the measured change in free space.
- The JSON document has `schema`, `mode`, `roots`, `items`, `totals`, `limitations` and `warnings`. Each item has `id`, `path`, `kind`, `decision`, `reasons`, `allocated_bytes`, `last_activity`, `directories`, `repository` and `rebuild`. Each entry in `directories` has `path`, `device`, `inode` and `mtime_ns`. `warnings` includes any interrupted items. After `--apply` each also has `result`, which is `removed`, `refused`, `restored` or `failed`.

### 3.6 `runleash status`

```text
System   pressure normal   swap 3.0 GiB   disk 129 GiB free   agents 4/8

ACTIVE (1 of 2 slots)
  slot 0  01JFW3N0  cargo test        2m10s of 30m   2.8 of 4.0 GiB   ~/code/parser-fix-a

WAITING (1)
  1       01JFW3Q7  npm run build     41s            ~/code/site-redesign

RECENT
  01JFW2ZK  pytest       success     1m02s   peak 0.9 GiB
  01JFW2XA  cargo test   MEMORY_CAP  1m32s   peak 5.1 GiB
```

- Active values come from `run.json`, which each supervisor replaces atomically once per second, and at once after a sample that found new processes (section 4.5).
- A stale run, as defined in section 5.3, is shown as `ORPHANED`, together with any verified surviving processes.
- `--json` prints `runleash.status/v1` with `system`, `active`, `waiting`, `recent` and `orphaned`. `system` has the same structure as `readings` in `check`.
- `status` is read-only. It does not create a missing state directory. Section 5.3 defines who cleans up.

### 3.7 Configuration

#### 3.7.1 Files and precedence

From lowest to highest priority:

1. Built-in defaults, derived from the machine
2. Global file: `.config/runleash/runleash.toml` below the home directory from the password database (section 3.7.3), on both platforms. `RUNLEASH_CONFIG` or `--config` selects another file, which must exist. `RUNLEASH_CONFIG` set to the empty string, or `--no-global-config`, means that no global file is read. A flag wins over the variable, and `--config` together with `--no-global-config` is a usage error. `XDG_CONFIG_HOME` is not used.
3. Project file: the nearest `runleash.toml`, searching upward from the working directory to the Git root or, outside a repository, only in the working directory
4. Environment variables: `RUNLEASH_MEMORY`, `RUNLEASH_TIMEOUT`, `RUNLEASH_QUEUE_TIMEOUT`, `RUNLEASH_DISK_FLOOR` and `RUNLEASH_THREADS`
5. Command-line flags

The project file comes from a repository that may not be trusted, so it can set only `version`, `[run]` values and `[prune] keep`. Any other key in it is an error that names the key. Its `run.env` table is ignored unless the global file sets `policy.allow_project_env = true`, because variables such as loader paths can change which code runs.

The global `[policy]` table defines hard ceilings. A project value beyond a ceiling is reduced to it with a warning. A flag or environment variable beyond a ceiling is a usage error, so that an agent cannot quietly raise its own limits. This guards against accidents. It is not a security boundary, because an agent running as the user can edit the global file.

A timeout of `0` means unlimited, so it is beyond any configured `max_timeout`. The ceiling check must handle it before it compares numbers.

Each run record stores the slot count it was started with. If the count differs from that of another active run, for example because of `RUNLEASH_CONFIG` or `--no-global-config`, the lower number applies and a warning is printed.

A leading `~` in config paths, and the check that refuses the home directory as a prune root, use the home directory defined in section 3.7.3 and not `$HOME` directly. A `keep` or `consumer_roots` path that does not exist makes `prune --apply` stop with a config error, because a mistyped `keep` would silently protect nothing. A dry run prints a warning instead.

Unknown keys are errors, with a suggestion for likely typos. `config show` prints each effective value and its source.

#### 3.7.2 Full example

```toml
# ~/.config/runleash/runleash.toml
version = 1

[slots]
count = 2                    # default: clamp(round(RAM GiB / 8), 1, 4)

[run]
memory = "4GiB"              # default: RAM * 0.5 / slots (RAM: smallest memory scope, section 3.4)
timeout = "30m"
queue_timeout = "30m"
disk_floor = "10GiB"
log_cap = "64MiB"
on_log_cap = "truncate"      # or "kill"
threads = "auto"             # a number, "auto" or "off"
output = "both"              # "stream", "log" or "both"
sample_interval = "500ms"
tmp_root = "auto"

[run.grace]
interrupt = "2s"
terminate = "3s"
kill = "5s"

[run.env]
CI = "1"

[policy]
max_memory = "12GiB"         # default: RAM * 0.75
max_timeout = "2h"
min_disk_floor = "5GiB"
allow_project_env = false

[check]
max_agents = "auto"
max_swap = "auto"            # RAM * 0.5, on Linux also limited by the swap that exists
agent_names = ["claude", "codex", "cursor-agent", "gemini", "opencode", "aider"]

[prune]
older_than = "7d"
min_size = "1MiB"
keep = ["~/code/shared-env"]
consumer_roots = ["~/code"]

[hook]
mode = "steer"               # "steer", "observe" or "off"
extra_heavy = ["just test", "make e2e"]
never_heavy = ["npm run dev"]

[receipts]
keep_runs = 200
keep_days = 14
max_total_logs = "1GiB"
record_args = true
```

Project example:

```toml
# runleash.toml in a repository
version = 1

[run]
memory = "6GiB"
timeout = "45m"

[prune]
keep = ["fixtures/venv"]
```

| RAM | Default slots | Default cap per run | Total for heavy work |
| --- | --- | --- | --- |
| 8 GiB | 1 | 4 GiB | 4 GiB |
| 16 GiB | 2 | 4 GiB | 8 GiB |
| 32 GiB | 4 | 4 GiB | 16 GiB |
| 64 GiB | 4 | 8 GiB | 32 GiB |

By default, slots multiplied by the cap never exceed half of RAM. Rounding is to the nearest whole number, because Linux reports slightly less than the installed amount. A reading of 15.5 GiB must give 2 slots.

#### 3.7.3 State directory

The state directory is `RUNLEASH_STATE_DIR` if set, otherwise `.local/state/runleash` below the home directory from the **password database**, not from `$HOME`. Some agent wrappers give each agent its own `HOME`. Following it first would split the machine into separate queues and disable the main feature. The global config uses the same home directory, so that all agents share one slot count and one set of ceilings. `XDG_STATE_HOME` is not used, for the same reason, and the documentation says so.

**Finding the home directory.** The Linux release binaries are linked statically with musl, whose `getpwuid_r` reads only `/etc/passwd`. It cannot see users from LDAP, SSSD or `systemd-homed`, and a container may run with a UID that no database knows. The order is:

1. `RUNLEASH_STATE_DIR` and `RUNLEASH_CONFIG`, each for its own path. If both are set, no home directory is needed.
2. `getpwuid_r` for the effective user ID.
3. On Linux only, `/usr/bin/getent passwd <uid>`, run by absolute path with an empty environment and a 300 ms limit. It is part of the system's own libc and therefore sees LDAP and SSSD users. A missing program, an error or a timeout moves on to the next step.
4. `$HOME`, if it is an absolute path to an existing directory. This prints one warning on stderr and adds `home_from_env` to `degraded` in `check` and `status`, because agents with different `HOME` values would then use separate queues. The warning recommends setting `RUNLEASH_STATE_DIR`.
5. Otherwise the command exits with 125 and names both variables. The hook stays silent and exits with 0. If only `RUNLEASH_STATE_DIR` is set, the command continues without a global config file and prints a warning.

All processes of one user on one machine normally stop at the same step, so they share one queue.

- The directory has mode `0700` and must be owned by the current user. It is created on first use by `run` and `prune --apply`.
- Locks work per user. Two user accounts have separate queues.
- If the filesystem does not support `flock`, `run` exits with 125 and names the variable to change. Known network filesystems cause a warning.
- An agent sandbox may block writes to this directory. `run` then exits with 125 and explains which path to allow. It must not start the workload without limits.

### 3.8 `runleash hook`

#### 3.8.1 Behavior

`runleash hook pre-tool-use` reads one JSON object from stdin, decides whether the shell command is heavy, and writes either nothing or one JSON object to stdout. It never runs the command and never waits for capacity.

| Mode | Heavy command that is not wrapped | Anything else |
| --- | --- | --- |
| `steer` (default) | Deny, with the exact `runleash run` command to use | No output |
| `observe` | No decision. Logs the match locally. For Claude Code, adds a short context note. | No output |
| `off` | No output | No output |

Silence means "no opinion", so the agent's normal permission flow applies. v0.1 never returns `allow`.

#### 3.8.2 Input

Both agents send these fields, among others. Unknown fields must be ignored.

```json
{
  "session_id": "abc123",
  "cwd": "/home/dev/project",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {
    "command": "npm test",
    "description": "Run test suite",
    "timeout": 120000,
    "run_in_background": false
  },
  "tool_use_id": "toolu_01ABC"
}
```

Only `hook_event_name`, `tool_name`, `tool_input.command` and `cwd` are used. A tool other than `Bash` produces no output. Input is limited to 1 MiB, and larger input is ignored.

#### 3.8.3 Output

`steer` mode, for both agents:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "Heavy command. Run it through the shared queue instead: runleash run --shell -- 'npm test'. It may wait for a slot, so use a long tool timeout or run it in the background. Do not start it twice."
  }
}
```

`observe` mode, for Claude Code only:

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "additionalContext": "runleash: this looks like a heavy command. Prefer: runleash run --shell -- 'npm test'"
  }
}
```

For Codex, `observe` writes only to the local log. The original command is placed in one single-quoted shell word, with embedded single quotes escaped. A round-trip property test must prove that the shell recovers the original bytes.

The agent then sends the wrapped command as a new tool call, which goes through the agent's own permission checks. The hook recognizes it and stays silent, so there is no loop.

#### 3.8.4 Classification

The classifier is a small lexer for quotes, escapes, comments and the operators `;`, `&&`, `||`, `|`, `&` and newline. It does not expand or evaluate anything.

1. Split the command into simple commands.
2. Remove leading assignments and transparent prefixes, together with the prefix's own options, until none is left. The table below lists them. If a prefix has an option that is not in the table, stop and treat the simple command as light.
3. Match the program and its first arguments against the built-in list and `extra_heavy`. `never_heavy` wins.
4. Skip a simple command that, after step 2, starts with `runleash run`, comparing the program by base name so that an absolute path also counts. Other `runleash` commands are light.
5. If any remaining simple command is heavy, the whole string is heavy. For example, `runleash check && cargo test` is heavy. If the suggested wrapper then contains an inner `runleash run`, nested mode handles it.

Transparent prefixes. A program is compared by base name, so `/usr/bin/env` and `.venv/bin/python` also match.

| Prefix | Options that are skipped |
| --- | --- |
| `env` | `-i`, `-u NAME`, `--unset=NAME`, `-C DIR`, and assignments. `-S` is not analyzed. |
| `time`, `nohup` | `-p` for `time` |
| `nice` | `-n N`, `-N`, `--adjustment=N` |
| `timeout`, `gtimeout` | `-k D`, `-s SIG`, `--kill-after=D`, `--signal=SIG`, `--foreground`, `--preserve-status`, `-v`, then the duration |
| `command` | `-p`. With `-v` or `-V` it is a lookup and light. |
| `npx`, `bunx`, `pnpm exec`, `yarn exec` | `-y`, `--yes`, `--no-install`, `-p PKG`, `--package=PKG`, `--` |
| `uv run` | `--extra X`, `--group X`, `--with X`, `--package X`, `--project X`, `--directory X`, `--env-file X`, `-p X`, `--python X`, their `=` forms, `--all-extras`, `--all-groups`, `--dev`, `--no-dev`, `--frozen`, `--locked`, `--no-sync`, `--isolated`, `-q`, `--`. With `-m MODULE`, the module is the program. |
| `poetry run` | None |
| `python`, `python3`, `python3.12` and similar (`python[0-9.]*`) | `-u`, `-B`, `-I`, `-E`, `-s`, `-O`, `-W X`, `-X X`, then `-m MODULE`, where the module is the program. Without `-m` the command is light. |

Built-in list:

- `cargo build|test|check|clippy|doc|bench|nextest`
- `npm|pnpm|yarn|bun` with `test` or `run` plus a script named `test`, `build`, `lint`, `typecheck` or `check`, including suffixes such as `test:unit`
- `jest`, `vitest`, `playwright test`, `cypress run`, `tsc`, `eslint`, `webpack`, `next build`, `vite build`, `turbo run`, `nx run-many`, `node --test`
- `pytest`, `tox`, `nox`, `mypy`
- `go build|test|vet`, `cmake --build`, `bazel build|test`
- `make` and `gmake` with no target, or with at least one of the targets `all`, `build`, `test`, `tests`, `check`, `lint`, `typecheck`, `bench`, `coverage` and `ci`, including suffixes such as `test-unit`
- `ninja`, `mvn`, `gradle` and `./gradlew`, unless every target or goal is one of `clean`, `help`, `tasks`, `dependencies`, `projects` and `properties`

Other `make` targets, such as `clean`, `help`, `fmt`, `format`, `dev`, `serve`, `watch` and any name that is not in the list, are light. Targets are found after skipping options with their values (`-C DIR`, `-f FILE`, `-j N`) and `NAME=value` arguments. A dry-run or query flag makes these tools light: `-n`, `--dry-run`, `--just-print`, `--recon`, `-q` or `--question` for `make`, also inside a short group such as `-nB`, `-n` or `-t` for `ninja`, and `--dry-run` or `-m` for `gradle`.

Watch modes, development servers, and `--help` or `--version` calls are never heavy, for any program in the list. Heredocs, command substitutions and unbalanced quotes are not analyzed. If a heavy match depends on such a part, the hook stays silent.

A missed heavy command is acceptable, because the user can add it. A wrongly denied light command is worse, because it interrupts work. The test corpus must weight errors accordingly.

#### 3.8.5 Why v0.1 does not rewrite commands

Both agents let a hook replace the command, but the effects on permissions differ:

- Codex accepts a replacement only together with `allow`, which also approves the call. A resource tool must not approve commands.
- Claude Code evaluates its permission rules against the replaced command. An existing rule for `npm test` would stop matching. A broad rule for `runleash run` would approve any command placed behind it.

`steer` costs one extra model turn and leaves permission decisions alone. The documentation must warn users not to allow `runleash run` with a wildcard, and should show narrow rules such as the exact wrapped test command. v0.2 can add an opt-in rewrite for Claude Code that returns the new input without a decision.

#### 3.8.6 Installation and failure behavior

`runleash hook print-config --agent claude` prints a snippet for `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/homebrew/bin/runleash hook pre-tool-use --agent claude",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

For Codex it prints the same structure with `--agent codex` for `~/.codex/hooks.json`, and tells the user to review and trust the hook with `/hooks`.

**The printed path.** The command uses an absolute path, because hooks may run with a different `PATH`. It must also survive an upgrade. `std::env::current_exe()` can return a versioned location such as `/opt/homebrew/Cellar/runleash/0.1.0/bin/runleash`, which `brew upgrade` deletes. `print-config` therefore picks the path as follows:

1. If `argv[0]` contains a slash, make it absolute without resolving symlinks. Otherwise search `PATH` for it, also without resolving the last component.
2. Accept the result only if it leads to the same file (`FileId`) as `current_exe()`. Otherwise use `current_exe()`.
3. If the result is inside a `Cellar` directory, use `<prefix>/bin/runleash` when that leads to the same file.
4. If the path still contains a version directory (`Cellar` or `/nix/store`), print a warning that the snippet must be renewed after each upgrade.
5. If the path has any character outside `A-Z a-z 0-9 _ @ % + = : , . / -`, quote it as one single-quoted shell word. Then encode the whole command as a JSON string.

**The hook entry point.** Invariants H1 and H2 depend on the first lines of `main`, so milestone 0 must include them:

1. `main` reads `std::env::args_os()` before it calls `clap`. It skips global options and their values, up to the first `--`, and looks for the first token that is a subcommand name. An unknown option is skipped without a value. If the subcommand is `hook`, and the next token is not `print-config`, `--help` or `-h`, the hook path is taken. A call such as `runleash --bad hook pre-tool-use` or `runleash hook pre-tool-usee` therefore never reaches `clap`.
2. The hook path starts a watchdog thread first. If the thread cannot be started, it exits with 0 at once. After 1 second, the watchdog ends the process with `_exit(0)`. It does not use `process::exit`, which runs cleanup code that could wait for a lock.
3. `SIGPIPE` is ignored, and the rest runs inside `panic::catch_unwind`. The release profile must keep `panic = "unwind"`.
4. Reading stdin, loading config and checking directories can all block, for example on a network filesystem. They need no timeouts of their own, because the watchdog covers them.
5. The output is built completely in memory and written with one call. An atomic flag decides who goes first, the writer or the watchdog, so the watchdog cannot cut a denial in half. Once writing has started, the watchdog waits 250 ms more and then exits. If the output would be larger than 8 KiB, the hook stays silent. This fits in a pipe buffer on both systems, so the write does not block.
6. Every path out of this function uses exit code 0.

Failure behavior:

- Malformed input, bad arguments, a config error, a panic or a slow filesystem leads to exit 0, no stdout and at most one line on stderr. The tool call then proceeds.
- The target is under 20 ms.
- Before denying, the hook checks that `runleash run` could use the state directory. If the directory exists, it must be owned by the user and writable. If it does not exist, as on a first run, its nearest existing ancestor must be writable. The hook does not create it. If the check fails, the hook stays silent rather than leaving the agent with no way forward.
- That check cannot see the agent's sandbox. Agents can run hooks outside the sandbox that they use for shell commands, so the state directory may be writable for the hook and not for the wrapped command. `print-config` therefore also prints the two directories that a sandbox must allow for writing: the state directory (by default `~/.local/state/runleash`) and the resolved temp root (`/private/tmp` on macOS, usually `/tmp` or `/var/tmp` on Linux). `docs/agents.md` must show how to allow them for each supported agent, for Seatbelt and for Landlock, and tell the user to test it by having the agent run `runleash run -- true` once.
- If `run` cannot write there, its exit 125 message names the blocked path and says that the user can allow it or set `hook.mode = "observe"`.
- Agent documentation describes hooks as guardrails with incomplete coverage. `runleash` must describe its hook the same way.

#### 3.8.7 Agent tool timeouts

Claude Code's shell tool defaults to a 2 minute timeout and a 10 minute maximum, and waiting in the queue counts against it. The documentation and the `steer` message therefore recommend a long timeout or background execution. If the harness kills `runleash run` anyway, the guardian removes the workload (section 4.6).

For agents without a supported hook, the documentation provides this text for their instruction file:

```text
Run test suites, builds, linters over the whole project and type checks with `runleash run -- COMMAND`.
It may print "waiting for a slot". That is normal: do not cancel it or start it again.
Exit 75 means it never started, so retry later. Exits 121 to 124 are resource limits, not test failures.
```

---

## 4. Cross-platform system architecture

### 4.1 Overview

```text
 agent or terminal
        |
        v
 +--------------------+  registers, updates   +--------------------+
 | supervisor         | --------------------> | guardian           |
 | runleash run       |   pipe (EOF = died)   | own session        |
 | queue, relay,      |                       | shares slot lock   |
 | sampler, receipt   |                       | cleans up if alone |
 +--------------------+                       +--------------------+
        | pipes, signals
        v
 +--------------------------------------------+
 | workload: own session and process group    |
 | leader, workers, tracked escapees          |
 +--------------------------------------------+
```

The supervisor uses threads and no async runtime: one main loop, one relay per output stream, one signal listener, one writer for the guardian pipe and one thread that waits for the guardian to exit. All policy decisions happen in the main loop, which receives events over a channel. This makes the governor a state machine that can be tested without processes.

### 4.2 Trait boundaries

These traits live in `runleash-core`. Implementations live in `runleash-sys`, and fakes live in `runleash-testkit`.

```rust
/// Identifies a process across PID reuse.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcId {
    pub pid: i32,
    /// Platform start time. Compare for equality only.
    /// None means the OS withheld it. Such a process must never be signalled individually.
    pub start: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct ProcInfo {
    pub id: ProcId,
    pub ppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub uid: u32,
    pub name: OsString,
    pub zombie: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct MemorySample {
    pub physical_now: u64,
    /// Set only when the OS reports a peak in the same unit as physical_now.
    pub lifetime_peak: Option<u64>,
    pub degraded: bool,
}

pub enum ProbeError {
    /// The process exited or its PID now belongs to another process.
    Gone,
    Denied,
    Other(io::Error),
}

/// Kernel identity of a pipe, comparable between processes.
/// Linux: device and inode of the pipe. macOS: `pipe_handle` of the write end, with device 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct PipeId {
    pub device: u64,
    pub id: u64,
}

pub enum RunMarker {
    Value(OsString),
    /// The environment was read and has no marker.
    Absent,
    /// The environment was withheld or empty. This proves nothing.
    Unreadable,
}

pub trait ProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>>;
    fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError>;
    /// Best effort. An empty environment must be reported as Unreadable, never as Absent.
    fn run_marker(&self, id: ProcId) -> RunMarker;
    /// True if the process has one of these pipes open. Works for Apple's own binaries.
    fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError>;
    /// Executable path and arguments, for agent matching.
    fn command(&self, id: ProcId) -> Option<CommandLine>;
}

pub struct CommandLine {
    pub exe: Option<PathBuf>,
    pub args: Vec<OsString>,
}

pub trait MemoryProbe {
    fn name(&self) -> &'static str;
    fn sample(&self, id: ProcId) -> Result<MemorySample, ProbeError>;
}

pub trait ProcessControl {
    fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()>;
    /// Must verify identity before sending.
    fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError>;
}

pub enum PressureReading {
    /// macOS level.
    Level(PressureLevel),
    /// Linux PSI avg10 values, in percent.
    Psi { some: f32, full: f32 },
}

pub enum PressureLevel { Normal, Warning, Critical }

pub struct SwapReading {
    pub total: u64,
    pub used: u64,
}

pub enum ScopeKind {
    Host,
    /// Linux only: a cgroup v2 directory with a finite memory limit.
    Cgroup(PathBuf),
}

/// One memory domain. A failed or missing sensor is None and is named in `degraded`.
pub struct MemoryScope {
    pub kind: ScopeKind,
    pub total: u64,
    /// Always None on macOS, which has no comparable value.
    pub available: Option<u64>,
    pub pressure: Option<PressureReading>,
    pub swap: Option<SwapReading>,
    pub degraded: Vec<&'static str>,
}

pub trait SystemProbe {
    /// The host is always first. Linux adds each finite cgroup v2 limit that applies.
    fn memory_scopes(&self) -> io::Result<Vec<MemoryScope>>;
    /// The smallest total of all scopes. Default sizes are derived from it.
    fn total_memory(&self) -> io::Result<u64>;
    fn disk_free(&self, path: &Path) -> io::Result<u64>;
}

pub trait HandleProbe {
    /// One pass over all processes, matched against all roots.
    fn users_of(&self, roots: &[PathBuf]) -> io::Result<HandleReport>;
}

pub struct HandleReport {
    pub uses: Vec<HandleUse>,
    pub unreadable: Vec<ProcInfo>,
}

pub trait Clock {
    fn monotonic(&self) -> Duration;
    fn utc(&self) -> SystemTime;
    fn sleep(&self, duration: Duration);
}
```

```rust
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FileId {
    pub device: u64,
    pub inode: u64,
}

pub enum FileKind { Regular, Directory, Symlink, Other }

/// Result of a stat that did not follow a symlink.
pub struct EntryStat {
    pub id: FileId,
    pub kind: FileKind,
    pub mode: u32,
    pub uid: u32,
    pub size: u64,
    pub allocated_bytes: u64,
    pub links: u64,
    pub mtime_ns: i128,
}

pub enum ReadError {
    NotFound,
    /// A symlink, FIFO, socket, device or directory.
    NotRegular,
    TooLarge,
    Other(io::Error),
}

pub trait SafeFs {
    type Dir;
    fn open_root(&self, path: &Path) -> io::Result<Self::Dir>;
    fn open_dir_beneath(&self, root: &Self::Dir, relative: &Path) -> io::Result<Self::Dir>;
    fn identity(&self, dir: &Self::Dir) -> io::Result<FileId>;
    /// Names only, without `.` and `..`. The caller stops when it has seen enough.
    fn read_dir(&self, dir: &Self::Dir, visit: &mut dyn FnMut(&OsStr) -> ControlFlow<()>) -> io::Result<()>;
    fn lstat_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<EntryStat>;
    fn read_link_at(&self, dir: &Self::Dir, name: &OsStr) -> io::Result<PathBuf>;
    fn read_regular_file_capped(&self, dir: &Self::Dir, name: &OsStr, max_bytes: usize) -> Result<Vec<u8>, ReadError>;
    /// Resolved path and the FileId of the path and each ancestor (section 3.5.3).
    fn resolve(&self, path: &Path) -> io::Result<ResolvedPath>;
    /// Mount points at or below the directory. Empty on macOS, where the device number is enough.
    fn mounts_beneath(&self, dir: &Self::Dir) -> io::Result<Vec<PathBuf>>;
    fn sync_dir(&self, dir: &Self::Dir) -> io::Result<()>;
    fn rename_exclusive(&self, parent: &Self::Dir, from: &OsStr, to: &OsStr) -> io::Result<()>;
    fn remove_tree(&self, parent: &Self::Dir, name: &OsStr, expected: FileId) -> io::Result<()>;
}

pub struct ResolvedPath {
    pub path: PathBuf,
    /// The path itself first, if it exists, then each ancestor up to the root.
    pub ids: Vec<FileId>,
}

pub trait GitInspector {
    /// Verifies the links between directory, `.git` and common directory (section 3.5.6).
    /// Every other method requires a successful call for the same repository first.
    fn verify_identity(&self, worktree: &Path) -> Result<RepoIdentity, GitError>;
    fn worktrees(&self, repo: &Path) -> Result<Vec<WorktreeInfo>, GitError>;
    fn status(&self, worktree: &Path) -> Result<StatusReport, GitError>;
    fn tracks_files_in(&self, worktree: &Path, dir: &Path) -> Result<bool, GitError>;
    fn head_is_pushed(&self, worktree: &Path) -> Result<bool, GitError>;
    /// Tips reachable only from the worktree's reflog or per-worktree refs.
    fn unprotected_tips(&self, worktree: &Path) -> Result<Vec<ObjectId>, GitError>;
    fn create_rescue_ref(&self, repo: &Path, name: &str, tip: &ObjectId) -> Result<(), GitError>;
    fn remove_worktree(&self, worktree: &Path) -> Result<(), GitError>;
}

/// Lets the reaper ask which directories active runs and waiters use.
pub trait LiveRuns {
    fn working_directories(&self) -> io::Result<Vec<PathBuf>>;
}

/// Durable, append-only. Returns only after the record is synced.
pub trait Journal {
    fn append(&mut self, record: &JournalRecord) -> io::Result<()>;
    fn unfinished(&self) -> io::Result<Vec<JournalRecord>>;
}
```

`SafeFs` is used by the reaper and also by the governor, for temp directory removal. `WorktreeInfo`, `RepoIdentity`, `StatusReport`, `GitError` and `JournalRecord` carry the facts listed in sections 3.5.5 to 3.5.8. Milestone 0 must fix their fields. Pure policy functions take readings as arguments and perform no I/O, for example:

```rust
pub fn decide_capacity(readings: &Readings, policy: &CheckPolicy) -> Verdict;
pub fn decide_limits(state: &RunState, sample: &TreeSample, policy: &RunPolicy) -> Option<LimitReason>;
pub fn next_reap_step(state: &ReapState, alive: &[ProcId], now: Duration) -> ReapAction;
```

### 4.3 macOS implementation

| Need | API | Notes |
| --- | --- | --- |
| Memory of one process | `proc_pid_rusage(pid, RUSAGE_INFO_V4, ...)` | `ri_phys_footprint` is the current value and `ri_lifetime_max_phys_footprint` is the peak. Footprint includes compressed and swapped dirty memory and excludes clean file-backed pages. This is why it is better than resident size on a machine that is swapping. |
| Process identity | `proc_pidinfo(PROC_PIDTBSDINFO)` | Start time from `pbi_start_tvsec` and `pbi_start_tvusec`, combined into microseconds. The call is denied for processes of other users. Their `start` is `None`. |
| Enumeration | `proc_listpids(PROC_ALL_PIDS)`, then `PROC_PIDT_SHORTBSDINFO` for each, then `PROC_PIDTBSDINFO` for the start time | The short form gives parent, group, user, state and name, and also works for other users. A `sudo` child is therefore seen and reported. Pass a non-zero `arg` to both calls, since they otherwise report a zombie as missing. Session comes from `getsid`, which may fail for a zombie. Retry with a larger buffer if the returned size fills it. |
| Pressure | `sysctlbyname("kern.memorystatus_vm_pressure_level")` | 1 normal, 2 warning, 4 critical. Any other value is a sensor failure. |
| Swap | `sysctlbyname("vm.swapusage")` into `xsw_usage` | Read the struct. Do not parse the output of the `sysctl` command. |
| Total memory | `sysctlbyname("hw.memsize")` | |
| Disk | `statfs` | Use blocks available to the user (`f_bavail`), not total free blocks |
| Environment marker | `sysctl(KERN_PROCARGS2)` | Works only for some programs. See below. |
| Pipe identity | `PROC_PIDLISTFDS`, then `proc_pidfdinfo(PROC_PIDFDPIPEINFO)` | `pipe_handle` is the same value in every process that holds the same end of a pipe. Works for the user's own processes, including Apple's binaries. |
| Exclusive rename | `renameatx_np(..., RENAME_EXCL)` | |

**The environment of Apple's binaries cannot be read.** For programs that ship with macOS, `KERN_PROCARGS2` returns success with the arguments and **no environment**. There is no error to notice. This was measured on macOS (Darwin 27.2, arm64) for processes of the same user:

| Program | Environment returned |
| --- | --- |
| `/bin/sleep`, `/bin/sh`, `/bin/bash`, `/usr/bin/git`, `/usr/bin/python3` | None |
| Homebrew `node` and `python3` | Complete |

Other Apple tools such as `make`, `clang`, `swift` and `xcodebuild`, and third-party programs with a restricted hardened runtime, must be expected to behave like the first row. A shell is the most common leader of a workload, so no safety or cleanup rule on macOS may depend on the marker alone. An empty environment is `RunMarker::Unreadable`. Section 4.5 defines the evidence that is used instead.

The same measurement confirmed the replacement. A `/bin/sleep` started by `/bin/sh` still reported the session ID and the `pipe_handle` of the run after the shell and the reader of the pipe were gone.

Open handles for a set of roots:

1. List processes of the current user with `proc_listpids(PROC_UID_ONLY)`.
2. Read the working directory and root with `PROC_PIDVNODEPATHINFO`.
3. Read the executable with `proc_pidpath`.
4. List descriptors with `PROC_PIDLISTFDS`, then resolve vnodes with `proc_pidfdinfo(PROC_PIDFDVNODEPATHINFO)`.
5. Walk memory mappings with `PROC_PIDREGIONPATHINFO`. This step is required. A loaded extension module keeps its mapping after its descriptor is closed.

Paths are compared by component, never by string prefix, and the roots are fully resolved first. `proc_listpidspath` is not used, because it matches one file or one volume and not a subtree. When `lsof` is installed, integration tests compare the native result with `lsof -nP -Fpcftn`. The product does not need `lsof` at run time.

### 4.4 Linux implementation

| Need | API | Notes |
| --- | --- | --- |
| Memory of one process | `/proc/<pid>/smaps_rollup` | See the formula and the error rules below |
| Process identity | `/proc/<pid>/stat`, field 22 | Parse after the last `)`, because the name can contain spaces and parentheses. State records also store `/proc/sys/kernel/random/boot_id`. |
| Enumeration | One pass over numeric entries in `/proc` | An entry that vanishes during the pass is skipped |
| Pressure | `/proc/pressure/memory`, and `memory.pressure` for each cgroup scope | `some` and `full`, field `avg10` |
| Available memory and swap | `/proc/meminfo`, and the cgroup files below | `MemAvailable`, `MemTotal`, `SwapTotal`, `SwapFree` |
| Disk | `statvfs` | `f_bavail` |
| Environment marker | `/proc/<pid>/environ` | Readable for the user's own dumpable processes. An empty file is `Unreadable`. |
| Pipe identity | `stat` of `/proc/<pid>/fd/<n>` | Device and inode of the pipe |
| Safe signalling | `pidfd_open` and `pidfd_send_signal` | Open the descriptor, verify the start time, then send. If the calls are unavailable, verify and use `kill`. |
| Exclusive rename | `renameat2(..., RENAME_NOREPLACE)` | A filesystem without support causes a refusal |

Memory formula:

```text
if Pss_Anon and Pss_Shmem are present (Linux 5.3+):
    physical_now = Pss_Anon + Pss_Shmem + SwapPss
else:
    physical_now = Pss + SwapPss, with degraded = true
```

`Pss` divides shared pages among the processes that map them, so adding it across a tree does not count them twice. `Pss` also includes clean file-backed pages, which the kernel can drop at any time. A program that maps a large read-only dataset would otherwise be killed for page cache. Leaving out `Pss_File` also brings the meaning close to the macOS footprint. The receipt names the probe in use, `linux-pss-anon-shmem-swap` or `linux-pss-swap`.

Other details:

- **Every sample takes a full reading by default.** Reading `smaps_rollup` walks page tables and can be slow for very large processes, so one exception is allowed. The sampler also adds `VmRSS + VmSwap` from `/proc/<pid>/status` on every sample. This cheap estimate is normally an upper bound for the tree. The full reading may be skipped only if **all** of these hold:
  - The last full reading of the whole tree took more than 25 ms.
  - The run is older than 1 second, and the last full reading is less than 2.5 seconds old.
  - The estimate is below 60 percent of the cap.
  - The estimate has moved by less than 5 percent of the cap since the last full reading, and the set of processes is the same.

  A sudden jump therefore causes a full reading in the same sample, and the growth rate in section 3.3.7 always compares two full readings. The receipt's peak uses only full readings. In the skipped case it can be too low by about 5 percent of the cap.
- **Processes that are exiting.** Zombies (state `Z` or `X`) are skipped before the probe. A process can still lose its memory map between the two steps. The kernel then reports `ESRCH` or `ENOENT`, or returns an empty file with **no error**. All three are `ProbeError::Gone`. A parser that treated 0 bytes as malformed would stop healthy runs with `MEMORY_PROBE`. Text that is not empty but lacks the expected fields is `ProbeError::Other`. Missing `VmRSS` lines in `status` are handled like an empty file.
- `VmHWM` counts shared and file pages, so it is not a peak in the same unit. `lifetime_peak` is `None` on Linux.
- If `smaps_rollup` returns a permission error, as it does for non-dumpable processes, `VmRSS + VmSwap` is used and marked degraded.
- The supervisor sets `PR_SET_CHILD_SUBREAPER` before it starts the workload. Orphaned descendants are then adopted by the supervisor rather than by PID 1. A double fork therefore cannot leave the tree while the supervisor lives. The supervisor must wait for these adopted children.

**cgroup v2 readings.** These give the memory scopes for `check` (section 3.4). They are read-only and need no delegation.

1. Read the line `0::<path>` in `/proc/self/cgroup` and find the `cgroup2` mount in `/proc/self/mountinfo`. Its root field and the path give the process's directory. In a container with a cgroup namespace, this is usually `/sys/fs/cgroup` itself. If the path is outside the visible mount, use the mount root.
2. Walk from that directory up to the mount root. In each directory, `limit = min(memory.max, memory.high)`, where the text `max` means no limit. A directory with a finite limit below `MemTotal` is a scope. Limits apply to all descendants, so a parent can be the tighter one.
3. For each scope: `total = limit`, and `available = limit - (memory.current - inactive_file)`, not below 0 and not above the host's `MemAvailable`. `inactive_file` from `memory.stat` is page cache that the kernel can drop easily.
4. Pressure comes from `memory.pressure` in the same directory. If PSI is off, the available-memory rule is used alone and `degraded` says so.
5. Swap: `total = min(memory.swap.max, SwapTotal)` and `used = memory.swap.current`. A `memory.swap.max` of 0 is a scope without swap. If the files are missing, the host's values are used.

A scope that cannot be read is a sensor failure and not a missing limit.

Open handles are found by reading `/proc/<pid>/cwd`, `root`, `exe`, `fd/*` and `maps` for each process of the current user. The suffix ` (deleted)` is removed before comparison. Device and inode of the link target are compared where available, which also covers bind mounts.

**cgroup v2 (v0.2).** A `CgroupProbe` will implement `MemoryProbe` for a whole run by using `memory.current`, `memory.peak` and `memory.max` in a delegated cgroup, and `cgroup.kill` for the reap. v0.1 reads limits for `check` and default sizes only. It creates no cgroups and enforces nothing through them. The receipt's `probe` field already allows for it.

### 4.5 Tracking the process tree

On each sample, the tracker takes one snapshot and extends a set of `ProcId` values with every process that:

1. Is in the leader's process group or session, or
2. Has a tracked process as its parent, applied until nothing changes, or
3. Was tracked before and still has the same identity, wherever it has moved since, or
4. Carries this run's `RUNLEASH_RUN_ID`. This rule runs once per second, once before the reap and once after it. It has no effect for programs whose environment is unreadable, which includes Apple's own binaries (section 4.3), or
5. On Linux, is a direct child of the supervisor, other than the guardian and any child that existed before the workload started. These are orphans that the subreaper adopted.

Rule 3 keeps a process that called `setsid`, provided one sample saw it before its parent exited. Rule 5 is what makes the subreaper useful, because adoption alone does not add a process to the set. Adopted children are waited for by specific PID. A call that waits for any child would also collect the leader's zombie, which section 5.2 needs.

**New processes are recorded at once.** When a sample finds processes that are not yet in the set, the supervisor sends their identities to the guardian and replaces `run.json` in that same sample. This shortens the time in which a process is known only to a supervisor that may be killed.

**Confirming the session without the supervisor.** While the supervisor lives, the leader's zombie reserves its PID (section 5.2). The guardian and a later cleaner do not have that protection. Before they signal the recorded group or add its members to the set, they must confirm that the session with the leader's PID, `P`, is still the one from this run. The checks use the same boot ID and are made in this order:

| Finding | Conclusion |
| --- | --- |
| Process `P` exists with the recorded start time | Confirmed |
| Process `P` exists with a different start time | **Not ours.** Neither kernel reuses a PID while a group or session with that number exists, so the old session has ended. Never signal the group. |
| `P` does not exist, and a member of session `P` is a stored identity with a matching start time | Confirmed |
| `P` does not exist, and a member of session `P` holds the write end of one of the run's output pipes | Confirmed. This needs no environment and works for Apple's binaries. |
| `P` does not exist, and a member of session `P` carries the marker | Confirmed |
| None of these | Not confirmed. Signal only stored identities that still match. List the members under `survivors` as `unverified`, and add the `SESSION_UNCONFIRMED` warning. |

One confirmed member is enough for the whole session. A process cannot join an existing session, it can only be born into it, so every member descends from the leader. After confirmation, all members of session `P` are added to the set, including those in other process groups, and rules 2 and 3 apply as usual.

A pipe is evidence only for a process **inside** session `P`. It must never add a process from another session, because programs such as terminal multiplexers pass their output descriptors to a server that was already running.

**Escaped processes.** A process in another session is signalled only if it is a stored identity with a matching start time, a descendant of one, or a carrier of the marker. On macOS, an escaped Apple binary that no sample saw cannot be recognized (section 5.2).

A tracked process with no start time cannot be sampled or signalled individually. It counts as a denied probe.

Rule 2 must not apply to parent PID 1 or to a tracked PID whose start time has changed.

The supervisor and the guardian are never members of the set, and code that signals must assert this.

### 4.6 Guardian

Agent harnesses often enforce a tool timeout by sending `SIGKILL` to a process group. The workload is in its own session, so without extra protection it would survive with nobody enforcing its limits. The guardian prevents this.

- It is a child of the supervisor and the same binary, started as a hidden subcommand, in its own session, with stdin, stdout and stderr on `/dev/null`. An inherited output pipe would make the harness wait for it.
- It inherits exactly four descriptors: the read end of a control pipe from the supervisor, the write end of a one-shot ready pipe, and duplicates of the slot lock and `run.lock` descriptors. Each lock duplicate refers to the same open file as the supervisor's, so the lock is held until both processes have closed it. Nobody calls `LOCK_UN`, because that would release it for both.
- During setup it loads `run.json`, which already holds the temp directory's path, device and inode, the `keep_tmp` choice, the identities of the output pipes and the grace periods.
- After its setup is complete, the guardian writes one byte to the ready pipe and closes it. The supervisor waits up to 5 seconds. End of file or a timeout means that the guardian failed, and `run` exits with 125 before the workload starts. A successful `exec` alone does not prove readiness.
- The guardian ignores `SIGPIPE`, `SIGINT`, `SIGHUP`, `SIGQUIT` and `SIGTSTP`. `SIGTERM` ends it only while it is idle, which means before it has received a leader PID. Later it ignores `SIGTERM`, because leaving would remove the protection.

**Starting the workload.** `spawn.rs` uses a second one-shot pipe with close-on-exec, the `exec` result pipe:

1. In the forked child, before `exec`: call `setsid`, write the frame `LEADER <pid>` to the control pipe, set up descriptors, directory and signals, then call `exec`. All calls are async-signal-safe, and writes are repeated on `EINTR`. No moment exists in which the workload runs but the guardian does not know it. The control pipe is empty at this point, so any other write error is a setup failure.
2. If a step fails, the child writes a fixed 8-byte record, the stage (`setup` or `exec`) and `errno`, to the result pipe and calls `_exit(127)`.
3. The parent closes its write end and reads. End of file means that `exec` succeeded, because close-on-exec closed the pipe. A record with stage `exec` gives `SPAWN_FAILED`, with exit 127 for `ENOENT` and 126 otherwise. A record with stage `setup` gives `INTERNAL` and exit 125.
4. Only after this result does the supervisor send the leader's full identity, or `SPAWN_FAILED`, which makes the guardian forget the PID.

Rust's `Command::pre_exec` offers the same hook, but its error does not say which stage failed. If the implementer uses it, the stage must be reported separately.

**Control pipe.** Each message is one frame of at most 128 bytes, written with one `write` call. This is below `PIPE_BUF` on both systems (512 bytes on macOS), so a frame is written completely or not at all.

- The supervisor's end is non-blocking. Frames go into a queue in memory. The writer thread sends them and waits for `POLLOUT` when the pipe is full. The queue holds each live identity once, so it cannot grow without limit.
- **A full pipe is not a lost guardian.** `EAGAIN` is normal when the machine is swapping. A pipe can hold as little as 16 KiB on macOS, and a burst of forks fills it. The supervisor must never close the pipe because of `EAGAIN`. Closing it would look like the supervisor's death, and the guardian would kill a healthy workload.
- If the queue has not moved for 5 seconds, the supervisor adds the `GUARDIAN_STALLED` warning once, keeps the descriptor **open** and keeps trying. The identities are in `run.json` in any case.
- The guardian reads in a tight loop that only updates memory. It makes one other call there: on `LEADER`, it looks up and stores the start time. It does not read the process table, scan or write files until end of file.

**Loss of the guardian.** The supervisor must notice this even when the workload starts no new process and nothing is written. A dedicated thread blocks in `waitid(P_PID, guardian, WEXITED | WNOWAIT)` and sends an event to the main loop, which then collects the child. `EPIPE`, or `POLLERR` or `POLLHUP` while the writer thread waits for `POLLOUT`, is a second signal for the same event. It is not sufficient alone: on macOS, `poll` with no requested events was measured to report nothing when the reader had gone. The supervisor adds the `GUARDIAN_LOST` warning and continues. It does not start another guardian. For `POLLERR` to work at all, only the guardian may hold the read end, so the supervisor closes its copy after the fork.

**Normal finish.** The order is fixed:

1. The supervisor finishes the reap, removes the temp directory unless `--keep-tmp` is set, writes the receipt and sets the phase to `finished`.
2. It queues `DONE`, waits up to 5 seconds for the queue to empty, and closes the pipe.
3. The guardian exits on `DONE`. On end of file without `DONE`, it finds the phase `finished` and exits as well.
4. The supervisor waits for the guardian. If it has not exited after 5 seconds, for example because it is stopped, the supervisor kills it with `SIGKILL`. This is safe, because it is an uncollected child and the run is finished. The slot is then free.

**End of file without `DONE`.** The guardian does the following:

1. Check the phase files in forward order (section 3.3.3). If the phase is `finished`, **exit immediately**. Send no signal, delete nothing, and do not touch `receipt.json`. The supervisor had already done all of it.
2. Set the phase to `reaping`. Read `run.json` again and merge its identities, because frames that were still in the supervisor's memory are lost.
3. Run the full reap sequence on the stored identities, their descendants, the confirmed session (section 4.5) and the marker matches. Repeat the scan until it finds nothing or only survivors.
4. If `keep_tmp` is false, remove the temp directory with `SafeFs::remove_tree` and the recorded device and inode. If the identity differs, delete nothing and add `CLEANUP_FAILED`. If `keep_tmp` is true, leave it and record its path.
5. Write a receipt with outcome `supervisor_lost`, set the phase to `finished` and exit, which releases the slot. The `--receipt` path is not written.

Every writer publishes `receipt.json` with a no-replace rename. If a valid receipt exists already, because the supervisor died just after writing it, the guardian keeps it and only finishes the cleanup.

All pipe and lock descriptors have close-on-exec set. The guardian's start clears it only for the four descriptors it needs, in the child after the fork. The workload must not inherit any of them. The forked child may use the control and result pipes only until `exec` closes them. An inherited lock would keep the slot busy for as long as any stray process lives.

### 4.7 Safe filesystem operations

`SafeFs` provides descriptor-relative operations:

- `open_dir_beneath(root_fd, relative)` opens one component at a time with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`. It rejects `..`, absolute components and empty names.
- `rename_exclusive(parent_fd, from, to)` fails if the target exists.
- `read_dir`, `lstat_at` and `read_link_at` work relative to a directory descriptor and never follow a symlink.
- `read_regular_file_capped(dir_fd, name, max_bytes)` first requires a regular file from `lstat_at`, so that no device is opened. It then opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, checks with `fstat` that the descriptor is the same regular file, and reads at most `max_bytes + 1` bytes. `O_NONBLOCK` keeps a FIFO that was swapped in from blocking the open. One byte too many is `TooLarge`. The limit for `prune` is 1 MiB. The size from `stat` is not trusted.
- `remove_tree(parent_fd, name, expected_identity)`

`prune` must use these for everything it reads in a scanned tree. `std::fs::read`, `read_to_string` and `read_dir` are not allowed in `runleash-prune`, and a Clippy `disallowed-methods` rule enforces this.

`remove_tree` works as follows:

1. Open the directory without following symlinks. Compare device and inode with the expected identity. On Linux, also store the mount ID of the descriptor.
2. For each entry, call `fstatat` with `AT_SYMLINK_NOFOLLOW`.
3. For a directory, open it the same way. Check that the descriptor has the device and inode from step 2 and that the device is that of the root. On Linux, also check that its **mount ID** equals the root's. Then recurse, and remove it with `unlinkat` and `AT_REMOVEDIR`.
4. For anything else, including a symlink, `unlinkat` the entry itself. Targets are never opened.
5. Repair missing owner permissions once, as described below.

**Mount check on Linux.** A bind mount from the same filesystem has the same device number, so the device check cannot see it. If one appears inside the artifact after the scan, a deletion could continue in the mounted directory. The mount ID is read from the **open descriptor**, so there is no gap between the check and the use. Use `statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID)`, and also refuse a directory other than the root with `STATX_ATTR_MOUNT_ROOT`. `STATX_MNT_ID` needs Linux 5.8. If the returned mask does not contain it, read the `mnt_id` line of `/proc/self/fdinfo/<fd>`, which older kernels have. If neither works, refuse with `MOUNT_BOUNDARY`. The open root descriptor keeps its mount alive, so its ID cannot be reused meanwhile.

`mounts_beneath` reads `/proc/self/mountinfo`. It must decode the octal escapes `\040`, `\011`, `\012` and `\134` before it compares paths. It runs during the scan and again after the exclusive rename, before `DELETING` is written (section 3.5.7).

**Permission repair.** If a directory opened but an operation in it is denied, use `fchmod` on its descriptor. If the open itself is denied, as for mode `0000`, there is no usable descriptor. The new mode is always `(mode & 0o7777) | 0o700`.

- **Linux:**
  1. Open the entry with `O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`. `O_DIRECTORY` makes a symlink or a regular file fail.
  2. Call `fstat` on this descriptor. Require a directory, the expected device, the current user as owner, the device and inode from step 2 above (for the root, the expected identity), and the root's mount ID.
  3. Only then call `chmod` on `/proc/self/fd/<n>`. If `/proc` is not available, use `fchmodat2` with `AT_EMPTY_PATH` (Linux 6.6). If that is missing too, refuse.
  4. Open the directory for reading with `openat(<n>, ".")`. This reaches the same inode, whatever the name now points to.
- **macOS:** no descriptor can be opened for such a directory, not even with `O_EVTONLY`, so the change has to go through the name.
  1. Immediately before the change, call `fstatat(parent_fd, name, AT_SYMLINK_NOFOLLOW)`. Require a directory, the expected device, the current user as owner, and the device and inode from step 2 above or the expected identity.
  2. Call `fchmodat(parent_fd, "<name>/", mode, AT_SYMLINK_NOFOLLOW_ANY)`, with the trailing slash. This form fails with `ENOTDIR` for a regular file and with `ELOOP` for a symlink. A hard link to a private key that is swapped in after the check is therefore not changed. If the system rejects the flag with `EINVAL`, use the plain name with `AT_SYMLINK_NOFOLLOW`. Never combine a trailing slash with `AT_SYMLINK_NOFOLLOW`, because that follows a symlink.
  3. Open the directory and check device and inode again. If they differ, stop and refuse.

  Another directory of the same user could still be swapped in between the first two steps. It would gain owner permissions, but step 3 prevents any deletion in it.

The traversal uses an explicit stack and a bounded number of open descriptors. When it must close and reopen an ancestor, it checks the identity again. It never changes the process working directory.

---

## 5. Core invariants and edge cases

### 5.1 Invariants

Each invariant needs at least one test that names its number.

| ID | Invariant |
| --- | --- |
| R1 | At most `slots.count` workloads hold slots at the same time for one user |
| R2 | A slot is released only after the reap has finished or been reported as incomplete |
| R3 | `runleash` signals only identities or groups that belong to its own run |
| R4 | The workload never starts without an active guardian and a slot, except in nested mode |
| R5 | Every started run ends with a receipt, or with the receipt on stderr if storage fails |
| R6 | A limit stop is never reported as an ordinary workload failure |
| R7 | The private temp directory is removed on every path unless `--keep-tmp` is set |
| P1 | A dry run changes nothing outside the state directory |
| P2 | Nothing outside the requested roots is deleted, whatever happens to the paths or mounts during the run. The final `git worktree remove` is the documented exception (section 3.5.8). |
| P3 | No artifact with tracked files is deleted, no worktree with unsaved or unpushed work is deleted, and commits found only in a worktree's own records are kept by a rescue ref |
| P4 | An incomplete check causes a refusal |
| P5 | A saved plan can only narrow what is deleted |
| H1 | The hook never exits with 2 and never returns `allow` |
| H2 | A hook failure never blocks a tool call |

### 5.2 Process edge cases

**PID reuse.** A PID alone is never an identity. Stored PIDs are paired with a start time and checked before use. For the leader, the supervisor watches for exit with `waitid(..., WEXITED | WNOWAIT)` and leaves it as a zombie until its process group is empty. A zombie keeps its PID reserved, so `killpg` cannot reach an unrelated group. The guardian and the cleaner have no such protection and use the session check in section 4.5 instead. On macOS a small gap remains between the identity check and `kill` for processes outside the group. The gap is only microseconds long, but it cannot be closed with public APIs.

**The leader exits first.** Reaping depends on the tracked set (section 3.3.8). The output relays must not wait for end of file at this point, because a background child can hold the pipe open. After the reap, they drain for up to 2 seconds and then close.

**Children that escape with `setsid`.** Section 4.5 covers most cases. Known gap on macOS: a process that double-forks and calls `setsid`, both between two samples, is not seen if its environment is unreadable. That is the case for every Apple binary, such as `/bin/sh` or `/bin/sleep`, and for any program that clears its environment. The README must state this. On Linux, rule 5 covers it while the supervisor is alive.

**Supervisor and guardian both killed.** The cleaner confirms the session as described in section 4.5. One gap remains, on macOS and in rare cases on Linux: the leader and all stored processes have exited, and the remaining processes have unreadable environments and have both output streams redirected elsewhere. The cleaner then cannot prove that the session belongs to the run. It does not signal it, and it reports the processes as `unverified` survivors. Leaving a process running is better than killing one that belongs to something else (R3).

**Processes started by another service.** A command that asks an existing daemon to do the work, such as a container engine, a running build daemon or a system service manager, creates no descendants. Its memory is not counted and it is not reaped. The documentation lists common examples and how to run those tools without a daemon.

**Fork bombs.** Enumeration takes one snapshot for each pass, and the reap repeats it. If the tree has more than 4,096 processes, the run is stopped at once with `MEMORY_PROBE`, because sampling can no longer keep up. The reaper uses `SIGSTOP` before `SIGKILL` here (section 3.3.8).

**Programs that change user.** `sudo` inside a workload can create processes that cannot be sampled or signalled. The result is `MEMORY_PROBE` or `REAP_INCOMPLETE`, never a silent success.

**Machine sleep.** Timeouts use a monotonic clock that does not advance during system sleep on either platform. In Rust, `std::time::Instant` is the right source on both: it uses `CLOCK_UPTIME_RAW` on macOS and `CLOCK_MONOTONIC` on Linux. Do not call `clock_gettime(CLOCK_MONOTONIC)` directly on macOS, because there it continues during sleep.

### 5.3 Leftovers and stale state

- `flock` releases locks automatically, so a lock file that exists means nothing. Only a held lock counts.
- A run whose phase is not `finished` and whose `run.lock` is free is stale, even if its slot is held by a newer run. The waiter at the head of the queue handles it before it starts anything.
- Under `admission.lock`, the cleaner only claims the record by locking its `run.lock` and setting the phase to `reaping`. It releases `admission.lock` and then does the slow work.
- The stored identities can be up to a second old, and the workload may have started new processes since. The cleaner therefore uses them only as a starting point. It runs the tracker from section 4.5 with the verified identities (start time and boot ID), all processes that carry the marker, and the recorded session once the session check in that section confirms it. The check does not need a readable environment. It repeats the full reap sequence until a fresh scan finds nothing.
- It then removes the temp directory after checking its stored device and inode, unless the record says `keep_tmp`, writes a `supervisor_lost` receipt if none exists, and sets the phase to `finished`.
- A record in phase `finished` without a receipt is not stale. Its receipt could not be stored (section 5.5). `status` shows it as `RECEIPT_MISSING`, and no cleaner invents an outcome for it.
- Survivors that cannot be killed are recorded, and the phase is still set to `finished`. One stuck process must not block the queue forever.
- A record from an earlier boot has no surviving processes. Only its files are cleaned.
- Receipts and logs are deleted according to `[receipts]`, oldest first, at most once per hour. Records of active runs are never deleted.
- A corrupt state file is renamed with the suffix `.corrupt` and reported. It must not stop the queue. Section 3.3.3 defines how ticket numbers continue after a corrupt counter.

### 5.4 Signals to the supervisor

| Signal | Behavior |
| --- | --- |
| `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` | Record the first one, reap, write the receipt, exit with `128 + N` |
| A second one | Go to `SIGKILL` for the workload |
| The same signals while queued | Remove the ticket and exit with `128 + N`. Nothing was started. |
| `SIGTSTP` | Ignored. Suspending the supervisor would leave the workload without limits. |
| `SIGPIPE` | Ignored in the supervisor, restored to the default in the workload |
| `SIGKILL` | Cannot be handled. The guardian takes over. |

Handlers only write to a self-pipe. All other work happens in the main loop. Handlers are installed before the queue is joined, and the workload starts with default handlers and an empty signal mask.

If a signal arrives between acquiring a slot and starting the workload, the main loop must see it before the start and return without starting.

### 5.5 Disk-full receipts

The moment a receipt matters most is often the moment the disk is full.

1. When the run starts, create a 64 KiB reserve file with real, non-zero content in the run directory and sync it. If this fails, exit with 122 before starting.
2. When the run ends, remove the temp directory first, since this often frees space.
3. Delete the reserve, write the receipt to a temporary file, sync it, and rename it into place.
4. Set the phase to `finished` whether or not the receipt was stored.
5. If writing the receipt failed, print it as one JSON line on stderr with the prefix `runleash-receipt: `. The exit code stays the one that describes the workload.

A failed `--receipt` copy adds a warning to the main receipt and does not change the exit code. Parent directories for `--receipt` are not created. The path is checked before queueing and created exclusively.

### 5.6 Nested runs

A script started by `runleash run` may itself call `runleash run`. With one slot, waiting for a second slot would deadlock.

The inner process is nested if `RUNLEASH_RUN_ID` is set and that run is alive as defined in section 3.3.3. A held lock alone is not enough, because a cleaner also holds it. No ancestry check is made. Ancestry is lost when an intermediate process exits, and a false negative with one slot would deadlock. Section 4.5 already treats every process that carries a live run's marker as part of that run, so the two rules agree.

In nested mode, `runleash` prints one notice and replaces itself with the command. The outer run's limits, slot and receipt apply. `--cwd`, `--shell` and `--env` still work. All other options are ignored, and the notice names those that were given. The exception is `--json`: a caller that expects a receipt on stdout would get the workload's output instead, so nested mode with `--json` exits with 2 before it starts anything.

If the named run is not alive, there are two cases:

- The process belongs to the dead run's own tree or session, which its own session ID and the stored identities show, or that run is in phase `reaping`. The process is a leftover that is about to be reaped. It exits with 125 and an explanation, and starts nothing. If it queued instead, it would have to clean up its own process group.
- Otherwise the marker was only copied, for example into a later terminal. It is removed and the run queues normally. Because the marker is also part of the process's visible environment, `runleash` replaces itself once with a clean environment, so that no cleaner takes it for a leftover. It sets `RUNLEASH_REEXEC=1` for this step and removes it afterwards. If a marker is still present when that variable is set, it exits with 125 rather than trying again.

An agent could also set the variable itself to skip the queue. As with the ceilings, this guards against accidents and is not a security boundary.

### 5.7 Filesystem races in `prune`

| Attack or accident | Defense |
| --- | --- |
| A parent component is replaced by a symlink after the scan | Every open walks down from a root descriptor and does not follow symlinks |
| A worktree path is swapped just before Git removes it | Identity and handles are checked immediately before. The remaining gap is documented in section 3.5.8. |
| The artifact is replaced by another directory | Device and inode are checked after the rename and before the first delete |
| A symlink inside the artifact points elsewhere | The link itself is unlinked and never followed |
| A subdirectory is swapped during deletion | Each directory is opened without following symlinks, and entries are removed relative to that descriptor |
| A bind mount or volume inside the artifact, also one that is mounted during deletion | A change of device causes a refusal. On Linux, a bind mount can have the same device number, so mount points are read from `/proc/self/mountinfo` at the scan and after the rename, and the mount ID of every opened directory is compared with the root's. |
| An unreadable directory is replaced by a symlink or a hard-linked file during permission repair | The object is checked before the mode changes, and the call accepts only a directory (section 4.7) |
| A marker file is a FIFO, a device, a symlink or very large | Only regular files are read, without following links or blocking, up to 1 MiB |
| `core.worktree` or a forged `.git` file points at another repository | The links are checked in both directions before Git is used (section 3.5.6) |
| The original path is recreated before a restore | `rename_exclusive` fails, both directories are kept, and both paths are reported |
| A process starts using the artifact after the check | Rename, scan again, and restore if needed |
| A new file appears during deletion | The final `rmdir` fails, the traversal retries once, and then the item is reported as `failed` |
| The scan root itself is a symlink | It is resolved once at the start, printed in resolved form and held open as a descriptor |

A process of the same user that acts deliberately can always delete the user's files itself. The goal here is that `runleash` never does it on that process's behalf outside the approved directory.

### 5.8 Limits of the open-handle check

- Processes of other users, including root, cannot be inspected without elevated rights. `prune` does not ask for them. The dry run prints this limit.
- Some of the user's own processes are also unreadable, such as password agents on Linux and protected applications on macOS. Refusing everything because one exists would make `prune` useless. An unreadable process causes a refusal only if its name matches a configured agent or a known interpreter, shell, compiler, build tool, test runner or editor. All others are listed as a warning. The name comes from the executable path (`proc_pidpath` or `/proc/<pid>/exe`) when that is readable, because the short name is cut to 15 bytes on Linux and 16 on macOS. A short name of that length is compared as a prefix. Versioned and helper names such as `python3.12`, `Code Helper (Plugin)` and `typescript-language-server` must match.
- An idle program that keeps neither a handle nor a working directory in the project cannot be detected. The age threshold is the defense for that case.

### 5.9 Security notes

- No network access and no telemetry.
- State files are private to the user. State, temp and trash directories are created with explicit modes, whatever the umask.
- Log content and Git output are data. Terminal control characters are escaped in `status` and `prune`. The live relay passes the workload's bytes through unchanged.
- `runleash` refuses to run setuid. Running as root prints a warning for `run` and is refused for `prune --apply`.

---

## 6. Repository and crate layout

### 6.1 Tree

```text
runleash/
  Cargo.toml                    workspace, shared lints and dependency versions
  Cargo.lock
  rust-toolchain.toml
  deny.toml
  README.md
  AGENTS.md
  CLAUDE.md                     one line that imports AGENTS.md
  CONTRIBUTING.md
  SECURITY.md
  CHANGELOG.md
  LICENSE-MIT
  LICENSE-APACHE
  crates/
    runleash-core/              no OS calls, no unsafe
      src/
        lib.rs
        traits.rs               section 4.2
        config/                 parse, merge, ceilings, sources
        units.rs                sizes and durations
        capacity.rs             GO or HOLD policy
        limits.rs               memory, time, disk and log decisions
        reap.rs                 signal sequence state machine
        tree.rs                 process set tracking, session confirmation
        paths.rs                containment by component and FileId
        reason.rs               every reason and refusal code
        schema/                 run, check, prune, status documents
    runleash-sys/               the only crate with unsafe code
      src/
        lib.rs
        unix/                   mod, flock, spawn, signals, exit, home, safe_fs
        macos/                  mod, process, memory, system, handles, fs
        linux/                  mod, process, memory, system, cgroup, handles, fs
    runleash-governor/          run, queue, status
      src/
        lib.rs
        live_runs.rs
        status.rs
        nested.rs
        state.rs                directories, records, retention
        queue.rs
        supervisor.rs
        guardian.rs
        relay.rs
        tmpdir.rs
        environment.rs          thread caps and markers
        receipt.rs
    runleash-prune/             the reaper
      src/
        lib.rs
        scan.rs
        repo.rs                 repository identity (section 3.5.6)
        signatures/             one file for each kind
        git.rs
        graph.rs
        plan.rs
        apply.rs
        journal.rs
    runleash-hook/              lexer, classifier, agent protocols
      src/
        lib.rs
        lexer.rs
        classify.rs
        claude.rs
        codex.rs
    runleash-testkit/           not published
      src/
        lib.rs
        process.rs, system.rs, clock.rs    fake probes
        fs.rs, git.rs, handles.rs          fake filesystem, repository builder
        env.rs                  isolated state directory and config for each test
    runleash/                   binary: arguments, output, exit codes
      src/
        main.rs                 hook check before clap, then dispatch
        cli.rs
        commands/               mod, run, check, status, config, prune, hook, guardian (hidden)
        render/                 mod, run, check, status, config, prune, hook
        bin/leash-fixture/      test program: main, process (allocates, forks, ignores signals, floods logs), files
      tests/
        e2e/                    main, governor, reaper, hook
        contract/               main, process, files: trait tests that need leash-fixture
        privileged/             main, governor, reaper: need mounts or sudo, all #[ignore]
  schemas/                      JSON Schema for each public document
  docs/                         design, configuration, agents, prune-safety, limitations
  scripts/                      run-privileged-tests.sh
  .github/
    workflows/                  ci.yml, release.yml, publish.yml, audit.yml
```

### 6.2 Dependency rules

```text
runleash -> governor, prune, hook, sys, core
governor -> core, sys (process start and locks only)
prune    -> core
hook     -> core
sys      -> core
testkit  -> core
```

- The feature `test-hooks` exists in exactly three crates: `runleash-governor`, `runleash-prune` and `runleash`. The other crates do not define it. In `crates/runleash/Cargo.toml` it is `test-hooks = ["runleash-governor/test-hooks", "runleash-prune/test-hooks"]`. Tests that need it are run with `-p runleash`, never with `--workspace`.
- `leash-fixture` is a second binary of the `runleash` package with `required-features = ["test-hooks"]`. Cargo builds a package's own binaries for its integration tests and sets `CARGO_BIN_EXE_leash-fixture`. It would not build a binary of the `testkit` dependency. Trait contract tests that need the fixture are therefore in `crates/runleash/tests/contract`. Tests inside `runleash-sys` use only system programs such as `/bin/sleep`.
- The three test targets `e2e`, `contract` and `privileged` are declared in `crates/runleash/Cargo.toml` with `required-features = ["test-hooks"]`.
- `prune` receives `SafeFs`, `HandleProbe`, `GitInspector`, `LiveRuns` and `Journal` as arguments and has no direct dependency on `sys` or `governor`. The binary crate connects them. This allows full tests with fakes.
- `governor` uses `sys` directly only for `flock`, process start and signal setup, because fakes for these would prove little. All readings and `SafeFs` still come through traits.
- Every crate except `sys` has `#![forbid(unsafe_code)]`. In `sys`, every unsafe block needs a `SAFETY:` comment.
- `core` must not read the clock, environment or filesystem, apart from the config loader's explicit file input.

### 6.3 Third-party crates

| Crate | Use |
| --- | --- |
| `clap` (derive) | Arguments |
| `serde`, `serde_json`, `toml` | Documents and config |
| `rustix` | Safe wrappers for descriptors, `flock`, `openat`, `statfs`, pidfd |
| `libc` | macOS process APIs and the remaining calls |
| `signal-hook` | Self-pipe signal delivery |
| `getrandom` | Run IDs and directory suffixes |
| Development only: `proptest`, `assert_cmd`, `tempfile`, `insta`, `jsonschema` | Tests |

There is no async runtime, logging framework or Git library. The `git` binary is used for behavior that matches the user's installation. A new runtime dependency needs a reason in the pull request.

### 6.4 Ownership for parallel work

After milestone 0 fixes the interfaces, two agents can work with few conflicts. Every source file has exactly one owner.

| Crate | Lane A: governor | Lane B: reaper and agents | Shared |
| --- | --- | --- | --- |
| `runleash-core` | `config/`, `units.rs`, `capacity.rs`, `limits.rs`, `reap.rs`, `tree.rs` | `paths.rs` | `lib.rs`, `traits.rs`, `reason.rs`, `schema/` |
| `runleash-sys` | `unix/{flock,spawn,signals,exit,home}.rs`, `macos/{process,memory,system}.rs`, `linux/{process,memory,system,cgroup}.rs` | `unix/safe_fs.rs`, `macos/{handles,fs}.rs`, `linux/{handles,fs}.rs` | `lib.rs`, `unix/mod.rs`, `macos/mod.rs`, `linux/mod.rs` |
| `runleash-governor` | All | None | None |
| `runleash-prune`, `runleash-hook` | None | All | None |
| `runleash-testkit` | `process.rs`, `system.rs`, `clock.rs` | `fs.rs`, `git.rs`, `handles.rs` | `lib.rs`, `env.rs` |
| `runleash`, `src/commands/` | `run.rs`, `check.rs`, `status.rs`, `config.rs`, `guardian.rs` | `prune.rs`, `hook.rs` | `mod.rs` |
| `runleash`, `src/render/` | `run.rs`, `check.rs`, `status.rs`, `config.rs` | `prune.rs`, `hook.rs` | `mod.rs` |
| `runleash`, other source | `bin/leash-fixture/process.rs` | `bin/leash-fixture/files.rs` | `main.rs`, `cli.rs`, `bin/leash-fixture/main.rs` |
| `runleash`, `tests/` | `e2e/governor.rs`, `contract/process.rs`, `privileged/governor.rs` | `e2e/{reaper,hook}.rs`, `contract/files.rs`, `privileged/reaper.rs` | The three `main.rs` files |
| Repository | None | None | Every `Cargo.toml`, `Cargo.lock`, `schemas/`, `scripts/`, `.github/`, `docs/`, `AGENTS.md` |

Both lanes work in a Linux cloud VM and test macOS through CI.

**Milestone 0 creates every file in this table**, so that no lane has to add a `mod` line later:

- All `lib.rs` and `mod.rs` files contain their final `mod` declarations, including the `#[cfg(target_os = ...)]` lines in `runleash-sys`.
- Each stub compiles without warnings on both systems. A stubbed trait method returns `io::ErrorKind::Unsupported` or the matching error type. It must not use `todo!` or `panic!`.
- `cli.rs` contains all subcommands and flags, and `commands/mod.rs` dispatches to all of them. A stubbed command exits with 125. The stubbed hook exits with 0, because H1 applies from the first commit.
- `main.rs` contains the complete hook entry point from section 3.8.6, with its tests.
- The full config structure, including the `[prune]` and `[hook]` tables, is defined, so that lane B does not need to edit `config/`.
- `Cargo.toml` files list all dependencies from section 6.3, the `test-hooks` feature and the three test targets.

Rules:

- A change to a shared file goes into its own pull request and merges before work that depends on it.
- A new file needs a `mod` line, so it is a shared change too. It should be rare after milestone 0.
- An agent does not edit files in the other lane. It opens an issue with a failing test instead.

---

## 7. Verification, CI and cloud-agent workflow

### 7.1 Test layers

| Layer | Runs on | Contents |
| --- | --- | --- |
| Unit | Any OS, no processes started | Policy, config, state machines, classifier, parsers, with fakes |
| Property | Any OS | Lexer round trip, config merge, path containment, ticket ordering |
| Contract | Linux and macOS | Real implementations of each trait against known processes and files |
| End to end | Linux and macOS | The built binary with `leash-fixture` and real Git repositories |

Parsers for `/proc` text accept string input and are compiled on all platforms, so they can be tested anywhere.

### 7.2 Required tests

**Governor**

| Test | Platforms | Passes when |
| --- | --- | --- |
| Slot limit: 8 concurrent runs with 2 slots (R1) | Both | No more than 2 overlap, and all finish |
| Queue order, with one waiter killed by `SIGKILL` | Both | The order holds and the dead ticket is removed |
| Tickets 2 and 10 waiting, and a missing or corrupt `ticket.counter` with live tickets 500 and 501 | Both | Numeric order, and the next ticket is 502 |
| Memory spike: fixture touches 400 MiB of incompressible pages under a 200 MiB cap (R6) | Both | Exit 121, `MEMORY_CAP`, no survivors |
| Memory spread across 4 children, each below the cap | Both | Exit 121 |
| Workload that allocates 45 percent of the cap and ends after 1.8 s | Both | The peak is within 10 percent of the real value, and never 0 |
| Growth from 20 to 55 percent of the cap in 0.5 s, then beyond it | Both | Fast sampling starts before the cap is reached |
| Zombie child that is not collected for 5 s, and an empty `smaps_rollup` (also as a parser test) | Linux | The run continues without `MEMORY_PROBE` |
| Short spike by one process between samples | macOS | Detected through the lifetime peak |
| Large read-only file mapping under a small cap | Both | Not stopped |
| Shared memory mapped by 4 processes | Linux | Counted about once |
| Fixture ignores `SIGINT` and `SIGTERM` | Both | Stopped by `SIGKILL`, and the receipt lists all signals |
| Leader exits with 0 while a child sleeps | Both | Exit 0, child gone, `lingering` recorded |
| Child calls `setsid` after being sampled | Both | Child is reaped |
| Double fork with `setsid` and a cleared environment between samples | Linux | Counted and reaped through rule 5 |
| Root-owned child through `sudo` | Linux, privileged job | Reported, never a silent success |
| Supervisor killed by `SIGKILL` (R4, R5) | Both | Workload gone within 12 s, temp directory gone, `supervisor_lost` receipt, slot free |
| Harness-style kill of the supervisor's whole process group | Both | Same result |
| Caller sends `SIGTERM`, then a second one | Both | Exit 143 and a fast stop |
| Signal while queued | Both | The workload never starts |
| Unix socket bound inside `TMPDIR` with a 60-byte name | Both | Bind succeeds |
| Temp directory with subdirectories of mode 0555 and 0000 (R7) | Both | Removed |
| Supervisor and guardian both killed while another run waits | Both | The waiter cleans up the survivors before it starts, and `admission.lock` stays available meanwhile |
| Supervisor killed between writing the receipt and sending `DONE` | Both, with a fault point | The original receipt is kept |
| Both killed, stored processes exited, newer unlisted `leash-fixture` children still running | Both | The cleaner finds and reaps them |
| The same with **system programs**: `/bin/sh` starts a new `/bin/sleep` after the last sample, then the shell exits. The marker is unreadable on macOS. | Both | The cleaner confirms the session through the output pipe and reaps `/bin/sleep` |
| The same, with both output streams of `/bin/sleep` redirected to `/dev/null` | macOS | It is not signalled, and is reported as `unverified` with `SESSION_UNCONFIRMED` |
| Supervisor killed while `run --shell` runs `/bin/sh` and `/bin/sleep` | Both | The guardian reaps both, and the slot is free |
| `run_marker` for `/bin/sleep`, `/bin/sh` and `leash-fixture`, all started with the marker | macOS | `Unreadable`, `Unreadable` and `Value`. A change in this result fails the test, so that the documentation is corrected. |
| Session check: `P` reused with another start time, or the pipe held only by a process in another session | Fake probe | Nothing is signalled |
| Guardian stopped with `SIGSTOP` while the workload forks until the pipe is full, then continued | Both | The workload finishes normally, with `GUARDIAN_STALLED` and no kill |
| Guardian still stopped at the end of the run | Both | The run ends with its own exit code, and the slot is free |
| Guardian killed during a workload that starts no processes | Both | `GUARDIAN_LOST` within 2 s, no zombie, and the workload continues |
| Supervisor killed after `phase.finished` and before `DONE`, with and without `--keep-tmp` | Both, with a fault point | The guardian sends no signal, and a kept temp directory still exists |
| Supervisor killed during a run with `--keep-tmp` | Both | Workload gone, temp directory kept |
| Temp directory replaced by another directory before the guardian's cleanup | Both, with a fault point | The replacement is untouched |
| Missing command, file without execute permission, and a workload that exits with 127 | Both | `not_started` 127, `not_started` 126 and `failed` 127 |
| Phase reader against 10,000 concurrent phase changes | Both | Never reports a missing phase |
| Fork bomb of more than 4,096 processes | Fake probe | `SIGSTOP`, a new scan, then `SIGKILL` |
| Leftover of a dead run calls `runleash run` | Both | Exit 125, and nothing starts |
| Run finishes but its receipt cannot be stored | Linux | Later runs do not record it as `supervisor_lost` |
| Guardian fails during its setup | Both, with a fault point | Exit 125, and the workload never starts |
| Log flood in both cap modes | Both | File size bounded, correct outcome |
| Caller closes stdout early | Both | No hang |
| Nested run with one slot, nested run from an orphaned subshell, and a stale marker | Both | No deadlock, and the stale marker queues |
| Receipt on a full filesystem | Linux, privileged job, 1 MiB `tmpfs` | Receipt on disk or on stderr |
| PID reuse | Fake probe | The unrelated process is never signalled |

**Reaper**

| Test | Platforms | Passes when |
| --- | --- | --- |
| Dry run (P1) | Both | A full tree comparison shows no change |
| Each kind: valid, missing marker, unexpected entry, pending `.pnpm_patches` | Both | Only the valid one is selected |
| Environments made by `venv`, `uv`, `virtualenv` and `poetry` | Both | All selected |
| Scan of one workspace package, with the lockfile and `node_modules` in a parent directory | Both | `UNSAFE_PATH`, and nothing outside or inside the root is removed |
| pnpm workspace with scoped packages, and a project that names its own `target-dir` | Both | Selected, with the workspace as one item |
| Run from the project root by a shell in that directory | Both | Artifacts are not refused because of the caller |
| Interrupted item outside the current roots, or only partly inside them | Both | Reported, not touched |
| `--keep`, a live run and an environment consumer, each given in a different case or through a symlink | Both, case only on macOS | Refused with the same code as the exact path |
| Original directory recreated before a restore | Both, with a test hook | Both directories exist, and the record is `RESTORE_BLOCKED` |
| Rename fails because the parent has mode 0555 | Both | `ABORTED`, and a second `--apply` has nothing to recover |
| Every row of the recovery table | Both | One final record, and a second `--apply` does nothing |
| Crash while deleting a workspace item | Both, with a fault point | Recovery finishes every directory of the item |
| Commit on a detached `HEAD` during artifact removal | Both, with a test hook | The worktree is refused |
| Submodule with a malicious filter, and Git older than 2.36 (fake) | Both | The program is not started, and items are refused |
| Git 2.39 with a normal repository, and with a partial clone (fake version) | Both | The normal one works, and the partial clone is refused |
| Repository with `core.worktree` set to a sentinel directory, directly and through an include | Both | `CHECK_FAILED`, sentinel untouched |
| Forged `.git` file that names another repository's worktree entry, and a `.git` symlink | Both | `CHECK_FAILED`, the other repository is unchanged |
| Repository config with `protocol.file.allow=always` and a missing promised object | Both | Nothing is fetched |
| `keep` path with `$HOME` set to another directory | Both | The path is still protected |
| Two applies at once | Both | The second exits with 1, and nothing is restored or deleted twice |
| Symlink inside the artifact points to a sentinel file (P2) | Both | The sentinel is untouched |
| Parent replaced by a symlink between plan and apply | Both | Refused, target untouched |
| Racing thread swaps directories during deletion, 1,000 rounds | Both | Files outside are untouched in every round |
| Handle through a descriptor, a working directory and a mapping with a closed descriptor | Both | Refused in each case |
| Process opens the artifact after the first scan | Both, with a test hook | Restored with contents intact |
| Bind mount with the same device number, present at the scan | Linux, privileged job | Refused |
| Bind mount with the same device number, mounted between `DELETING` and the descent into that directory | Linux, privileged job, with a fault point | The files in the mount source are untouched, and the item is `FAILED` |
| Mount point whose path contains a space and a backslash | Linux, parser test | Decoded and matched |
| Directory of mode 0000 swapped for a symlink, a hard-linked file of mode 0600 or another directory before the repair | Both, with a test hook | The mode of a file is never changed, and nothing outside is deleted |
| `pyvenv.cfg` as a FIFO, a symlink to `/dev/zero` and a file larger than 1 MiB | Both | Refused within 1 s, with bounded memory |
| Worktree: clean and pushed | Both | Removed, branch still present |
| Worktree: staged, modified, untracked, ignored `.env`, unpushed, locked, mid-rebase, submodule, assume-unchanged (P3) | Both | Each refused with its own code |
| Worktree with an untracked file and `status.showUntrackedFiles=no` | Both | Refused |
| Worktree with a small `__pycache__` and `--kind worktree` | Both | Removed |
| Worktree with commits only in its reflog or in `refs/worktree` | Both | Removed, and the commits are reachable through rescue refs |
| Worktree with a `target` directory, selected together | Both | Both removed in one apply |
| Tracked file inside `node_modules` | Both | Refused |
| Alternates, external environment consumer, shared `node_modules` symlink | Both | Refused |
| Git fails, times out or returns invalid output (P4) | Fake inspector | Refused |
| Saved plan with an added or altered item (P5) | Both | The item is not deleted |
| Crash at each step of an apply | Both, with a fault point | The next `--apply` restores, finishes or reports as specified, and a dry run only reports |
| Repository config with a malicious `core.fsmonitor` or `filter.*.clean` | Both | The program is not started |

**Hook and check**

| Test | Passes when |
| --- | --- |
| Corpus of at least 200 commands labelled heavy or light | No light command is denied, and at least 95 percent of heavy ones are found |
| Fuzzed and malformed stdin, bad arguments (H1, H2) | Exit 0 and empty stdout |
| `--bad hook pre-tool-use`, `hook pre-tool-usee`, and `hook` alone | Exit 0 and empty stdout |
| `run --label hook -- true` and `prune hook` | The normal command runs, not the hook path |
| Stdin that stays open without data, and a config path that blocks | Exit 0 within 1.5 s and empty stdout |
| Panic inside the classifier, with a fault point, in a release-profile build | Exit 0 and empty stdout |
| State directory missing (first run), and missing below a read-only parent | Denied, then silent |
| `print-config` through a symlink into a `Cellar` directory, and from a path with a space and a quote | The stable path is printed, and the command runs through `sh -c` |
| `python3 -m pytest`, `.venv/bin/python3.12 -m pytest`, `timeout -k 5 600 cargo test`, `env -u X pytest`, `nice -n 10 cargo test`, `uv run --extra dev pytest` | Heavy |
| `make clean`, `make help`, `make fmt`, `make -n test`, `make dev`, `command -v pytest`, `python3 -m venv x` | Light |
| Heavy command with unknown extra fields | The normal denial |
| `runleash check && cargo test`, and `runleash run -- npm run lint; npm test` | Denied |
| Quoting round trip through `sh -c` | The bytes are identical |
| Output matches recorded protocol examples for each agent | Exact match |
| Table of pressure, swap, disk and agent readings | Expected verdict and reasons |
| Linux, `SwapTotal` 0 and 4 GiB swap on 32 GiB RAM, with 6 percent available memory | HOLD without swap, and HOLD with 3 GiB of swap used |
| Recorded cgroup trees: 8 GiB limit on a 256 GiB host, a tighter parent, `memory.high`, `memory.swap.max` 0, no PSI | Expected scope, default sizes and verdict |
| Home lookup: unknown UID, `getent` that hangs, `$HOME` only, and nothing at all | The next step is used, with the warning, and then exit 125 |
| Missing PSI, and missing PSI plus unreadable `meminfo` | Fallback, then HOLD |

### 7.3 Test rules

- Tests that allocate memory use at most 512 MiB and have a hard time limit.
- Tests wait for a condition with a deadline. Fixed sleeps are not accepted as proof of ordering.
- Each test uses its own `RUNLEASH_STATE_DIR` **and** its own config: `RUNLEASH_CONFIG` is either a file the test wrote or the empty string. Otherwise the developer's real ceilings, slot count and hook mode would change the results. No test touches the real state directory or reads the real config.
- Tests start the binary only through the helper in `runleash-testkit/src/env.rs`. It clears all inherited `RUNLEASH_*` variables and sets both of these. One test puts an invalid config in a fake home directory and proves that the helper does not read it.
- Tests that delete files work only in a directory they created, with sentinel files beside it.
- Every test in `tests/privileged` has `#[ignore = "needs mounts or sudo"]`. A normal `cargo test` lists them as ignored, and only the privileged job runs them. They run as the normal user and call `sudo -n` for single commands, because `prune --apply` refuses to run as root. If `sudo -n` fails, they fail. They must not pass silently.
- Fault points and test hooks are compiled only with the `test-hooks` feature. The release workflow checks that the feature is off.

### 7.4 GitHub Actions

```yaml
# .github/workflows/ci.yml (outline)
name: ci
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
env:
  CARGO_TERM_COLOR: always
  RUSTFLAGS: -D warnings

jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@<full commit SHA>
      - run: rustup component add rustfmt clippy
      - run: cargo fmt --all --check
      - run: cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

  test-linux:
    runs-on: ubuntu-latest
    timeout-minutes: 25
    steps:
      - uses: actions/checkout@<full commit SHA>
      # unit, integration and doc tests of the library crates
      - run: cargo test --workspace --exclude runleash --locked
      # unit tests of the binary crate
      - run: cargo test -p runleash --locked --bins
      # end-to-end and contract tests, the only ones that use test-hooks
      - run: cargo test -p runleash --locked --features test-hooks --test e2e --test contract -- --test-threads=2
      - if: failure()
        uses: actions/upload-artifact@<full commit SHA>
        with:
          name: receipts-ubuntu-latest
          path: target/test-artifacts

  test-macos:
    runs-on: macos-latest
    timeout-minutes: 25
    steps:
      - uses: actions/checkout@<full commit SHA>
      # unit, integration and doc tests of the library crates
      - run: cargo test --workspace --exclude runleash --locked
      # unit tests of the binary crate
      - run: cargo test -p runleash --locked --bins
      # end-to-end and contract tests, the only ones that use test-hooks
      - run: cargo test -p runleash --locked --features test-hooks --test e2e --test contract -- --test-threads=2
      - if: failure()
        uses: actions/upload-artifact@<full commit SHA>
        with:
          name: receipts-macos-latest
          path: target/test-artifacts

  privileged-linux:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@<full commit SHA>
      - run: ./scripts/run-privileged-tests.sh

  git-baseline:
    runs-on: ubuntu-latest
    container: debian:12          # Git 2.39
    timeout-minutes: 20
    steps:
      - run: apt-get update && apt-get install -y --no-install-recommends git curl ca-certificates build-essential
      - uses: actions/checkout@<full commit SHA>
      - run: useradd --create-home tester && chown -R tester .
      - run: su tester -c 'curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal'
      - run: su tester -c '. ~/.cargo/env && cargo test -p runleash --locked --features test-hooks --test e2e reaper'

  macos-clippy:
    runs-on: macos-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@<full commit SHA>
      - run: rustup component add clippy
      - run: cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
      - run: rustup target add x86_64-apple-darwin
      - run: cargo check --workspace --locked --target x86_64-apple-darwin

  msrv:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@<full commit SHA>
      - run: rustup toolchain install 1.85 --profile minimal
      - run: cargo +1.85 check --workspace --locked

  required:
    if: always()
    needs: [lint, test-linux, test-macos, privileged-linux, git-baseline, macos-clippy, msrv]
    runs-on: ubuntu-latest
    steps:
      - env:
          NEEDS: ${{ toJSON(needs) }}
        run: jq -e 'length == 7 and all(.[]; .result == "success")' <<<"$NEEDS"
```

Notes:

- `test-hooks` is never combined with `--workspace`. Only three crates define it (section 6.2), and `-p runleash` turns it on in all of them. The library crates are tested without it.
- The `test-linux` and `test-macos` jobs name their test targets, so they do not build or list the privileged one.
- `run-privileged-tests.sh` contains one test command, `cargo test -p runleash --locked --features test-hooks --test privileged -- --ignored --test-threads=1`, and a cleanup step that unmounts what a failed test left behind. It fails if no test ran. The tests use `sudo -n mount -t tmpfs -o size=1m` and `sudo -n mount --bind`. Loop devices are not used, because they are unreliable on hosted runners. Tests on a 1 MiB filesystem pass `--disk-floor 0`.
- `git-baseline` runs the reaper tests with the oldest Git version among the supported systems. It uses a normal user, because `prune --apply` refuses to run as root.
- `rust-toolchain.toml` pins the development toolchain. The `+1.85` override checks the MSRV.
- Clippy runs on both systems, because platform modules are compiled only on their own platform.
- Third-party actions are pinned to full commit SHAs and updated by a bot.
- `audit.yml` runs `cargo deny check` weekly and when `Cargo.lock` changes.

`release.yml` runs on a `v*` tag:

1. Check that the tag matches the workspace version and that CI passed for that commit.
2. Build four targets without the `test-hooks` feature:

   | Target | Runner | Method |
   | --- | --- | --- |
   | `aarch64-apple-darwin` | `macos-latest` (arm64) | Native |
   | `x86_64-apple-darwin` | `macos-latest` (arm64) | Cross-compiled: `rustup target add x86_64-apple-darwin`, then `cargo build --release --locked -p runleash --target x86_64-apple-darwin` |
   | `x86_64-unknown-linux-musl` | `ubuntu-latest` | Native, with `musl-tools` |
   | `aarch64-unknown-linux-musl` | `ubuntu-24.04-arm` | Native, with `musl-tools` |

   Both macOS builds set `MACOSX_DEPLOYMENT_TARGET=13.0`. No Intel macOS runner is used.
3. Smoke-test each binary with `--version`, `check --json` and `run -- true`. The Intel macOS binary runs under Rosetta 2, if `arch -x86_64 /usr/bin/true` works on the runner. If it does not, the release notes must say that this binary was built but not run. The Linux binaries are also tested in a container with a UID that is not in `/etc/passwd` (section 3.7.3).
4. Create archives, `SHA256SUMS` and build provenance attestations.
5. Create a **draft** GitHub release. A maintainer publishes it.

`publish.yml` runs on `release: types: [published]`. It publishes the crates in dependency order and updates the Homebrew tap. It is a separate workflow because publishing the draft happens later and is not visible to the tag workflow.

Only the jobs that need them get `contents: write`, `id-token: write` and `attestations: write`.

### 7.5 `AGENTS.md`

This content can be copied into the repository as is.

````markdown
# Working on runleash

runleash is a Rust CLI that limits heavy commands from parallel coding agents and safely removes
leftover build artifacts. It kills processes and deletes files, so correctness comes before speed.
Read `docs/design.md` before changing behavior. Invariants R1 to R7, P1 to P5, H1 and H2 are binding.

## Layout

- `crates/runleash-core`: policy, config, schemas, traits. No OS calls.
- `crates/runleash-sys`: macOS and Linux calls. The only crate that may use `unsafe`.
- `crates/runleash-governor`: `run`, the queue, the guardian, `status`.
- `crates/runleash-prune`: scanning, safety checks, deletion.
- `crates/runleash-hook`: command classifier and agent hook protocols.
- `crates/runleash-testkit`: fakes for the core traits.
- `crates/runleash`: arguments, output, exit codes, end-to-end tests, the `leash-fixture` test program.

## Commands

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test -p runleash-core                    # fast, no processes
cargo test -p runleash-prune
cargo test --workspace --exclude runleash --locked   # all library crates
cargo test -p runleash --locked --bins
cargo test -p runleash --locked --features test-hooks --test e2e --test contract -- --test-threads=2
```

Run the narrowest test while you work. Before you open a pull request, run fmt, clippy and the tests
of every crate you changed. Do not combine `--features test-hooks` with `--workspace`. Tests in
`tests/privileged` need mounts and run only in their own CI job. On a personal laptop, leave the end-to-end tests to CI.

A Linux VM cannot compile or test the macOS modules. Push the branch and read the `macos-latest` job.
Never report macOS behavior as tested until that job has passed.

## Rules

- Never signal a process or group unless its identity (PID and start time) belongs to the current run.
  A group needs the session check in section 4.5 when the supervisor is gone.
- On macOS, never rely on reading a process's environment. It is always empty for `/bin/sh`, `/bin/sleep`,
  `git` and every other Apple binary.
- Never close the guardian pipe before the run is finished, and never treat `EAGAIN` as a lost guardian.
- Never delete by path string. Use `SafeFs` with descriptors, and never follow symlinks. The only
  exception is the final `git worktree remove`, after the checks in section 3.5.8 of the design.
- When a prune check fails or is unclear, refuse and return a reason code.
- In `runleash-prune`, read files only through `SafeFs`. Do not use `std::fs` there.
- `runleash hook pre-tool-use` always exits 0 and never returns `allow`. Nothing may run before the hook
  check in `main`.
- Do not use `unwrap`, `expect` or `panic!` outside tests. Return errors with context.
- Every `unsafe` block needs a `SAFETY:` comment that explains why it is sound.
- Between `fork` and `exec`, use only async-signal-safe calls. Do not allocate.
- Set close-on-exec on every descriptor. The workload must not inherit a lock or guardian pipe.
- Put new reason codes in `reason.rs`, and update the JSON Schema and docs in the same change.
- Compare paths with `runleash-core/src/paths.rs` (components and `FileId`), not by string prefix.
- Do not add a runtime dependency without explaining why in the pull request.

## Tests

- A bug fix starts with a test that fails without the fix.
- Prefer fakes for policy, and real processes for OS behavior.
- Wait for a condition with a deadline. Do not rely on a fixed sleep.
- Give each test its own `RUNLEASH_STATE_DIR` and `RUNLEASH_CONFIG` through the testkit helper, and
  delete only inside directories the test created.
- Memory tests allocate at most 512 MiB.
- Do not weaken, skip or retry a flaky test to make CI pass. Find the race.

## Pull requests

- One topic for each pull request. Changes to shared files (`traits.rs`, `reason.rs`, `schema/`,
  workspace `Cargo.toml`, workflows) go in their own pull request.
- State what changed, which invariant it affects, and which tests ran on which OS.
- Say clearly what you did not test.
- Do not commit personal paths, tokens, logs or receipts.
````

`docs/design.md` in the repository is this document. `CLAUDE.md` contains only `@AGENTS.md`.

### 7.6 Milestones

Each milestone is one or more pull requests that leave `main` passing.

| # | Milestone | Lane | Depends on | Done when |
| --- | --- | --- | --- | --- |
| 0 | Foundation: workspace, CI, `AGENTS.md`, traits, reason codes, schemas, fakes, `leash-fixture`, every module and command stub in section 6.4, and the complete hook entry point | One agent | None | All CI jobs pass, H1 tests for arguments and the watchdog pass, and the interfaces are reviewed |
| 1 | Config and units: parsing, precedence, ceilings, home lookup, `config` command | A | 0 | Every key has a test for its source and errors |
| 2 | System readings and `check`, with slot readings behind a trait that reports zero until milestone 6 | A | 0, 1 | Verdict table passes with fake slots, and real readings work on both systems |
| 3 | Process and memory probes, tree tracking, session check | A | 0 | Contract tests pass on both systems, including those with `/bin/sh` and `/bin/sleep` |
| 4 | Safe filesystem layer and handle probes | B | 0 | Symlink, swap, mount, permission repair, capped read and mapping tests pass on both systems |
| 5 | Hook: lexer, classifier, protocols, `print-config` | B | 0, 1 | Corpus and protocol tests pass |
| 6 | Queue, state directory, `LiveRuns`, real slot readings in `check` | A | 1, 2 | Slot-limit and queue-order tests pass with test programs that hold slots |
| 7 | Supervisor and guardian: start, relay, limits, reap, receipt | A | 3, 4, 6 | R1 to R7 end to end, including all limit, signal and `SIGKILL` tests |
| 8 | Nested mode, leftover cleanup, retention, `status` | A | 7 | Tests with both processes killed and nested tests pass on both systems |
| 9 | Prune scan: signatures, graph, Git checks, dry run | B | 1, 4, 6 | P1, P3 and P4 tests pass |
| 10 | Prune apply: lock, rename, journal, recovery, delete, worktrees | B | 9 | P2 and P5, race and crash tests pass |
| 11 | Hardening: cross-review, fuzzing, performance numbers, limitation docs | Both, each reviewing the other lane | 8, 10 | Release criteria in section 2.4 are met |
| 12 | Release: binaries, README, recording, Homebrew tap | One agent | 11 | A maintainer publishes v0.1.0 |

Two gates must not be skipped:

- **Before milestone 7 merges**, an agent that did not write it reviews every path that can send a signal.
- **Before milestone 10 merges**, an agent that did not write it reviews every path that can delete a file, and tries to make it delete a sentinel.

If the schedule slips, release milestones 0 to 9 as v0.1.0 without `prune --apply`, after the parts of milestones 11 and 12 that apply to them. A dry run is still useful, and unsafe deletion is not acceptable.

### 7.7 Task template for cloud agents

```text
Implement milestone N from docs/design.md.
Read AGENTS.md first. Work only in the files your lane owns (section 6.4). They already exist as stubs.
Write the tests listed for this milestone in section 7.2, including the failure cases.
Run fmt, clippy and the affected crate tests. Push and check both CI systems.
Report: what works, which tests ran on which OS, what is untested, and any place where you
departed from the design and why. If the design is wrong or unclear, say so before coding around it.
```

---

## 8. Open tradeoffs

Each has a chosen default, so none of them blocks implementation.

| Question | Choice for v0.1 | Alternative and cost |
| --- | --- | --- |
| Should the hook rewrite commands? | No, it denies and shows the wrapped command | Rewriting saves a model turn but changes how permission rules match |
| Should Linux memory follow plain `Pss + SwapPss`? | No, clean file pages are excluded | The plain sum is simpler, but stops programs that map large files |
| Should lingering processes fail the run? | No, they are reaped and recorded | Failing is stricter, but breaks tools that start background helpers |
| What happens at the log cap? | Truncate the log and continue | Stopping bounds output floods, but fails verbose passing suites |
| Should worktrees be in the default prune set? | No, they need `--kind worktree` | Including them frees more space with a greater risk of surprise |
| Are squash-merged branches treated as pushed? | No | Detecting them needs patch comparison or a hosting API |
| Is a hard memory limit offered? | No, sampling only on both systems | cgroup v2 gives one on Linux in v0.2. macOS has no public equivalent. |
| Are macOS binaries notarized? | Not required for v0.1. Homebrew and Cargo are the recommended install paths. | Notarization makes direct downloads smoother, but needs a paid developer account. The process probes must be tested again under the hardened runtime that it requires. |
| Is the guardian the parent of the workload? | No, the supervisor is the parent, and the guardian confirms the session from stored identities and output pipes | A guardian parent would keep the leader's zombie, and on Linux the subreaper, after the supervisor is killed. It would also have to pass on exit status, `exec` errors and output pipes, and a lost guardian would then lose the workload's status. Consider it again if field reports show unconfirmed sessions. |
| Which Git version does `prune` need? | 2.36, and 2.45 only for partial clones | Requiring 2.45 everywhere is simpler, but excludes the stock Git of Ubuntu 24.04, Debian 12 and macOS 13 |
| Which `make` targets are heavy? | A bare `make` and a short list of names | Treating every unknown target as heavy finds more, but denies light commands |
| Is the name `runleash` free? | Must be checked on crates.io and in Homebrew before the repository is made public. An unrelated speedrunning tool called RunLeash exists. | A new name costs little before the first release and a lot after it |

One assumption must be proven early, in milestone 3: that full `smaps_rollup` readings stay within the CPU budget for a tree of several multi-gigabyte processes. If they do not, the first change is a longer sample interval for large trees far below the cap, stated in the receipt. The conditions for skipping a reading in section 4.4 must not be loosened.

The behavior of `KERN_PROCARGS2` is not an open question. It returns no environment for Apple's own binaries, and the design does not depend on it (sections 4.3 and 4.5).

---

## 9. References

- [Claude Code hooks](https://code.claude.com/docs/en/hooks) and [tools reference](https://code.claude.com/docs/en/tools-reference)
- [Codex hooks](https://learn.chatgpt.com/docs/hooks)
- [Linux PSI](https://docs.kernel.org/accounting/psi.html)
- [Linux `smaps_rollup`](https://github.com/torvalds/linux/blob/master/Documentation/ABI/testing/procfs-smaps_rollup)
- [Git worktree](https://git-scm.com/docs/git-worktree)
- [Cache Directory Tagging Specification](https://bford.info/cachedir/)
- [heavy-gate](https://github.com/justmatias/heavy-gate) and [agent-throttle](https://github.com/lucasrosati/agent-throttle)

Agent hook protocols change often. Check them against the current documentation at milestone 5 and record the tested agent versions in `docs/agents.md`.
