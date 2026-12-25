# Configuration Guide

`runleash` derives its defaults from total memory in the smallest visible memory scope. You can customize limits, queue slots, prune rules, agent hooks, and receipt retention with TOML configuration files, environment variables, and CLI flags.

## Configuration files and precedence

Settings are merged from lowest to highest priority:

1. Built-in defaults derived from the smallest memory scope on the machine.
2. Global configuration file: `<home>/.config/runleash/runleash.toml` (same path on macOS and Linux).
3. Project configuration file: the nearest `runleash.toml` found by walking upward from the working directory to the Git repository root (or only in the working directory outside a Git repository).
4. Environment variables (`RUNLEASH_*`).
5. Command-line flags.

Unknown keys in any configuration file are rejected as errors, with a typo suggestion when a close key name exists.

### Global configuration file selection

- `--config PATH` or `RUNLEASH_CONFIG=PATH` selects an explicit global file, which must exist.
- `--no-global-config` or `RUNLEASH_CONFIG=""` disables reading any global file.
- A CLI flag takes precedence over `RUNLEASH_CONFIG`.
- Passing both `--config` and `--no-global-config` is a usage error (exit `2`).
- `--no-project-config` disables reading the project `runleash.toml`.
- `XDG_CONFIG_HOME` is intentionally ignored (see [State directory and home lookup](#state-directory-and-home-lookup)).

### Project file restrictions

A project `runleash.toml` lives inside a repository that may come from an external or untrusted source. It may only set:

- `version`
- `[run]` keys (and `[run.grace]`, `[run.env]`)
- `[prune]` `keep`

Any other key in a project file (such as `[slots]`, `[policy]`, `[check]`, `[hook]`, `[receipts]`, or `[prune] consumer_roots`) is rejected with an error naming the disallowed key.

In addition, `[run.env]` in a project file is ignored unless the global file sets `policy.allow_project_env = true`, because environment variables such as dynamic linker paths can alter which code runs.

## State directory and home lookup

By default, `runleash` stores its queue locks, run records, receipts, prune journals, and hook observe logs under `<home>/.local/state/runleash` (mode `0700`, owned by the current user).

Some wrappers give each agent a different `$HOME`. To keep agents in the same queue, `runleash` ignores `XDG_STATE_HOME` and `XDG_CONFIG_HOME` and prefers the password database over `$HOME`.

Set `RUNLEASH_STATE_DIR` and explicitly select or disable the global file to resolve both paths without looking up home. Even then, `prune` tries to resolve home to protect it as a scan root. A leading `~` in `prune.keep`, `prune.consumer_roots`, or `run.tmp_root` can also trigger a lookup.

When needed, home lookup proceeds in this order.

1. `getpwuid_r` for the effective user ID.
2. On Linux only, `/usr/bin/getent passwd <uid>` with an empty environment and a 300 ms timeout.
3. `$HOME`, if it is an absolute path to an existing directory. Falling back to this value for the default paths produces a warning and adds `home_from_env` to `degraded` in `check` and `status`.

If home is unavailable and only `RUNLEASH_STATE_DIR` is set, path resolution continues without a global configuration file and issues a warning. If the state directory also needs home, resolution fails with exit `125`. The fail-open `runleash hook pre-tool-use` still exits `0`.

## Policy ceilings (`[policy]`)

The global `[policy]` table defines hard bounds so an agent or project file cannot accidentally disable limits:

| Key | Default | Effect |
| --- | --- | --- |
| `max_memory` | `75%` of smallest memory scope RAM | Upper bound on `run.memory`. |
| `max_timeout` | `2h` | Upper bound on `run.timeout` (must be positive, `> 0`). Because `policy.max_timeout` is always finite, `run.timeout = "0"` (unlimited) is always clamped to `policy.max_timeout` in a project file or rejected with exit `2` in a global file, environment variable, or CLI flag. |
| `min_disk_floor` | `5GiB` | Lower bound on `run.disk_floor`. |
| `allow_project_env` | `false` | When `false`, `[run.env]` entries in a project `runleash.toml` are ignored. |

How ceiling violations are handled depends on where the value came from:

- **Project `runleash.toml`** (or machine defaults): the value is clamped to the policy ceiling and a warning is printed.
- **Explicit global `runleash.toml` value, environment variable, or CLI flag**: rejected with exit code `2` (usage/config error) before anything is started.

`[policy]` is a guardrail against mistakes and runaway agents, not a security boundary: an agent running under your user account has filesystem access to edit your global config unless restricted by an external sandbox.

## Units and formats

- **Sizes**: binary powers of 1024. Accepts `B`, `K`/`Ki`/`KiB`/`KB`, `M`/`Mi`/`MiB`/`MB`, `G`/`Gi`/`GiB`/`GB`, `T`/`Ti`/`TiB`/`TB`, `P`/`Pi`/`PiB`/`PB` (case-insensitive), plus fractional values such as `1.5GiB` and bare integer bytes such as `0`. JSON output always reports integer bytes.
- **Durations**: `ms`, `s`, `m`, `h`, `d`, and strictly decreasing compounds such as `1h30m` or `2m10s`. Bare `0` is zero duration. JSON output always reports integer milliseconds.

## Machine-derived defaults

Defaults for `slots.count`, `run.memory`, `policy.max_memory`, and `check.max_agents` are computed from the **smallest memory scope** visible to `runleash`: physical RAM on macOS, or `min(host RAM, ancestor cgroup v2 limits)` on Linux. An 8 GiB container on a 256 GiB host therefore receives the 8 GiB defaults.

| Memory scope RAM | Default `slots.count` | Default `run.memory` | Total cap across slots |
| --- | --- | --- | --- |
| 8 GiB | `1` | `4GiB` | `4GiB` |
| 16 GiB | `2` | `4GiB` | `8GiB` |
| 32 GiB | `4` | `4GiB` | `16GiB` |
| 64 GiB | `4` | `8GiB` | `32GiB` |

The following formulas use total RAM in bytes or GiB as indicated. Rounding goes to the nearest integer, with ties rounded up.

- `slots.count = clamp(round(round(RAM_GiB) / 8), 1, 4)`. For example, 11.5 GiB rounds to 12 GiB, then 1.5 rounds to two slots.
- `run.memory = floor(RAM_bytes / 2 / default_slots)`. The default uses the machine-derived slot count before overrides. Changing only `slots.count` leaves the per-run memory cap unchanged.
- `policy.max_memory = floor(RAM_bytes / 4) * 3`.
- `check.max_agents = max(2, round(RAM_GiB / 2))`.

## Complete global configuration reference

```toml
# ~/.config/runleash/runleash.toml
version = 1

[slots]
count = 2                    # default: clamp(round(round(RAM_GiB) / 8), 1, 4)

[run]
memory = "4GiB"              # default: half of RAM divided by the machine-derived slot count
timeout = "30m"              # wall-clock limit after workload start (capped by policy.max_timeout; "0" is rejected in global config/env/CLI)
queue_timeout = "30m"        # max wait in slot queue; "0" tries once
disk_floor = "10GiB"         # min free space on cwd, tmp_root, and state_dir volumes
log_cap = "64MiB"            # initial log limit, before any truncation marker and tail
on_log_cap = "truncate"      # "truncate" or "kill"
threads = "auto"             # integer N, "auto", or "off"
output = "both"              # "stream", "log", or "both"
sample_interval = "500ms"    # steady-state memory sampling interval
tmp_root = "auto"            # "auto" or an explicit directory path

[run.grace]
interrupt = "2s"             # grace after SIGINT
terminate = "3s"             # grace after SIGTERM + SIGCONT
kill = "5s"                  # confirmation wait after SIGKILL

[run.env]
CI = "1"

[policy]
max_memory = "12GiB"         # default: RAM * 0.75
max_timeout = "2h"
min_disk_floor = "5GiB"
allow_project_env = false

[check]
max_agents = "auto"          # "auto" or integer
max_swap = "auto"            # "auto" or size (e.g. "8GiB")
agent_names = ["claude", "codex", "cursor-agent", "gemini", "opencode", "aider"]

[prune]
older_than = "7d"
min_size = "1MiB"
keep = ["~/code/shared-env"]
consumer_roots = ["~/code"]

[hook]
mode = "steer"               # "steer", "observe", or "off"
extra_heavy = ["just test", "make e2e"]
never_heavy = ["npm run dev"]

[receipts]
keep_runs = 200
keep_days = 14
max_total_logs = "1GiB"
record_args = true
```

### Project configuration example

```toml
# <repo>/runleash.toml
version = 1

[run]
memory = "6GiB"
timeout = "45m"

[prune]
keep = ["fixtures/venv"]
```

## Section-by-section details

### `[slots]`

- `count`: maximum concurrent governed runs for this user. Each waiter counts all currently held slot files in `<state>/slots/` against its configured `slots.count` before acquiring a free slot, so lowering `slots.count` while higher-numbered slots are active still prevents new runs from exceeding the lower limit.

### `[run]`

- `memory`: physical memory cap across the entire process tree.
- `timeout`: monotonic wall-clock timeout after the workload starts (pauses during system sleep). Because `policy.max_timeout` must be positive (`> 0`), `run.timeout = "0"` (unlimited) is always clamped to `policy.max_timeout` in a project file or rejected with exit `2` in a global file, environment variable, or CLI flag.
- `queue_timeout`: maximum time to wait for a slot and capacity. `"0"` fails immediately with exit `75` if no slot or capacity is available.
- `disk_floor`: minimum free space for the current user (`f_bavail`) on the volumes hosting the working directory, temp root, and state directory. Below floor fails immediately with exit `122`.
- `log_cap` limits the initial portion of `<state>/runs/<run_id>/output.log`. With `on_log_cap = "truncate"`, the relay buffers up to the last 256 KiB of overflow and appends it after a truncation marker at exit. The final file can exceed the cap by the marker and tail. Streaming continues when enabled. With `"kill"`, reaching the cap when logging is enabled stops the workload with exit `123` (`LOG_CAP`).
- `threads`: controls automatic environment thread caps for two variable groups (existing valid lower values are preserved; higher or invalid values are lowered; `[run.env]` and `--env` always win):
  - Numeric libraries (`1` in `auto` mode): `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`, `MKL_NUM_THREADS`, `BLIS_NUM_THREADS`, `NUMEXPR_NUM_THREADS`, `VECLIB_MAXIMUM_THREADS`.
  - Runtimes and build tools (`max(1, available_cpus / slots)` in `auto` mode): `RAYON_NUM_THREADS`, `POLARS_MAX_THREADS`, `GOMAXPROCS`, `CARGO_BUILD_JOBS`, `CMAKE_BUILD_PARALLEL_LEVEL`, `PYTEST_XDIST_AUTO_NUM_WORKERS`, `VITEST_MAX_WORKERS`.
  - An integer `N` caps both groups at `N`, preserving smaller positive values. `"off"` disables automatic thread caps.
- `output`: `"stream"` (caller only), `"log"` (file only), or `"both"`. `--json` implies `"log"`.
- `sample_interval` sets the steady-state cadence from `50ms` to `5s` inclusive (default `500ms`). The adaptive sampler uses `min(sample_interval, 100ms)` during the first second, above 70% of the cap, or when projected growth would reach the cap within one second.
- `tmp_root`: `"auto"` picks `/private/tmp` on macOS, or the first writable non-`tmpfs`/non-`ramfs` directory among `/tmp` and `/var/tmp` on Linux (falling back to writable `/tmp` with a `TMP_IN_MEMORY` warning). Any configured path that leaves fewer than 60 bytes for a Unix domain socket name inside `sun_path` (104 bytes) is rejected as a config error.
- `[run.grace]` sets the waits for `SIGINT`, `SIGTERM` + `SIGCONT`, then `SIGKILL`. Each step allows at most `60s`.
- `[run.env]`: key/value map injected into the workload environment.

### `[check]`

- `max_agents`: `"auto"` (`max(2, round(RAM_GiB / 2))`) or a fixed integer. Only root agent processes are counted (descendant helper processes of an already-matched agent are not double-counted).
- `max_swap`: `"auto"` or a size. Used only when memory pressure is at `warning`:
  - macOS: `"auto"` is `RAM * 0.5`.
  - Linux (per scope): if `swap_total == 0`, warning pressure alone is `HOLD`; otherwise `limit = min(configured_or_ram_half, swap_total * 0.75)`.
- `agent_names`: executable or script basenames matched when counting active agents.

### `[prune]`

- `older_than`: minimum idle age since last observed activity (default `7d`).
- `min_size`: minimum allocated size for listing an artifact (default `1MiB`; does not affect how files inside a worktree are classified).
- `keep`: list of protected paths (protects the path, everything beneath it, and every ancestor directory above it).
- `consumer_roots`: additional roots scanned read-only to build the external dependency graph.
- If a path in `keep` or `consumer_roots` does not exist, `prune --apply` stops with a config error (preventing a mistyped `keep` from leaving a directory unprotected); a dry run prints a warning instead.

### `[hook]`

- `mode`: `"steer"` (default), `"observe"`, or `"off"`. See [docs/agents.md](agents.md).
- `extra_heavy`: additional command prefixes classified as heavy (e.g. `["just test", "make e2e"]`).
- `never_heavy`: command prefixes always treated as light; `never_heavy` overrides both built-in rules and `extra_heavy`.

### `[receipts]`

- `keep_runs`: maximum number of finished run directories retained (default `200`).
- `keep_days`: maximum age in days for finished run directories (default `14`).
- `max_total_logs`: total byte budget across retained `output.log` files (default `1GiB`).
- `record_args`: when `false`, receipts store only the program name instead of full command arguments (useful if commands pass sensitive flags). Environment values are never recorded in receipts.

Retention runs at most once per hour, deleting oldest finished runs first, and never touches active runs.

## Environment variables

| Variable | Overrides |
| --- | --- |
| `RUNLEASH_STATE_DIR` | State directory path (must be absolute) |
| `RUNLEASH_CONFIG` | Global config file path (empty string disables global config) |
| `RUNLEASH_MEMORY` | `run.memory` |
| `RUNLEASH_TIMEOUT` | `run.timeout` |
| `RUNLEASH_QUEUE_TIMEOUT` | `run.queue_timeout` |
| `RUNLEASH_DISK_FLOOR` | `run.disk_floor` |
| `RUNLEASH_THREADS` | `run.threads` |

`RUNLEASH_RUN_ID` is managed internally by `runleash run` for nested-run detection and process tracking.

## CLI flags summary

Use `runleash --version` at the top level. The version flag does not propagate to subcommands. Use `--help` to inspect a command's options.

The CLI declares `--config PATH`, `--no-global-config`, `--no-project-config`, `--color auto|always|never`, `-q/--quiet`, and `-v/--verbose` as global flags.

- `runleash run`: `--memory`, `--timeout`, `--queue-timeout`, `--disk-floor`, `--log-cap`, `--on-log-cap`, `--threads`, `--cwd`, `--output`, `--receipt`, `--label`, `--shell[=PATH]`, `--env KEY=VALUE` (repeatable), `--keep-tmp`, `--json`.
- `runleash check`: `--for agent|run`, `--json`.
- `runleash prune`: `PATH...`, `--apply`, `--yes`, `--kind venv,node-modules,cargo-target,cache,worktree`, `--older-than`, `--min-size`, `--plan`, `--save-plan`, `--keep` (repeatable), `--explain`, `--json`.
- `runleash status`: `--json`, `--recent N`.
- `runleash hook`: `pre-tool-use --agent claude|codex`, `print-config --agent claude|codex`.
- `runleash config`: `show [--json]`, `path [--json]`, `validate [--json]`.

## Inspecting and validating configuration

```sh
runleash config path             # show resolved global config, project config, and state_dir paths
runleash config show             # print every effective setting alongside its source
runleash config validate         # validate config files and ceilings (exit 0 if valid, 2 if invalid)
```

Add `--json` to any `config` subcommand for machine-readable output.
