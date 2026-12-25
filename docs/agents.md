# Coding Agent Hook Integration

`runleash hook` integrates with coding agents that support `PreToolUse` shell hooks (Claude Code and Codex). When an agent tries to run a heavy build, test suite, or linter directly, `runleash` can steer it into the shared `runleash run` queue or passively record matches.

Like agent hook systems themselves, `runleash hook` is a **guardrail with incomplete coverage**, not a security sandbox. Complex shell scripts, dynamic commands, or tools not in the classifier can bypass it.

## Hook modes

Configure `[hook]` in `~/.config/runleash/runleash.toml`:

| Mode | Unwrapped heavy command | Light, wrapped, or non-Bash command |
| --- | --- | --- |
| `steer` (default) | Emits a `deny` decision with the exact `runleash run --shell -- '...'` command to run instead. | Silent (exit `0`, empty stdout). |
| `observe` | Emits no permission decision. Appends an event to `<state>/hook/events.jsonl` (rotated at 1 MiB, one backup kept). For Claude Code, also emits `additionalContext` suggesting the wrapped command. For Codex, stdout stays empty. | Silent (exit `0`, empty stdout). |
| `off` | Silent (exit `0`, empty stdout). | Silent (exit `0`, empty stdout). |

Silence means "no opinion": the agent continues through its normal permission flow. `runleash` v0.1 **never** returns `allow`.

## Setup

Use `runleash hook print-config` to generate the exact JSON snippet with a stable absolute path to the `runleash` binary and the directories that any agent sandbox must allow for writing.

### Claude Code

```sh
runleash hook print-config --agent claude
```

Add the printed JSON to `~/.claude/settings.json`:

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

### Codex

```sh
runleash hook print-config --agent codex
```

Add the printed JSON to `~/.codex/hooks.json`, then review and trust the hook inside Codex with `/hooks`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "/opt/homebrew/bin/runleash hook pre-tool-use --agent codex",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

### Stable binary path resolution

`print-config` avoids embedding versioned paths that break after upgrades:

- If `argv[0]` (or its lookup on `PATH`) resolves to the same file (`FileId`) as the running executable, that symlink path is preserved.
- If the path points inside a Homebrew `Cellar` directory and `<prefix>/bin/runleash` resolves to the same file, `<prefix>/bin/runleash` is printed instead.
- If the final path still contains a versioned store (`Cellar` or `/nix/store`), `print-config` warns on stderr that the snippet must be renewed after upgrades.
- Paths containing spaces, quotes, or shell metacharacters are single-quoted cleanly inside the JSON string.

## Sandbox write allowlists

Some agents execute `PreToolUse` hooks outside the sandbox used for shell tool calls. As a result, `runleash hook` may see a writable state directory while `runleash run` inside the sandbox cannot write there.

`runleash hook print-config` prints the two directories that the agent's shell sandbox must allow for writing:

1. **State directory**: `~/.local/state/runleash` (or `RUNLEASH_STATE_DIR`).
2. **Resolved temp root**: explicitly configured `run.tmp_root`, or the automatic OS default (`/private/tmp` on macOS; `/tmp` or `/var/tmp` when `/tmp` is `tmpfs`/`ramfs` on Linux).

### macOS (Seatbelt) and Linux (Landlock)

- **Claude Code**: add both directories to your sandbox writable-paths configuration (Seatbelt on macOS, Landlock/bubblewrap on Linux) so the Bash tool can create lock files, receipts, and `rl-*` temp directories.
- **Codex**: configure workspace-write extra writable roots (Seatbelt on macOS, Landlock on Linux) to include both the state directory and the resolved temp root.

After configuring the hook and sandbox allowlist, verify end-to-end access by asking the agent to run:

```sh
runleash run -- true
```

If the sandbox blocks writes to either path, `runleash run` exits with `125` (it never runs the workload without limits), names the blocked path, and notes that you can either allow the path or set `hook.mode = "observe"`.

## Permission rule warning (why v0.1 steers instead of rewriting)

`runleash` v0.1 uses `steer` (`deny` + suggested command) rather than silent command rewriting:

- Rewriting in Codex requires returning `allow`, which would bypass user approval for arbitrary commands.
- Rewriting in Claude Code changes the command string before permission rules are evaluated, breaking existing rules like `Bash(npm test)`.

When configuring agent auto-approve rules, **do not** add a broad wildcard rule such as `Bash(runleash run *)`: that would auto-approve any arbitrary command passed behind `runleash run`. Instead, write narrow rules for specific commands, such as:

```text
Bash(runleash run --shell -- 'cargo test')
Bash(runleash run --shell -- 'npm test')
```

## Command classification rules

The classifier uses a minimal, non-evaluating shell lexer covering quotes, escapes, comments, redirections, and list/pipeline operators (`;`, `&&`, `||`, `|`, `&`, newline).

1. **Split** the command string into simple commands.
2. **Strip** leading `NAME=value` assignments and transparent prefixes (with their known options) until none remain. If a prefix uses an unknown option, the simple command is treated as light.
3. **Check `runleash`**: any simple command whose program basename after stripping is `runleash` is treated as light, so wrapped `runleash run --shell -- '...'` calls never loop.
4. **Apply overrides and exclusions.** `never_heavy` wins both before and after prefix stripping. Before the first `--`, the flags `--help`, `-h`, and `--version` make a command light. The watch forms `--watch`, `--watch=<value>`, `--watchAll`, `--watch-all`, `--watch-files`, and `--watch-stdin` also count after `--`, as in `npm test -- --watch`.
5. **Match** against the built-in heavy list and `hook.extra_heavy`. If **any** simple command in a compound command is heavy (for example `runleash check && cargo test`), the whole command is heavy.

Heredoc bodies, command substitutions (`$(...)`, `` `...` ``), process substitutions, and unbalanced quotes are not analyzed. If a match would depend on them, the hook stays silent.

Built-in rules also recognize tool-specific exclusions.

- The classifier treats `-w` as a watch flag for Jest, Vitest, `tsc`, webpack, and `vite build`. Watch targets such as `vitest watch`, `webpack watch`, `turbo run watch`, and `nx run-many --target=watch` are light.
- Version and lookup exclusions include `-V` for `pytest`, `tox`, `nox`, and `mypy`, `-v` for `tsc`, `eslint`, `make`/`gmake`, `mvn`/`mvnw`, and `gradle`/`gradlew`, and both `command -v` and `command -V`.
- Dry runs and queries include `make -n` or `-q`, `ninja -n` or `-t`, and `gradle --dry-run` or `-m`.

### Transparent prefixes

Programs are matched by basename, so `/usr/bin/env` and `.venv/bin/python3.12` match automatically.

| Prefix | Options skipped |
| --- | --- |
| `env` | `-i`, `-u NAME`, `--unset=NAME`, `-C DIR`, and `NAME=VALUE` assignments (`-S` is not analyzed) |
| `time`, `nohup` | `-p` for `time` |
| `nice` | `-n N`, `-N`, `--adjustment=N` |
| `timeout`, `gtimeout` | `-k D`, `-s SIG`, `--kill-after=D`, `--signal=SIG`, `--foreground`, `--preserve-status`, `-v`, followed by duration |
| `command` | `-p` (`-v` and `-V` are lookups and always light) |
| `npx`, `bunx`, `pnpm exec`, `yarn exec` | `-y`, `--yes`, `--no-install`, `-p PKG`, `--package=PKG`, `--` |
| `uv run` | `--extra`, `--group`, `--with`, `--package`, `--project`, `--directory`, `--env-file`, `-p`/`--python` (and `=` forms), `--all-extras`, `--all-groups`, `--dev`, `--no-dev`, `--frozen`, `--locked`, `--no-sync`, `--isolated`, `-q`, `--`, plus `-m MODULE` |
| `poetry run` | None |
| `python`, `python3`, `python3.12` (`python[0-9.]*`) | `-u`, `-B`, `-I`, `-E`, `-s`, `-O`, `-W X`, `-X X`, then `-m MODULE` (without `-m`, light) |

### Built-in heavy commands

- **Rust**: `cargo build|test|check|clippy|doc|bench|nextest`
- **Package scripts.** `npm`, `pnpm`, `yarn`, and `bun` match `test`, `run <script>`, and `run-script <script>`. The classifier also recognizes direct scripts such as `pnpm lint` and `yarn build`, plus `bun build`. Script names match `test`, `build`, `lint`, `typecheck`, or `check`, optionally followed by a suffix separated by `:`, `-`, `_`, or `.`. A segment equal to `watch`, `dev`, `serve`, `preview`, or `start` excludes the script. For example, `test:unit` is heavy and `test:unit:watch` is light.
- **JavaScript / TypeScript tools.** The classifier recognizes `jest`, `vitest`, `playwright test`, `cypress run`, `tsc`, `eslint`, `webpack`, `next build`, `vite build`, `turbo run` with heavy tasks, `nx run-many`, and `node --test`.
- **Python**: `pytest`, `tox`, `nox`, `mypy`
- **Go / C++ / Bazel**: `go build|test|vet`, `cmake --build`, `bazel build|test`
- **Make.** `make` and `gmake` match with no target or a target named `all`, `build`, `test`, `tests`, `check`, `lint`, `typecheck`, `bench`, `coverage`, or `ci`. The same four suffix separators apply. The segments `watch`, `dev`, `serve`, `clean`, `help`, `fmt`, and `format` exclude that target.
- **Ninja and JVM tools.** `ninja`, `mvn`, `mvnw`, `gradle`, and `gradlew` match with no goals or when any goal falls outside `clean`, `help`, `tasks`, `dependencies`, `projects`, and `properties`.

### Customizing with `extra_heavy` and `never_heavy`

```toml
[hook]
mode = "steer"
extra_heavy = ["just test", "make e2e", "pytest-watch-ci"]
never_heavy = ["npm run dev", "cargo check --help"]
```

Precision is prioritized over recall: a false denial interrupts workflow, while a missed heavy command can be added with `extra_heavy`.

## Fail-open guarantees (Invariants H1 and H2)

Both Claude Code and Codex treat exit code `2` from a `PreToolUse` hook as "block this tool call", and standard CLI parsers also use exit `2` for argument errors. `runleash` enforces two strict invariants:

- **H1**: `runleash hook pre-tool-use` **never** exits with `2` and **never** returns `allow`.
- **H2**: Any hook failure (malformed JSON, unknown flags, config syntax errors, missing home directory, slow/hung stdin, unreachable filesystem, or an internal panic) results in exit `0`, empty stdout, and at most one line on stderr so the tool call proceeds normally.

Implementation safeguards:

1. `main` inspects raw `argv` **before** invoking `clap`, routing any `hook` subcommand other than `print-config` / `-h` / `--help` directly to the fail-open hook handler.
2. A watchdog thread starts immediately and terminates the process with `_exit(0)` after 1 second (plus up to 250 ms once writing stdout has started) so a blocked stdin or stalled NFS config read can never hang the agent.
3. The hook ignores `SIGPIPE` and wraps execution in `panic::catch_unwind`. It suppresses responses larger than 8 KiB. The watchdog bounds the wait if a stdout write blocks.
4. Before emitting `deny`, the hook checks the state path without creating directories. An existing directory must belong to the effective user and grant the owner write and search permissions. For a missing directory, the nearest existing ancestor must be a writable, searchable directory. If the check fails, the hook stays silent.

## Agent tool timeouts

Waiting in the `runleash` slot queue counts against an agent's shell tool timeout (for example, Claude Code defaults to 2 minutes with a 10-minute maximum). The `steer` message instructs the agent to use a long tool timeout or run the command in the background and not start it twice. If the harness kills `runleash run` with `SIGKILL` anyway, the guardian process reaps the workload, removes its temporary directory, writes a `supervisor_lost` receipt, and releases the slot.

## Instructions for agents without hook support

For coding agents that do not support `PreToolUse` hooks, add this guidance to their instruction file:

```text
Run test suites, builds, linters over the whole project and type checks with `runleash run -- COMMAND`.
It may print "waiting for a slot". That is normal: do not cancel it or start it again.
For exit 75 or 121 to 124, check outcome and reason in the run receipt before classifying the result.
Use runleash run --json -- COMMAND to capture a receipt even when a command never starts.
Retry later for not_started with QUEUE_TIMEOUT or CAPACITY_HOLD. Check DISK_FLOOR before retrying.
An outcome of limit identifies a resource limit. A failed workload can return the same exit codes.
```

## Verified hook protocol details

The `PreToolUse` JSON contract implemented in `crates/runleash-hook` was verified against the Claude Code and Codex `PreToolUse` hook schemas and pinned with contract tests in `crates/runleash-hook/src/{claude,codex}.rs` and `crates/runleash/tests/e2e/hook.rs`:

- **Input**: JSON object up to 1 MiB. Uses only `hook_event_name` (must be `"PreToolUse"`), `tool_name` (must be `"Bash"`), `tool_input.command` (non-empty string), and optional `cwd`. All unknown fields are ignored.
- **Steer output (Claude Code and Codex)**:
  ```json
  {
    "hookSpecificOutput": {
      "hookEventName": "PreToolUse",
      "permissionDecision": "deny",
      "permissionDecisionReason": "Heavy command. Run it through the shared queue instead: runleash run --shell -- 'npm test'. It may wait for a slot, so use a long tool timeout or run it in the background. Do not start it twice."
    }
  }
  ```
- **Observe output (Claude Code only)**:
  ```json
  {
    "hookSpecificOutput": {
      "hookEventName": "PreToolUse",
      "additionalContext": "runleash: this looks like a heavy command. Prefer: runleash run --shell -- 'npm test'"
    }
  }
  ```
- **Observe output (Codex)**: empty stdout; match recorded in `<state>/hook/events.jsonl`.
- **Single-quote escaping**: embedded single quotes in the original command are escaped as `'\''`, verified by property tests that round-trip arbitrary UTF-8 commands through both the internal lexer and `/bin/sh -c`.

Agent hook protocols evolve frequently; if a future Claude Code or Codex release changes `PreToolUse` field names, `runleash hook` fails open (exit `0`, empty stdout) rather than blocking tool execution.
