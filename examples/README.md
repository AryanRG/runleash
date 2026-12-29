# runleash examples

Use these presets as **global** configs. Project files only accept a
[subset of settings](../docs/configuration.md#project-file-restrictions).

| Preset | When to use it |
| --- | --- |
| [macbook-16gb.toml](macbook-16gb.toml) | Two to four agents on a 16 GB Mac. Two heavy slots, a 3 GiB cap per run and a 20 GiB disk floor. |
| [linux-workstation.toml](linux-workstation.toml) | Longer builds on a 32 to 64 GB workstation. Slot count and per-run memory are recalculated from the smaller cgroup v2 limit. |
| [ci-runner.toml](ci-runner.toml) | A disposable runner. One run at a time, a 30-second queue wait, a 10-minute timeout and a capped log. |

Run these commands from the repository root to preview a preset before installing it.

```sh
preset=examples/macbook-16gb.toml
runleash --config "$preset" --no-project-config config validate
runleash --config "$preset" --no-project-config config show
```

For a personal machine, copy the selected file to `~/.config/runleash/runleash.toml`
or merge its settings into your existing file. In the Mac preset, change `~/code`
to an existing directory containing related projects. The [prune scan](../docs/prune-safety.md)
reads that directory to find dependencies. Choose the cleanup target separately
with a dry run such as `runleash prune ~/code/my-project`.

In CI, select the file for one command. Replace `echo ready` with your build or test command.

```sh
runleash --config examples/ci-runner.toml --no-project-config run --json -- echo ready
```

If the workload starts, the JSON receipt lists the output file under `log.path`. Save it before the runner exits.

## Policy check in CI

[policy-ci.sh](policy-ci.sh) runs a [PostgreSQL policy suite](https://github.com/AryanRG/mcp-wicket/tree/42d7aab10dacff518496edbe902edd7f636cf4c0/examples/postgres-readonly) with the one-slot CI preset. It needs Runleash, Node.js 22.12+ with npm, curl and at least 5 GiB of free disk. It downloads the pinned examples and CLI. The policy tests use no database or credentials.

From the repository root, run these commands separately.

```sh
sh examples/policy-ci.sh
sh examples/policy-ci.sh --fail
```

The first run passes 12 cases. The second replaces a `SELECT` with an `UPDATE` in a temporary copy of the suite. The policy denies the write, so the old expectation fails and the script exits with status 1. No SQL is executed.

The script prints the test log to stderr and a JSON receipt to stdout. Redirect stdout to save the receipt as a CI artifact. The temporary log and state directory are removed on exit.

## Claude Code

Merge [claude-code-hook.json](claude-code-hook.json) into `~/.claude/settings.json`
if your binary is at `/opt/homebrew/bin/runleash`. For other installations, use
`runleash hook print-config --agent claude` to generate the snippet with your binary's
path. Follow the [sandbox setup](../docs/agents.md#sandbox-write-allowlists) and
ask Claude Code to run `runleash run -- true` to check access.
