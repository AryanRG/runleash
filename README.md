# runleash

**Run many coding agents on one laptop without freezing it.**

```sh
runleash run -- cargo test       # waits for a slot, then runs under limits
runleash check                   # GO or HOLD: is there room for more work?
runleash prune ~/code            # what could be deleted safely (dry run)
```

Agents are cheap while they type. They get expensive when four of them run the test suite at once. `runleash` gives heavy commands a shared queue, a memory cap, a timeout and guaranteed cleanup. It also finds the `.venv`, `node_modules`, `target/` and worktrees that finished tasks left behind, and deletes only what it can show is regenerable, unused and pushed.

One binary. macOS and Linux. No daemon, no account, no telemetry.

## Status

`runleash` v0.1 is currently under active implementation. The complete v0.1 architecture, safety invariants, and milestone plan live in [docs/design.md](docs/design.md).

## What it does

- **`runleash run`**: shared cross-process slot queue, physical-memory cap (`ri_phys_footprint` on macOS, anon/shmem/swap accounting on Linux), disk-space floor, timeout, private short-path `TMPDIR` cleanup, guardian-backed orphan reaping, and structured JSON receipts.
- **`runleash check`**: machine-readable `GO` or `HOLD` capacity gate using OS memory pressure, swap, cgroup v2 limits, disk space, and active slots.
- **`runleash prune`**: dry-run-by-default safe workspace reaper for regenerable build caches, environments, and stale git worktrees with open-handle checks, descriptor-based symlink/mount defenses, and git unpushed-commit guards.
- **`runleash status`**: inspect running slots, queued jobs, recent receipts, and live pressure readings.
- **`runleash hook`**: fail-open Claude Code and Codex `PreToolUse` hook integration.

## Limits of this tool

- The memory cap is enforced by sampling. A process can exceed it briefly between samples.
- `runleash` is not a sandbox and does not contain hostile code.
- Only commands started through `runleash` are governed.
- On macOS, a process that detaches itself completely within one sampling interval can escape cleanup (see section 5.2 of [docs/design.md](docs/design.md)).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
