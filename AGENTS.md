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
- Never use em dashes in docs, PR descriptions, comments, or commit messages.
