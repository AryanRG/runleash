# Contributing to runleash

Thank you for your interest in contributing to `runleash`. Because `runleash` signals processes and deletes files, correctness and safety invariants always come before speed or convenience.

## Before you start

1. Read [AGENTS.md](AGENTS.md) for the coding rules, crate boundaries, and testing guidelines.
2. Read [docs/design.md](docs/design.md) before changing behavior. Invariants **R1 to R7**, **P1 to P5**, and **H1 to H2** are binding.
3. Review [SECURITY.md](SECURITY.md) if your change touches process signaling, descriptor-based filesystem operations, Git invocation, or state-directory permissions.

## Toolchain and MSRV

- Minimum Supported Rust Version (MSRV): **Rust 1.85** (edition 2024), pinned in [rust-toolchain.toml](rust-toolchain.toml).
- Supported platforms: macOS 13+ (`aarch64`, `x86_64`) and Linux 5.4+ (`x86_64`, `aarch64`).
- `runleash-sys` is the only crate permitted to use `unsafe`, and every `unsafe` block requires a `SAFETY:` comment.
- Do not use `unwrap`, `expect`, or `panic!` outside tests.
- Do not add runtime dependencies without explaining why in the pull request.

## Verification commands

Run formatting, lints, and tests before opening a pull request:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --exclude runleash --locked
cargo test -p runleash --locked --bins
cargo test -p runleash --locked --features test-hooks --test e2e --test contract -- --test-threads=2
```

Notes:

- Never combine `--features test-hooks` with `--workspace`. Only `runleash-governor`, `runleash-prune`, and `runleash` define `test-hooks`.
- Tests in `crates/runleash/tests/privileged` require Linux mounts and run via `./scripts/run-privileged-tests.sh` in CI.
- A Linux machine cannot compile or test the macOS modules. Push your branch and verify the `macos-latest` CI jobs before reporting macOS behavior as tested.

## Pull request guidelines

- Keep one topic per pull request. Changes to shared interfaces (`traits.rs`, `reason.rs`, `schemas/`, workspace `Cargo.toml`, or `.github/workflows/`) belong in focused pull requests.
- Every bug fix starts with a test that fails without the fix.
- New reason codes must be added to `crates/runleash-core/src/reason.rs` along with JSON Schema and documentation updates in the same pull request.
- In your pull request description, state what changed, which invariants are affected, which tests ran on which OS, and what was not tested.
- Never commit personal paths, tokens, logs, or receipts, and do not use em dashes in docs, comments, commit messages, or pull request descriptions.

## Security issues

Do not open a public issue or pull request for suspected security vulnerabilities. Follow the private reporting process in [SECURITY.md](SECURITY.md).
