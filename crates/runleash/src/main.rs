#![forbid(unsafe_code)]

//! `runleash` CLI binary entry point.
//!
//! Invariants H1 and H2 require recognizing `hook pre-tool-use` from raw `args_os()`
//! before invoking `clap`, and guarding the entire hook path with a 1-second `_exit(0)`
//! watchdog and `panic::catch_unwind` (section 3.8.6).

mod cli;
mod commands;
mod render;

use std::ffi::{OsStr, OsString};
use std::io::Write;
use std::panic::{self, AssertUnwindSafe};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread;
use std::time::Duration;

use clap::Parser;
use runleash_core::reason::exit_code;

const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(1);
const WATCHDOG_WRITE_GRACE: Duration = Duration::from_millis(250);
const MAX_HOOK_OUTPUT_BYTES: usize = 8 * 1024;

const HOOK_STATE_RUNNING: u8 = 0;
const HOOK_STATE_WRITING: u8 = 1;
const HOOK_STATE_TIMED_OUT: u8 = 2;

fn main() -> ExitCode {
    let raw_args: Vec<OsString> = std::env::args_os().collect();
    if is_hook_pre_tool_use_invocation(&raw_args) {
        run_hook_fail_open(&raw_args);
    }

    let parsed = match cli::Cli::try_parse_from(&raw_args) {
        Ok(cli) => cli,
        Err(err) => {
            let code = err.exit_code();
            let _ = err.print();
            return exit_code_to_process(code);
        }
    };

    let code = commands::dispatch(&parsed);
    exit_code_to_process(code)
}

fn exit_code_to_process(code: i32) -> ExitCode {
    let byte = u8::try_from(code).unwrap_or(125);
    ExitCode::from(byte)
}

/// Inspects raw `argv` before `clap` to decide whether the fail-open hook path must run
/// (section 3.8.6, invariants H1 and H2).
///
/// Rules:
/// - Skips `argv[0]`.
/// - Stops and returns `false` on `--`.
/// - Skips global options and their values (`--config`, `--color`), and skips unknown
///   options and unknown non-subcommand tokens/values.
/// - Returns `false` immediately upon encountering a known non-hook subcommand
///   (`run`, `check`, `prune`, `status`, `config`, `guardian`, `help`).
/// - Takes the hook path iff `hook` is reached and the immediately following token
///   is NOT `print-config`, `--help`, or `-h`.
pub(crate) fn is_hook_pre_tool_use_invocation<S: AsRef<OsStr>>(args: &[S]) -> bool {
    let mut iter = args.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        let os = arg.as_ref();
        let bytes = os.as_encoded_bytes();

        if bytes == b"--" {
            return false;
        }

        if bytes.len() > 1 && bytes[0] == b'-' {
            if bytes == b"--config" || bytes == b"--color" {
                // A file named `hook` is valid in `--config hook check`. The pair
                // `hook pre-tool-use` can only be a hook with a missing option value.
                if let Some(value) = iter.next() {
                    if value.as_ref() == OsStr::new("--") {
                        return false;
                    }
                    let next: Option<&OsStr> = iter.peek().copied().map(AsRef::as_ref);
                    if value.as_ref() == OsStr::new("hook")
                        && next == Some(OsStr::new("pre-tool-use"))
                    {
                        return true;
                    }
                }
            }
            continue;
        }

        match bytes {
            b"hook" => {
                return match iter.next() {
                    None => true,
                    Some(next) => {
                        let next_bytes = next.as_ref().as_encoded_bytes();
                        next_bytes != b"print-config"
                            && next_bytes != b"--help"
                            && next_bytes != b"-h"
                    }
                };
            }
            b"run" | b"check" | b"prune" | b"status" | b"config" | b"guardian" | b"help" => {
                return false;
            }
            _ => {
                // Skip unknown tokens or values of unknown/misspelled global options
                // (for example `--agent claude` or `--confg /x.toml` before `hook`).
                continue;
            }
        }
    }

    false
}

/// Executes the fail-open `hook pre-tool-use` path. Every exit path returns status 0.
fn run_hook_fail_open(raw_args: &[OsString]) -> ! {
    let state = Arc::new(AtomicU8::new(HOOK_STATE_RUNNING));
    let watchdog_state = Arc::clone(&state);

    let spawn_res = thread::Builder::new()
        .name("hook-watchdog".to_owned())
        .spawn(move || {
            thread::sleep(WATCHDOG_TIMEOUT);
            match watchdog_state.compare_exchange(
                HOOK_STATE_RUNNING,
                HOOK_STATE_TIMED_OUT,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => runleash_sys::unix::exit::exit_immediate(exit_code::OK),
                Err(HOOK_STATE_WRITING) => {
                    thread::sleep(WATCHDOG_WRITE_GRACE);
                    runleash_sys::unix::exit::exit_immediate(exit_code::OK);
                }
                Err(_) => runleash_sys::unix::exit::exit_immediate(exit_code::OK),
            }
        });

    if spawn_res.is_err() {
        runleash_sys::unix::exit::exit_immediate(exit_code::OK);
    }

    let _ = runleash_sys::unix::signals::ignore_sigpipe();

    // Suppress Rust's default panic/backtrace stderr output on the fail-open hook path
    // so panics never leak multiple lines onto stderr (invariant H2).
    panic::set_hook(Box::new(|_| {}));

    let outcome = panic::catch_unwind(AssertUnwindSafe(|| {
        commands::hook::run_pre_tool_use_raw(raw_args)
    }));

    match outcome {
        Ok(Ok(Some(bytes))) if !bytes.is_empty() && bytes.len() <= MAX_HOOK_OUTPUT_BYTES => {
            if state
                .compare_exchange(
                    HOOK_STATE_RUNNING,
                    HOOK_STATE_WRITING,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                let _ = runleash_sys::unix::exit::write_stdout_single(&bytes);
            }
        }
        Ok(Ok(_)) => {}
        Ok(Err(msg)) => {
            let _ = writeln!(std::io::stderr(), "runleash: hook error: {msg}");
        }
        Err(_) => {
            let _ = writeln!(std::io::stderr(), "runleash: hook internal panic");
        }
    }

    runleash_sys::unix::exit::exit_immediate(exit_code::OK);
}

#[cfg(test)]
mod tests {
    use super::is_hook_pre_tool_use_invocation;

    #[test]
    fn h1_hook_detection_handles_valid_and_malformed_invocations() {
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "hook",
            "pre-tool-use",
            "--agent",
            "claude"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--bad",
            "hook",
            "pre-tool-use"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--agent",
            "claude",
            "hook",
            "pre-tool-use"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--confg",
            "/x.toml",
            "hook",
            "pre-tool-use"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "hook",
            "pre-tool-usee"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&["runleash", "hook"]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--config",
            "/tmp/cfg.toml",
            "hook",
            "pre-tool-use"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--color",
            "never",
            "-q",
            "hook",
            "pre-tool-use"
        ]));
        assert!(is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--config=/tmp/cfg.toml",
            "hook",
            "pre-tool-use"
        ]));
    }

    #[test]
    fn h1_hook_detection_excludes_normal_commands_and_print_config() {
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash",
            "hook",
            "print-config",
            "--agent",
            "claude"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "hook", "--help"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "hook", "-h"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "run", "--label", "hook", "--", "true"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "prune", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "check", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "status", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "config", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "guardian", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "help", "hook"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash", "--config", "hook", "check"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&[
            "runleash",
            "--",
            "hook",
            "pre-tool-use"
        ]));
        assert!(!is_hook_pre_tool_use_invocation(&["runleash"]));
    }
}
