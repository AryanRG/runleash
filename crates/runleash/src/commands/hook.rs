//! `runleash hook` command handlers (`pre-tool-use` fail-open path and `print-config` stub).

use std::ffi::OsString;
use std::io::{self, Read, Write};

use clap::Parser;
use runleash_core::reason::exit_code;

use crate::cli::{Cli, Command, HookAgentArg, HookArgs, HookSubcommand};

const MAX_HOOK_STDIN_BYTES: u64 = 1024 * 1024;

/// Executes `runleash hook print-config` (or fallback `pre-tool-use` if reached via `clap`).
pub fn execute(_cli: &Cli, args: &HookArgs) -> i32 {
    match args.command {
        HookSubcommand::PreToolUse { .. } => exit_code::OK,
        HookSubcommand::PrintConfig { .. } => {
            let _ = writeln!(
                std::io::stderr(),
                "runleash: `hook print-config` is not yet implemented"
            );
            exit_code::INTERNAL
        }
    }
}

/// Executes the `hook pre-tool-use` path after raw argument detection in `main`.
///
/// Called inside the watchdog and `panic::catch_unwind` wrapper (section 3.8.6).
/// Any error here causes `main` to emit no stdout, at most one stderr line, and exit 0.
pub fn run_pre_tool_use_raw(raw_args: &[OsString]) -> Result<Option<Vec<u8>>, String> {
    #[cfg(feature = "test-hooks")]
    if std::env::var_os("RUNLEASH_TEST_HOOK_PANIC").is_some() {
        #[allow(clippy::panic)]
        {
            panic!("injected hook fault point");
        }
    }

    let parsed = Cli::try_parse_from(raw_args)
        .map_err(|err| format!("invalid arguments ({:?})", err.kind()))?;
    let agent = match parsed.command {
        Command::Hook(HookArgs {
            command: HookSubcommand::PreToolUse { agent },
        }) => agent,
        _ => return Err("not a pre-tool-use invocation".to_owned()),
    };

    // Read stdin up to 1 MiB + 1 byte (section 3.8.2). If stdin blocks without data,
    // the 1-second watchdog in `main` terminates the process with `_exit(0)`.
    let mut input = Vec::new();
    io::stdin()
        .take(MAX_HOOK_STDIN_BYTES + 1)
        .read_to_end(&mut input)
        .map_err(|err| format!("failed reading stdin: {err}"))?;

    if u64::try_from(input.len()).unwrap_or(u64::MAX) > MAX_HOOK_STDIN_BYTES {
        return Ok(None);
    }

    let response = match agent {
        HookAgentArg::Claude => runleash_hook::claude::handle_pre_tool_use(&input),
        HookAgentArg::Codex => runleash_hook::codex::handle_pre_tool_use(&input),
    };

    Ok(response)
}
