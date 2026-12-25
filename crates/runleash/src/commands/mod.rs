//! Command dispatch for all `runleash` subcommands.

pub mod check;
pub mod config;
pub mod guardian;
pub mod hook;
pub mod prune;
pub mod run;
pub mod status;

use std::io::{self, Write};

use runleash_core::reason::exit_code;
use runleash_sys::unix::exit::is_setuid_or_setgid;

use crate::cli::{Cli, Command, HookSubcommand};

/// Refuses execution when running setuid or setgid (section 5.9).
///
/// Returns `Some(125)` after writing the refusal message to `err` when `is_elevated` is `true`.
pub(crate) fn refuse_if_setuid_or_setgid(is_elevated: bool, err: &mut impl Write) -> Option<i32> {
    if is_elevated {
        let _ = writeln!(err, "runleash: refusing to run setuid or setgid");
        return Some(exit_code::INTERNAL);
    }
    None
}

/// Dispatches a parsed CLI command and returns its exit code.
pub fn dispatch(cli: &Cli) -> i32 {
    // Section 5.9: Refuse setuid/setgid execution on all non-hook-pre-tool-use commands.
    // (`hook pre-tool-use` is handled before `clap` in `main` to preserve invariants H1 and H2.)
    let is_pre_tool_use = matches!(
        &cli.command,
        Command::Hook(args) if matches!(args.command, HookSubcommand::PreToolUse { .. })
    );
    if !is_pre_tool_use {
        if let Some(code) = refuse_if_setuid_or_setgid(is_setuid_or_setgid(), &mut io::stderr()) {
            return code;
        }
    }

    match &cli.command {
        Command::Run(args) => run::execute(cli, args),
        Command::Check(args) => check::execute(cli, args),
        Command::Prune(args) => prune::execute(cli, args),
        Command::Status(args) => status::execute(cli, args),
        Command::Hook(args) => hook::execute(cli, args),
        Command::Config(args) => config::execute(cli, args),
        Command::Guardian(args) => guardian::execute(cli, args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_sys::unix::exit::ids_indicate_setuid_or_setgid;

    #[test]
    fn setuid_refusal_allows_normal_execution() {
        assert!(!is_setuid_or_setgid());
        let mut buf = Vec::new();
        assert_eq!(refuse_if_setuid_or_setgid(false, &mut buf), None);
        assert!(buf.is_empty());
    }

    #[test]
    fn setuid_refusal_rejects_mismatched_uid_or_gid_with_exit_125() {
        for elevated in [
            ids_indicate_setuid_or_setgid(1000, 0, 1000, 1000),
            ids_indicate_setuid_or_setgid(1000, 1000, 1000, 0),
        ] {
            assert!(elevated);
            let mut buf = Vec::new();
            assert_eq!(
                refuse_if_setuid_or_setgid(elevated, &mut buf),
                Some(exit_code::INTERNAL)
            );
            assert_eq!(
                String::from_utf8(buf).unwrap(),
                "runleash: refusing to run setuid or setgid\n"
            );
        }
    }
}
