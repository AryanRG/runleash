//! Command dispatch for all `runleash` subcommands.

pub mod check;
pub mod config;
pub mod guardian;
pub mod hook;
pub mod prune;
pub mod run;
pub mod status;

use crate::cli::{Cli, Command};

/// Dispatches a parsed CLI command and returns its exit code.
pub fn dispatch(cli: &Cli) -> i32 {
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
