//! `runleash run` command stub (implemented in Milestone 7).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{Cli, RunArgs};

pub fn execute(_cli: &Cli, _args: &RunArgs) -> i32 {
    let _ = writeln!(std::io::stderr(), "runleash: `run` is not yet implemented");
    exit_code::INTERNAL
}
