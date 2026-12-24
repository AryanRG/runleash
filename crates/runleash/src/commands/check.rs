//! `runleash check` command stub (implemented in Milestone 2).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{CheckArgs, Cli};

pub fn execute(_cli: &Cli, _args: &CheckArgs) -> i32 {
    let _ = writeln!(
        std::io::stderr(),
        "runleash: `check` is not yet implemented"
    );
    exit_code::INTERNAL
}
