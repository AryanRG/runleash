//! `runleash status` command stub (implemented in Milestone 8).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{Cli, StatusArgs};

pub fn execute(_cli: &Cli, _args: &StatusArgs) -> i32 {
    let _ = writeln!(
        std::io::stderr(),
        "runleash: `status` is not yet implemented"
    );
    exit_code::INTERNAL
}
