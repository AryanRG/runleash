//! `runleash config` command stub (implemented in Milestone 1).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{Cli, ConfigArgs};

pub fn execute(_cli: &Cli, _args: &ConfigArgs) -> i32 {
    let _ = writeln!(
        std::io::stderr(),
        "runleash: `config` is not yet implemented"
    );
    exit_code::INTERNAL
}
