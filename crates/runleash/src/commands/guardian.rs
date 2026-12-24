//! Hidden `runleash guardian` subprocess command stub (implemented in Milestone 7).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{Cli, GuardianArgs};

pub fn execute(_cli: &Cli, _args: &GuardianArgs) -> i32 {
    let _ = writeln!(
        std::io::stderr(),
        "runleash: `guardian` is not yet implemented"
    );
    exit_code::INTERNAL
}
