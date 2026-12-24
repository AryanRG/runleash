//! `runleash prune` command stub (implemented in Milestones 9 and 10).

use std::io::Write;

use runleash_core::reason::exit_code;

use crate::cli::{Cli, PruneArgs};

pub fn execute(_cli: &Cli, _args: &PruneArgs) -> i32 {
    let _ = writeln!(
        std::io::stderr(),
        "runleash: `prune` is not yet implemented"
    );
    exit_code::INTERNAL
}
