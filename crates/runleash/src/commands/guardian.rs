//! Hidden `runleash guardian` subprocess command (section 4.6).

use runleash_core::reason::exit_code;
use runleash_governor::run_guardian;

use crate::cli::{Cli, GuardianArgs};

/// Executes the hidden `runleash guardian --run-dir <PATH>` subprocess.
pub fn execute(_cli: &Cli, args: &GuardianArgs) -> i32 {
    match run_guardian(&args.run_dir) {
        Ok(()) => exit_code::OK,
        Err(_) => exit_code::INTERNAL,
    }
}
