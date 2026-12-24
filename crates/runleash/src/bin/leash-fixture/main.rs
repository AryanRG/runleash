#![forbid(unsafe_code)]

//! Test workload fixture program (`leash-fixture`), built only with `--features test-hooks`.
//!
//! Provides deterministic process behaviors (allocation, forking, signal handling, log
//! flooding) and filesystem helpers for contract and end-to-end tests.

mod files;
mod process;

use std::io::Write;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "leash-fixture", about = "Test fixture binary for runleash")]
struct FixtureCli {
    #[command(subcommand)]
    command: FixtureCommand,
}

#[derive(Debug, Subcommand)]
enum FixtureCommand {
    /// Exit immediately with the given status code.
    Exit {
        #[arg(default_value_t = 0)]
        code: u8,
    },
    /// Sleep for the specified number of milliseconds.
    Sleep {
        #[arg(long, default_value_t = 50)]
        ms: u64,
    },
    /// Process behavior subcommands (implemented across Milestones 3 and 7).
    Process {
        #[arg(long, default_value_t = 0)]
        alloc_mib: usize,
    },
    /// Filesystem behavior subcommands (implemented across Milestones 4, 9, and 10).
    Files {
        #[arg(long)]
        touch: Option<std::path::PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = FixtureCli::parse();
    let res = match cli.command {
        FixtureCommand::Exit { code } => return ExitCode::from(code),
        FixtureCommand::Sleep { ms } => {
            std::thread::sleep(std::time::Duration::from_millis(ms));
            Ok(())
        }
        FixtureCommand::Process { alloc_mib } => process::run_process_fixture(alloc_mib),
        FixtureCommand::Files { touch } => files::run_files_fixture(touch.as_deref()),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(std::io::stderr(), "leash-fixture: {err}");
            ExitCode::from(1)
        }
    }
}
