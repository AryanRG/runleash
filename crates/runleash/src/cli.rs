#![allow(dead_code)]

//! Complete CLI argument and subcommand definitions (section 3.1 to 3.8).

use std::ffi::OsString;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Global color preference.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, ValueEnum)]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

/// Top-level CLI structure for `runleash`.
#[derive(Debug, Parser)]
#[command(
    name = "runleash",
    version,
    about = "Limit heavy commands from parallel coding agents and safely reap leftover build artifacts"
)]
pub struct Cli {
    /// Path to an explicit global config file.
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Disable reading the global configuration file.
    #[arg(long, global = true)]
    pub no_global_config: bool,

    /// Disable reading the project `runleash.toml` file.
    #[arg(long, global = true)]
    pub no_project_config: bool,

    /// Colorize human output.
    #[arg(long, global = true, value_enum, default_value_t = ColorChoice::Auto)]
    pub color: ColorChoice,

    /// Suppress non-essential diagnostics.
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// Emit verbose diagnostics.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Wait for a slot and run a heavy command under resource limits.
    Run(RunArgs),
    /// Report GO or HOLD for starting an agent or heavy run.
    Check(CheckArgs),
    /// Scan and optionally remove verified regenerable artifacts and clean worktrees.
    Prune(PruneArgs),
    /// Show active runs, waiters, recent receipts, and system pressure.
    Status(StatusArgs),
    /// Agent PreToolUse hook integration.
    Hook(HookArgs),
    /// Inspect and validate effective configuration.
    Config(ConfigArgs),
    /// Internal guardian subprocess (hidden).
    #[command(hide = true)]
    Guardian(GuardianArgs),
}

/// Log cap action flag values.
#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum OnLogCapArg {
    Truncate,
    Kill,
}

/// Output mode flag values.
#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum OutputModeArg {
    Stream,
    Log,
    Both,
}

/// Arguments for `runleash run` (section 3.3.1).
#[derive(Debug, Args)]
pub struct RunArgs {
    /// Physical memory cap for the whole process tree (e.g. 4GiB).
    #[arg(long, value_name = "SIZE")]
    pub memory: Option<String>,

    /// Wall-clock timeout after the workload starts (0 disables it).
    #[arg(long, value_name = "DURATION")]
    pub timeout: Option<String>,

    /// Maximum wait for a slot and capacity (0 tries once).
    #[arg(long, value_name = "DURATION")]
    pub queue_timeout: Option<String>,

    /// Minimum free space required on watched volumes.
    #[arg(long, value_name = "SIZE")]
    pub disk_floor: Option<String>,

    /// Maximum output log file size.
    #[arg(long, value_name = "SIZE")]
    pub log_cap: Option<String>,

    /// Behavior when the log cap is reached.
    #[arg(long, value_enum)]
    pub on_log_cap: Option<OnLogCapArg>,

    /// Runtime thread cap (`N`, `auto`, or `off`).
    #[arg(long, value_name = "N|auto|off")]
    pub threads: Option<String>,

    /// Working directory for the workload.
    #[arg(long, value_name = "PATH")]
    pub cwd: Option<PathBuf>,

    /// Where workload output is sent.
    #[arg(long, value_enum)]
    pub output: Option<OutputModeArg>,

    /// Also write the receipt JSON to this new file path (supervisor only).
    #[arg(long, value_name = "PATH")]
    pub receipt: Option<PathBuf>,

    /// Human-readable label shown in `status`.
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,

    /// Run a single command string via a shell (`-c`), defaulting to `bash` or `sh`.
    #[arg(
        long,
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = "",
        require_equals = true
    )]
    pub shell: Option<String>,

    /// Workload environment override in `KEY=VALUE` form (repeatable).
    #[arg(long = "env", value_name = "KEY=VALUE")]
    pub env_overrides: Vec<String>,

    /// Keep the private temp directory after exit and print its path.
    #[arg(long)]
    pub keep_tmp: bool,

    /// Print only the final receipt JSON on stdout (implies `--output log`).
    #[arg(long)]
    pub json: bool,

    /// Command and arguments to execute. Interactive terminal programs are out of scope.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<OsString>,
}

/// Target audience for `runleash check --for`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, ValueEnum)]
pub enum CheckForArg {
    #[default]
    Agent,
    Run,
}

/// Arguments for `runleash check` (section 3.4).
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Check capacity for launching an agent or starting a heavy run.
    #[arg(long = "for", value_enum, default_value_t = CheckForArg::Agent)]
    pub target: CheckForArg,

    /// Output JSON (`runleash.check/v1`).
    #[arg(long)]
    pub json: bool,
}

/// Artifact kind selection values for `runleash prune --kind`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum PruneKindArg {
    Venv,
    #[value(name = "node-modules")]
    NodeModules,
    #[value(name = "cargo-target")]
    CargoTarget,
    Cache,
    Worktree,
}

/// Arguments for `runleash prune` (section 3.5.1).
#[derive(Debug, Args)]
pub struct PruneArgs {
    /// Roots to scan (defaults to current directory).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,

    /// Delete selected items. Without `--apply`, performs a dry run.
    #[arg(long)]
    pub apply: bool,

    /// Skip interactive confirmation (required with `--apply` when stdin is not a TTY).
    #[arg(long)]
    pub yes: bool,

    /// Artifact kinds to list (comma-separated or repeatable).
    #[arg(long, value_enum, value_delimiter = ',')]
    pub kind: Vec<PruneKindArg>,

    /// Minimum time since last observed activity.
    #[arg(long, value_name = "DURATION")]
    pub older_than: Option<String>,

    /// Ignore artifacts smaller than this size.
    #[arg(long, value_name = "SIZE")]
    pub min_size: Option<String>,

    /// Restrict `--apply` to items present in a saved plan file.
    #[arg(long, value_name = "FILE")]
    pub plan: Option<PathBuf>,

    /// Write the dry-run plan to a new file.
    #[arg(long, value_name = "FILE")]
    pub save_plan: Option<PathBuf>,

    /// Protect a path, everything below it, and everything above it (repeatable).
    #[arg(long, value_name = "PATH")]
    pub keep: Vec<PathBuf>,

    /// Show every refused item with all refusal reasons.
    #[arg(long)]
    pub explain: bool,

    /// Output JSON (`runleash.prune/v1`).
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `runleash status` (section 3.6).
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Output JSON (`runleash.status/v1`).
    #[arg(long)]
    pub json: bool,

    /// Maximum number of recent runs to display.
    #[arg(long, value_name = "N")]
    pub recent: Option<usize>,
}

/// Supported coding agents for `runleash hook`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, ValueEnum)]
pub enum HookAgentArg {
    Claude,
    Codex,
}

/// Arguments for `runleash hook` (section 3.8).
#[derive(Debug, Args)]
pub struct HookArgs {
    #[command(subcommand)]
    pub command: HookSubcommand,
}

/// Subcommands of `runleash hook`.
#[derive(Debug, Subcommand)]
pub enum HookSubcommand {
    /// Handle a `PreToolUse` event from stdin (handled before `clap` in `main`).
    PreToolUse {
        #[arg(long, value_enum)]
        agent: HookAgentArg,
    },
    /// Print the hook configuration snippet for an agent.
    PrintConfig {
        #[arg(long, value_enum)]
        agent: HookAgentArg,
    },
}

/// Arguments for `runleash config` (section 3.1).
#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

/// Subcommands of `runleash config`.
#[derive(Debug, Subcommand)]
pub enum ConfigSubcommand {
    /// Print effective configuration values and their sources.
    Show {
        #[arg(long)]
        json: bool,
    },
    /// Print configuration and state directory paths.
    Path {
        #[arg(long)]
        json: bool,
    },
    /// Validate configuration files and report errors.
    Validate {
        #[arg(long)]
        json: bool,
    },
}

/// Arguments for the hidden `runleash guardian` subprocess (section 4.6).
#[derive(Debug, Args)]
pub struct GuardianArgs {
    #[arg(long, value_name = "PATH")]
    pub run_dir: PathBuf,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_shell_flag_requires_equals_and_does_not_swallow_command() {
        let parsed = Cli::try_parse_from(["runleash", "run", "--shell", "npm test"]).unwrap();
        let Command::Run(run) = parsed.command else {
            panic!("expected run command");
        };
        assert_eq!(run.shell.as_deref(), Some(""));
        assert_eq!(run.command, vec![OsString::from("npm test")]);

        let parsed = Cli::try_parse_from(["runleash", "run", "--shell", "--", "npm test"]).unwrap();
        let Command::Run(run) = parsed.command else {
            panic!("expected run command");
        };
        assert_eq!(run.shell.as_deref(), Some(""));
        assert_eq!(run.command, vec![OsString::from("npm test")]);

        let parsed =
            Cli::try_parse_from(["runleash", "run", "--shell=/bin/zsh", "npm test"]).unwrap();
        let Command::Run(run) = parsed.command else {
            panic!("expected run command");
        };
        assert_eq!(run.shell.as_deref(), Some("/bin/zsh"));
        assert_eq!(run.command, vec![OsString::from("npm test")]);
    }
}
