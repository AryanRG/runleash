//! Output renderer for `runleash hook print-config` (implemented in Milestone 5).

use crate::cli::HookAgentArg;

/// Formats the agent hook snippet placeholder.
#[must_use]
pub fn format_hook_snippet(agent: HookAgentArg, binary_path: &str) -> String {
    let agent_name = match agent {
        HookAgentArg::Claude => "claude",
        HookAgentArg::Codex => "codex",
    };
    format!("{binary_path} hook pre-tool-use --agent {agent_name}")
}
