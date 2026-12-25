//! Output renderer for `runleash hook print-config` (section 3.8.6).

use std::fmt::Write as _;
use std::path::PathBuf;

use runleash_hook::lexer::shell_quote_if_needed;
use serde_json::json;

use crate::cli::HookAgentArg;

/// Data required to render `runleash hook print-config` output and guidance.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PrintConfigInfo {
    pub agent: HookAgentArg,
    pub binary_path: PathBuf,
    pub versioned_path_warning: Option<String>,
    pub state_dir: PathBuf,
    pub tmp_root: PathBuf,
    pub warnings: Vec<String>,
}

/// Formats the shell command string embedded in the agent hook snippet,
/// single-quoting `binary_path` if it contains characters outside
/// `A-Z a-z 0-9 _ @ % + = : , . / -` (section 3.8.6 step 5).
#[must_use]
pub fn format_hook_snippet(agent: HookAgentArg, binary_path: &str) -> String {
    let agent_name = agent_name_str(agent);
    let quoted = shell_quote_if_needed(binary_path);
    format!("{quoted} hook pre-tool-use --agent {agent_name}")
}

/// Formats the pretty-printed JSON snippet for `~/.claude/settings.json` or
/// `~/.codex/hooks.json` (section 3.8.6).
pub fn format_print_config_json(
    agent: HookAgentArg,
    binary_path: &str,
) -> Result<String, serde_json::Error> {
    let command = format_hook_snippet(agent, binary_path);
    let payload = json!({
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": command,
                            "timeout": 5
                        }
                    ]
                }
            ]
        }
    });
    serde_json::to_string_pretty(&payload)
}

/// Formats the accompanying stderr guidance, sandbox write allowlist, and warnings
/// for `runleash hook print-config` (section 3.8.6).
#[must_use]
pub fn format_print_config_notes(info: &PrintConfigInfo) -> String {
    let mut out = String::new();
    match info.agent {
        HookAgentArg::Claude => {
            let _ = writeln!(out, "Add the JSON snippet to ~/.claude/settings.json.");
        }
        HookAgentArg::Codex => {
            let _ = writeln!(
                out,
                "Add the JSON snippet to ~/.codex/hooks.json, then review and trust the hook with /hooks."
            );
        }
    }

    let _ = writeln!(
        out,
        "Sandbox write allowlist (must be writable by the agent's shell tool):"
    );
    let _ = writeln!(out, "  state_dir: {}", info.state_dir.to_string_lossy());
    let _ = writeln!(out, "  tmp_root:  {}", info.tmp_root.to_string_lossy());
    let _ = writeln!(
        out,
        "Verify sandbox access by running: runleash run -- true"
    );

    if let Some(warn) = &info.versioned_path_warning {
        let _ = writeln!(out, "runleash: warning: {warn}");
    }
    for warn in &info.warnings {
        let _ = writeln!(out, "runleash: warning: {warn}");
    }

    out
}

#[must_use]
const fn agent_name_str(agent: HookAgentArg) -> &'static str {
    match agent {
        HookAgentArg::Claude => "claude",
        HookAgentArg::Codex => "codex",
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    #[test]
    fn print_config_json_matches_spec_structure() {
        let json_str =
            format_print_config_json(HookAgentArg::Claude, "/opt/homebrew/bin/runleash").unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        let expected = json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "/opt/homebrew/bin/runleash hook pre-tool-use --agent claude",
                                "timeout": 5
                            }
                        ]
                    }
                ]
            }
        });
        assert_eq!(parsed, expected);
    }

    #[test]
    fn print_config_quotes_spaces_and_quotes_in_binary_path() {
        let json_str =
            format_print_config_json(HookAgentArg::Codex, "/tmp/my dir/it's/runleash").unwrap();
        let parsed: Value = serde_json::from_str(&json_str).unwrap();
        let cmd = parsed["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert_eq!(
            cmd,
            "'/tmp/my dir/it'\\''s/runleash' hook pre-tool-use --agent codex"
        );
    }

    #[test]
    fn print_config_notes_include_codex_trust_hint_and_sandbox_allowlist() {
        let info = PrintConfigInfo {
            agent: HookAgentArg::Codex,
            binary_path: PathBuf::from("/opt/homebrew/Cellar/runleash/0.1.0/bin/runleash"),
            versioned_path_warning: Some("renew after upgrade".to_owned()),
            state_dir: PathBuf::from("/home/dev/.local/state/runleash"),
            tmp_root: PathBuf::from("/tmp"),
            warnings: Vec::new(),
        };
        let notes = format_print_config_notes(&info);
        assert!(notes.contains("~/.codex/hooks.json"));
        assert!(notes.contains("/hooks"));
        assert!(notes.contains("/home/dev/.local/state/runleash"));
        assert!(notes.contains("/tmp"));
        assert!(notes.contains("renew after upgrade"));
    }

    #[test]
    fn format_hook_snippet_handles_plain_and_metachar_paths() {
        assert_eq!(
            format_hook_snippet(HookAgentArg::Claude, "/usr/local/bin/runleash"),
            "/usr/local/bin/runleash hook pre-tool-use --agent claude"
        );
        assert_eq!(
            format_hook_snippet(HookAgentArg::Claude, "/opt/a$b/runleash"),
            "'/opt/a$b/runleash' hook pre-tool-use --agent claude"
        );
    }
}
