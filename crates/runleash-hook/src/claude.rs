//! Claude Code `PreToolUse` protocol handling (section 3.8).

use runleash_core::config::{HookConfig, HookMode};

use crate::{HookAgent, HookOutcome, HookProtocolError, evaluate_pre_tool_use};

/// Evaluates a Claude Code `PreToolUse` JSON payload against `config`.
pub fn evaluate(input: &[u8], config: &HookConfig) -> Result<HookOutcome, HookProtocolError> {
    evaluate_pre_tool_use(input, HookAgent::Claude, config)
}

/// Formats a `PreToolUse` response for Claude Code using default steer configuration.
/// Returns `None` for no opinion or malformed input. Never returns `allow` (invariant H1).
#[must_use]
pub fn handle_pre_tool_use(input: &[u8]) -> Option<Vec<u8>> {
    let config = HookConfig {
        mode: HookMode::Steer,
        extra_heavy: Vec::new(),
        never_heavy: Vec::new(),
    };
    handle_pre_tool_use_with_config(input, &config)
}

/// Formats a `PreToolUse` response for Claude Code using `config`.
/// Returns `None` for no opinion or malformed input. Never returns `allow` (invariant H1).
#[must_use]
pub fn handle_pre_tool_use_with_config(input: &[u8], config: &HookConfig) -> Option<Vec<u8>> {
    match evaluate(input, config) {
        Ok(HookOutcome::Deny { response, .. }) => Some(response),
        Ok(HookOutcome::Observe { response, .. }) => response,
        Ok(HookOutcome::Silent) | Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn bash_event(command: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "session_id": "abc123",
            "cwd": "/home/dev/project",
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {
                "command": command,
                "description": "Run test suite",
                "timeout": 120000,
                "run_in_background": false
            },
            "tool_use_id": "toolu_01ABC"
        }))
        .unwrap()
    }

    #[test]
    fn claude_steer_matches_recorded_protocol_example_exactly() {
        let input = bash_event("npm test");
        let out = handle_pre_tool_use(&input).expect("heavy command must produce denial");
        let parsed: Value = serde_json::from_slice(&out).expect("valid JSON output");

        let expected = json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Heavy command. Run it through the shared queue instead: runleash run --shell -- 'npm test'. It may wait for a slot, so use a long tool timeout or run it in the background. Do not start it twice."
            }
        });
        assert_eq!(parsed, expected);
    }

    #[test]
    fn claude_observe_matches_recorded_protocol_example_exactly() {
        let cfg = HookConfig {
            mode: HookMode::Observe,
            extra_heavy: Vec::new(),
            never_heavy: Vec::new(),
        };
        let input = bash_event("npm test");
        let out = handle_pre_tool_use_with_config(&input, &cfg)
            .expect("claude observe mode emits additionalContext");
        let parsed: Value = serde_json::from_slice(&out).expect("valid JSON output");

        let expected = json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": "runleash: this looks like a heavy command. Prefer: runleash run --shell -- 'npm test'"
            }
        });
        assert_eq!(parsed, expected);
        assert!(
            parsed["hookSpecificOutput"]
                .get("permissionDecision")
                .is_none(),
            "observe mode must not set permissionDecision"
        );
    }

    #[test]
    fn claude_off_mode_and_light_and_other_tools_are_silent() {
        let off = HookConfig {
            mode: HookMode::Off,
            extra_heavy: Vec::new(),
            never_heavy: Vec::new(),
        };
        assert_eq!(
            handle_pre_tool_use_with_config(&bash_event("cargo test"), &off),
            None
        );
        assert_eq!(handle_pre_tool_use(&bash_event("git status")), None);

        let read_tool = serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": { "file_path": "/tmp/a.rs" }
        }))
        .unwrap();
        assert_eq!(handle_pre_tool_use(&read_tool), None);

        let post_tool = serde_json::to_vec(&json!({
            "hook_event_name": "PostToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": "cargo test" }
        }))
        .unwrap();
        assert_eq!(handle_pre_tool_use(&post_tool), None);
    }

    #[test]
    fn claude_unknown_extra_fields_are_ignored_and_quotes_escaped() {
        let input = serde_json::to_vec(&json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "unknown_top_level": { "nested": [1, 2, 3] },
            "tool_input": {
                "command": "pytest -k 'foo bar'",
                "extra_nested_flag": true
            }
        }))
        .unwrap();
        let out = handle_pre_tool_use(&input).expect("must deny heavy command");
        let parsed: Value = serde_json::from_slice(&out).expect("valid JSON");
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
        let reason = parsed["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .expect("reason string");
        assert!(
            reason.contains("runleash run --shell -- 'pytest -k '\\''foo bar'\\'''"),
            "unexpected quoted hint: {reason}"
        );
    }

    #[test]
    fn claude_malformed_and_oversized_inputs_return_none() {
        assert_eq!(handle_pre_tool_use(b"{broken json"), None);
        assert_eq!(handle_pre_tool_use(b""), None);

        let oversized = vec![b' '; crate::MAX_HOOK_STDIN_BYTES + 1];
        assert_eq!(handle_pre_tool_use(&oversized), None);
    }
}
