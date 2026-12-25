//! Codex `PreToolUse` protocol handling (section 3.8).

use runleash_core::config::{HookConfig, HookMode};

use crate::{HookAgent, HookOutcome, HookProtocolError, evaluate_pre_tool_use};

/// Evaluates a Codex `PreToolUse` JSON payload against `config`.
pub fn evaluate(input: &[u8], config: &HookConfig) -> Result<HookOutcome, HookProtocolError> {
    evaluate_pre_tool_use(input, HookAgent::Codex, config)
}

/// Formats a `PreToolUse` response for Codex using default steer configuration.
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

/// Formats a `PreToolUse` response for Codex using `config`.
/// Returns `None` for no opinion, observe mode (local log only), or malformed input.
/// Never returns `allow` (invariant H1).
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
    fn codex_steer_matches_recorded_protocol_example_exactly() {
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
    fn codex_observe_returns_observe_outcome_with_no_stdout() {
        let cfg = HookConfig {
            mode: HookMode::Observe,
            extra_heavy: Vec::new(),
            never_heavy: Vec::new(),
        };
        let input = bash_event("cargo test");
        let outcome = evaluate(&input, &cfg).expect("valid event");
        match outcome {
            HookOutcome::Observe {
                command,
                cwd,
                response,
            } => {
                assert_eq!(command, "cargo test");
                assert_eq!(cwd.as_deref(), Some("/home/dev/project"));
                assert_eq!(response, None);
            }
            other => panic!("expected Observe with None response, got {other:?}"),
        }
        assert_eq!(handle_pre_tool_use_with_config(&input, &cfg), None);
    }

    #[test]
    fn codex_light_and_non_bash_and_off_are_silent() {
        let off = HookConfig {
            mode: HookMode::Off,
            extra_heavy: Vec::new(),
            never_heavy: Vec::new(),
        };
        assert_eq!(
            handle_pre_tool_use_with_config(&bash_event("cargo test"), &off),
            None
        );
        assert_eq!(handle_pre_tool_use(&bash_event("make clean")), None);
        assert_eq!(handle_pre_tool_use(b"not json"), None);
    }
}
