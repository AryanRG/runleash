#![forbid(unsafe_code)]

//! Shell command lexer, heavy-command classifier, and Claude Code / Codex `PreToolUse`
//! hook protocols (section 3.8).

pub mod classify;
pub mod claude;
pub mod codex;
pub mod lexer;

use core::fmt;

use runleash_core::config::{HookConfig, HookMode};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::classify::{Classification, classify_command};
use crate::lexer::{shell_quote_if_needed, shell_quote_single};

/// Maximum accepted stdin payload size for `runleash hook pre-tool-use` (1 MiB, section 3.8.2).
pub const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;

/// Supported coding agents for `runleash hook`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum HookAgent {
    Claude,
    Codex,
}

impl HookAgent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }
}

/// Parsed `PreToolUse` Bash event extracted from agent hook stdin (section 3.8.2).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PreToolUseBashEvent {
    pub command: String,
    pub cwd: Option<String>,
}

/// Global configuration flags to preserve in the suggested `runleash run` command.
#[derive(Clone, Copy, Debug, Default)]
pub struct WrapperOptions<'a> {
    pub config: Option<&'a str>,
    pub no_global_config: bool,
    pub no_project_config: bool,
}

impl WrapperOptions<'_> {
    fn wrap(self, command: &str) -> String {
        let mut wrapper = String::from("runleash");
        if let Some(path) = self.config {
            wrapper.push_str(" --config=");
            wrapper.push_str(&shell_quote_if_needed(path));
        } else if self.no_global_config {
            wrapper.push_str(" --no-global-config");
        }
        if self.no_project_config {
            wrapper.push_str(" --no-project-config");
        }
        wrapper.push_str(" run --shell -- ");
        wrapper.push_str(&shell_quote_single(command));
        wrapper
    }
}

/// Evaluation outcome of a `PreToolUse` hook event.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HookOutcome {
    /// No opinion: stay silent (exit 0, empty stdout).
    Silent,
    /// Heavy command matched in `steer` mode.
    ///
    /// Callers must verify state directory usability before writing `response` to stdout.
    Deny {
        command: String,
        cwd: Option<String>,
        response: Vec<u8>,
    },
    /// Heavy command matched in `observe` mode.
    ///
    /// Callers append an event to `<state>/hook/events.jsonl` and emit `response` if `Some`
    /// (Claude Code adds `additionalContext`; Codex stays silent).
    Observe {
        command: String,
        cwd: Option<String>,
        response: Option<Vec<u8>>,
    },
}

/// Protocol parsing error for malformed hook stdin.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum HookProtocolError {
    MalformedJson(String),
}

impl fmt::Display for HookProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedJson(msg) => write!(f, "malformed hook JSON: {msg}"),
        }
    }
}

impl std::error::Error for HookProtocolError {}

#[derive(Deserialize)]
struct RawHookInput {
    #[serde(default)]
    hook_event_name: Option<Value>,
    #[serde(default)]
    tool_name: Option<Value>,
    #[serde(default)]
    tool_input: Option<Value>,
    #[serde(default)]
    cwd: Option<Value>,
}

#[derive(Serialize)]
struct SteerOutput {
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: SteerSpecificOutput,
}

#[derive(Serialize)]
struct SteerSpecificOutput {
    #[serde(rename = "hookEventName")]
    hook_event_name: &'static str,
    #[serde(rename = "permissionDecision")]
    permission_decision: &'static str,
    #[serde(rename = "permissionDecisionReason")]
    permission_decision_reason: String,
}

#[derive(Serialize)]
struct ClaudeObserveOutput {
    #[serde(rename = "hookSpecificOutput")]
    hook_specific_output: ClaudeObserveSpecificOutput,
}

#[derive(Serialize)]
struct ClaudeObserveSpecificOutput {
    #[serde(rename = "hookEventName")]
    hook_event_name: &'static str,
    #[serde(rename = "additionalContext")]
    additional_context: String,
}

/// Parses a `PreToolUse` JSON payload, ignoring unknown fields (section 3.8.2).
///
/// Returns:
/// - `Ok(None)` if input exceeds 1 MiB, is not a `PreToolUse` event for `Bash`,
///   or has no non-empty `tool_input.command` string.
/// - `Ok(Some(event))` for a valid `PreToolUse` `Bash` command.
/// - `Err(HookProtocolError::MalformedJson(_))` if the payload is not a valid JSON object.
pub fn parse_pre_tool_use_input(
    input: &[u8],
) -> Result<Option<PreToolUseBashEvent>, HookProtocolError> {
    if input.len() > MAX_HOOK_STDIN_BYTES {
        return Ok(None);
    }

    let raw: RawHookInput = serde_json::from_slice(input).map_err(|err| {
        let one_line = err.to_string().replace(['\n', '\r'], " ");
        HookProtocolError::MalformedJson(one_line)
    })?;

    if raw.hook_event_name.as_ref().and_then(Value::as_str) != Some("PreToolUse") {
        return Ok(None);
    }
    if raw.tool_name.as_ref().and_then(Value::as_str) != Some("Bash") {
        return Ok(None);
    }

    let command = match raw
        .tool_input
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("command"))
        .and_then(Value::as_str)
    {
        Some(cmd) if !cmd.trim().is_empty() => cmd.to_owned(),
        _ => return Ok(None),
    };

    let cwd = raw
        .cwd
        .as_ref()
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    Ok(Some(PreToolUseBashEvent { command, cwd }))
}

/// Builds the exact `steer` mode denial JSON for both Claude Code and Codex (section 3.8.3).
///
/// Never emits `allow` (invariant H1).
#[must_use]
pub fn format_steer_deny_json(command: &str) -> Vec<u8> {
    steer_response(&WrapperOptions::default().wrap(command))
}

fn steer_response(wrapper: &str) -> Vec<u8> {
    let reason = format!(
        "Heavy command. Run it through the shared queue instead: {wrapper}. \
         It may wait for a slot, so use a long tool timeout or run it in the background. \
         Do not start it twice."
    );
    let payload = SteerOutput {
        hook_specific_output: SteerSpecificOutput {
            hook_event_name: "PreToolUse",
            permission_decision: "deny",
            permission_decision_reason: reason,
        },
    };
    serialize_json_line(&payload)
}

/// Builds the exact `observe` mode context JSON for Claude Code (section 3.8.3).
///
/// Never emits a `permissionDecision`.
#[must_use]
pub fn format_claude_observe_json(command: &str) -> Vec<u8> {
    observe_response(&WrapperOptions::default().wrap(command))
}

fn observe_response(wrapper: &str) -> Vec<u8> {
    let context = format!("runleash: this looks like a heavy command. Prefer: {wrapper}");
    let payload = ClaudeObserveOutput {
        hook_specific_output: ClaudeObserveSpecificOutput {
            hook_event_name: "PreToolUse",
            additional_context: context,
        },
    };
    serialize_json_line(&payload)
}

fn serialize_json_line<T: Serialize>(value: &T) -> Vec<u8> {
    match serde_json::to_vec(value) {
        Ok(mut bytes) => {
            bytes.push(b'\n');
            bytes
        }
        Err(_) => Vec::new(),
    }
}

/// Evaluates a parsed `PreToolUse` event against `config` for `agent`.
#[must_use]
pub fn evaluate_event(
    event: PreToolUseBashEvent,
    agent: HookAgent,
    config: &HookConfig,
) -> HookOutcome {
    evaluate_event_with_options(event, agent, config, WrapperOptions::default())
}

/// Evaluates a hook event while retaining the caller's configuration selection.
#[must_use]
pub fn evaluate_event_with_options(
    event: PreToolUseBashEvent,
    agent: HookAgent,
    config: &HookConfig,
    options: WrapperOptions<'_>,
) -> HookOutcome {
    if config.mode == HookMode::Off {
        return HookOutcome::Silent;
    }

    if classify_command(&event.command, config) != Classification::Heavy {
        return HookOutcome::Silent;
    }

    match config.mode {
        HookMode::Off => HookOutcome::Silent,
        HookMode::Steer => {
            let response = steer_response(&options.wrap(&event.command));
            HookOutcome::Deny {
                command: event.command,
                cwd: event.cwd,
                response,
            }
        }
        HookMode::Observe => {
            let response = match agent {
                HookAgent::Claude => Some(observe_response(&options.wrap(&event.command))),
                HookAgent::Codex => None,
            };
            HookOutcome::Observe {
                command: event.command,
                cwd: event.cwd,
                response,
            }
        }
    }
}

/// Evaluates raw hook stdin bytes for `agent` using `config`.
pub fn evaluate_pre_tool_use(
    input: &[u8],
    agent: HookAgent,
    config: &HookConfig,
) -> Result<HookOutcome, HookProtocolError> {
    let Some(event) = parse_pre_tool_use_input(input)? else {
        return Ok(HookOutcome::Silent);
    };
    Ok(evaluate_event(event, agent, config))
}
