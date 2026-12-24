//! Codex `PreToolUse` protocol handling (section 3.8; implemented in Milestone 5).

/// Formats a `PreToolUse` response for Codex. Returns `None` for no opinion.
#[must_use]
pub fn handle_pre_tool_use(_input: &[u8]) -> Option<Vec<u8>> {
    None
}
