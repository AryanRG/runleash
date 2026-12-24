//! Minimal non-evaluating shell command lexer (section 3.8.4; implemented in Milestone 5).

/// One parsed simple command token sequence.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct SimpleCommand {
    pub assignments: Vec<String>,
    pub words: Vec<String>,
}

/// Splits a shell string into simple commands without evaluating expansions.
#[must_use]
pub fn lex_simple_commands(_input: &str) -> Option<Vec<SimpleCommand>> {
    None
}
