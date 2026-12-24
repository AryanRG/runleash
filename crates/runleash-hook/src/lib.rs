#![forbid(unsafe_code)]

//! Shell command lexer, heavy-command classifier, and Claude Code / Codex `PreToolUse`
//! hook protocols (section 3.8).

pub mod classify;
pub mod claude;
pub mod codex;
pub mod lexer;
