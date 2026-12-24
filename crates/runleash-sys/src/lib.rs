//! Platform-specific OS bindings for `runleash`.
//!
//! This is the only crate in the workspace permitted to use `unsafe`.
//! Every `unsafe` block must carry a `SAFETY:` comment explaining why it is sound.

pub mod unix;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "linux")]
pub mod linux;
