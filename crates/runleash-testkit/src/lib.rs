#![forbid(unsafe_code)]

//! In-memory fakes for all `runleash-core` traits plus isolated test environment helpers.

pub mod clock;
pub mod env;
pub mod fs;
pub mod git;
pub mod handles;
pub mod process;
pub mod system;
