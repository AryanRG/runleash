#![forbid(unsafe_code)]

//! Core policy, configuration, schemas, reason codes, and platform-independent traits
//! for `runleash`. This crate performs no OS calls.

pub mod capacity;
pub mod config;
pub mod limits;
pub mod paths;
pub mod reap;
pub mod reason;
pub mod schema;
pub mod traits;
pub mod tree;
pub mod units;
