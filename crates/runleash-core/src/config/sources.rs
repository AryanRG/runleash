//! Configuration provenance tracking for `runleash config show` (section 3.7.1).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Origin of an effective configuration value.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSource {
    Default,
    GlobalFile(PathBuf),
    ProjectFile(PathBuf),
    Env(String),
    Flag(String),
    ClampedByPolicy,
}

/// A resolved configuration value paired with its source.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SourcedValue<T> {
    pub value: T,
    pub source: ConfigSource,
}
