//! Artifact signature checkers, one per recognized kind (section 3.5.2).

pub mod cache;
pub mod cargo_target;
pub mod node_modules;
pub mod venv;

use std::path::PathBuf;

use runleash_core::reason::ArtifactKind;
use runleash_core::schema::prune::RebuildInfoDoc;

/// Verified metadata extracted from a matching artifact signature.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignatureMatch {
    pub kind: ArtifactKind,
    pub rebuild: RebuildInfoDoc,
    /// Newest modification time observed on signature files themselves.
    pub newest_signature_mtime_ns: Option<i128>,
    /// Optional lockfile or manifest paths used for last-activity computation.
    pub activity_paths: Vec<PathBuf>,
}

/// Outcome of inspecting a directory against one artifact signature.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SignatureOutcome {
    /// Directory is not a candidate for this artifact kind.
    NotCandidate,
    /// Directory matched the strict signature for this kind.
    Match(SignatureMatch),
    /// Directory looks like a candidate for this kind, but failed signature checks (`SIGNATURE`).
    Refused(String),
}
