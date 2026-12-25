//! Cargo target directory signature verification (section 3.5.2; Milestone 9).
//!
//! All reads go strictly through `SafeFs::read_regular_file_capped` (<= 1 MiB).

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::reason::ArtifactKind;
use runleash_core::schema::prune::RebuildInfoDoc;
use runleash_core::traits::{FileKind, ReadError, SafeFs};

use crate::signatures::{SignatureMatch, SignatureOutcome};
use crate::{CACHEDIR_TAG_SIGNATURE, MAX_READ_BYTES, read_dir_sorted};

/// Known Cargo marker files that may appear at the top level of a `target/` directory.
const KNOWN_MARKER_FILES: &[&str] = &[
    "CACHEDIR.TAG",
    ".rustc_info.json",
    ".cargo-lock",
    ".rustdoc_fingerprint.json",
    ".rustc_info.json.lock",
];

/// Known tool/Cargo directories at the top level of a `target/` directory (section 3.5.2).
const KNOWN_TOOL_DIRS: &[&str] = &[
    "doc",
    "package",
    "tmp",
    "criterion",
    "nextest",
    "cargo-timings",
    "rust-analyzer",
];

/// Checks whether `dir` matches the strict `cargo-target` signature via `SafeFs`.
pub fn check_cargo_target<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<bool> {
    Ok(matches!(
        inspect_cargo_target(fs, dir, None, false, None)?,
        SignatureOutcome::Match(_)
    ))
}

/// Full signature inspection for a candidate Cargo target directory.
///
/// A directory is treated as a `cargo-target` candidate if:
/// - it contains `.rustc_info.json`, OR
/// - `is_cargo_project_target` is true (e.g., named `target` beside `Cargo.toml`, or
///   configured via `.cargo/config.toml` `build.target-dir`).
pub fn inspect_cargo_target<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    _dir_name: Option<&OsStr>,
    is_cargo_project_target: bool,
    cargo_lock_path: Option<PathBuf>,
) -> io::Result<SignatureOutcome> {
    let entries = read_dir_sorted(fs, dir)?;
    let has_rustc_info = entries
        .iter()
        .any(|n| n.as_os_str() == OsStr::new(".rustc_info.json"));

    if !has_rustc_info && !is_cargo_project_target {
        return Ok(SignatureOutcome::NotCandidate);
    }

    // 1. Validate `CACHEDIR.TAG` with standard signature line via capped regular read.
    let tag_bytes =
        match fs.read_regular_file_capped(dir, OsStr::new("CACHEDIR.TAG"), MAX_READ_BYTES) {
            Ok(b) => b,
            Err(ReadError::NotFound) => {
                return Ok(SignatureOutcome::Refused(
                    "missing CACHEDIR.TAG in Cargo target directory".to_owned(),
                ));
            }
            Err(ReadError::NotRegular) => {
                return Ok(SignatureOutcome::Refused(
                    "CACHEDIR.TAG in Cargo target directory is not a regular file".to_owned(),
                ));
            }
            Err(ReadError::TooLarge) => {
                return Ok(SignatureOutcome::Refused(
                    "CACHEDIR.TAG in Cargo target directory exceeds 1 MiB cap".to_owned(),
                ));
            }
            Err(ReadError::Other(err)) => {
                return Ok(SignatureOutcome::Refused(format!(
                    "failed to read CACHEDIR.TAG: {err}"
                )));
            }
        };
    if !tag_bytes.starts_with(CACHEDIR_TAG_SIGNATURE) {
        return Ok(SignatureOutcome::Refused(
            "CACHEDIR.TAG does not start with the standard cache directory signature".to_owned(),
        ));
    }

    // 2. Validate `.rustc_info.json` via capped regular read and valid JSON object.
    let info_bytes =
        match fs.read_regular_file_capped(dir, OsStr::new(".rustc_info.json"), MAX_READ_BYTES) {
            Ok(b) => b,
            Err(ReadError::NotFound) => {
                return Ok(SignatureOutcome::Refused(
                    "missing .rustc_info.json in Cargo target directory".to_owned(),
                ));
            }
            Err(ReadError::NotRegular) => {
                return Ok(SignatureOutcome::Refused(
                    ".rustc_info.json in Cargo target directory is not a regular file".to_owned(),
                ));
            }
            Err(ReadError::TooLarge) => {
                return Ok(SignatureOutcome::Refused(
                    ".rustc_info.json in Cargo target directory exceeds 1 MiB cap".to_owned(),
                ));
            }
            Err(ReadError::Other(err)) => {
                return Ok(SignatureOutcome::Refused(format!(
                    "failed to read .rustc_info.json: {err}"
                )));
            }
        };
    match serde_json::from_slice::<serde_json::Value>(&info_bytes) {
        Ok(val) if val.is_object() => {}
        _ => {
            return Ok(SignatureOutcome::Refused(
                ".rustc_info.json is not a valid JSON object".to_owned(),
            ));
        }
    }

    let mut newest_mtime = fs
        .lstat_at(dir, OsStr::new("CACHEDIR.TAG"))
        .ok()
        .map(|s| s.mtime_ns);
    if let Ok(st) = fs.lstat_at(dir, OsStr::new(".rustc_info.json")) {
        newest_mtime = Some(match newest_mtime {
            Some(prev) => prev.max(st.mtime_ns),
            None => st.mtime_ns,
        });
    }

    // 3. Validate every top-level entry (section 3.5.2).
    for entry in &entries {
        let Some(name_str) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 top-level entry `{}` in Cargo target directory",
                entry.to_string_lossy()
            )));
        };

        let stat = match fs.lstat_at(dir, entry) {
            Ok(st) => st,
            Err(err) => {
                return Ok(SignatureOutcome::Refused(format!(
                    "cannot inspect `{name_str}` in Cargo target directory: {err}"
                )));
            }
        };

        if KNOWN_MARKER_FILES.contains(&name_str) {
            if stat.kind != FileKind::Regular {
                return Ok(SignatureOutcome::Refused(format!(
                    "Cargo marker `{name_str}` is not a regular file"
                )));
            }
            continue;
        }

        if KNOWN_TOOL_DIRS.contains(&name_str) || name_str.starts_with("flycheck") {
            if stat.kind != FileKind::Directory {
                return Ok(SignatureOutcome::Refused(format!(
                    "Cargo tool entry `{name_str}` is not a directory"
                )));
            }
            continue;
        }

        if stat.kind == FileKind::Directory {
            let sub_dir = match fs.open_dir_beneath(dir, Path::new(entry)) {
                Ok(d) => d,
                Err(err) => {
                    return Ok(SignatureOutcome::Refused(format!(
                        "cannot open `{name_str}` in Cargo target directory: {err}"
                    )));
                }
            };
            if is_profile_dir(fs, &sub_dir) || is_target_triple_dir(fs, &sub_dir)? {
                continue;
            }
        }

        return Ok(SignatureOutcome::Refused(format!(
            "unexpected top-level entry `{name_str}` in Cargo target directory"
        )));
    }

    let mut activity_paths = Vec::new();
    let lockfile_str = cargo_lock_path.map(|p| {
        let s = p.to_string_lossy().into_owned();
        activity_paths.push(p);
        s
    });

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::CargoTarget,
        rebuild: RebuildInfoDoc::Tool {
            tool: "cargo build".to_owned(),
            lockfile: lockfile_str,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths,
    }))
}

/// A Cargo profile directory contains a real `.fingerprint` subdirectory (section 3.5.2).
fn is_profile_dir<F: SafeFs>(fs: &F, dir: &F::Dir) -> bool {
    matches!(
        fs.lstat_at(dir, OsStr::new(".fingerprint")),
        Ok(st) if st.kind == FileKind::Directory
    )
}

/// A Cargo target-triple directory contains at least one profile directory inside it (section 3.5.2).
fn is_target_triple_dir<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<bool> {
    let entries = read_dir_sorted(fs, dir)?;
    for entry in entries {
        let Ok(st) = fs.lstat_at(dir, &entry) else {
            continue;
        };
        if st.kind != FileKind::Directory {
            continue;
        }
        if let Ok(child) = fs.open_dir_beneath(dir, Path::new(&entry)) {
            if is_profile_dir(fs, &child) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;

    fn build_valid_target(fs: &FakeSafeFs, root: &Path) {
        fs.add_dir(root, 1, 1000, 100);
        fs.add_file(
            &root.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        fs.add_file(
            &root.join(".rustc_info.json"),
            1,
            1000,
            100,
            br#"{"rustc_fingerprint":1}"#.to_vec(),
        );
        fs.add_file(&root.join(".cargo-lock"), 1, 1000, 100, b"".to_vec());
        fs.add_dir(&root.join("debug"), 1, 1000, 100);
        fs.add_dir(&root.join("debug/.fingerprint"), 1, 1000, 100);
        fs.add_dir(&root.join("x86_64-unknown-linux-gnu"), 1, 1000, 100);
        fs.add_dir(&root.join("x86_64-unknown-linux-gnu/release"), 1, 1000, 100);
        fs.add_dir(
            &root.join("x86_64-unknown-linux-gnu/release/.fingerprint"),
            1,
            1000,
            100,
        );
        fs.add_dir(&root.join("flycheck0"), 1, 1000, 100);
        fs.add_dir(&root.join("doc"), 1, 1000, 100);
        fs.add_dir(&root.join("nextest"), 1, 1000, 100);
    }

    #[test]
    fn accepts_valid_cargo_target_and_refuses_unexpected_or_missing_markers() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/proj"), 1, 1000, 100);
        let t = Path::new("/proj/target");
        build_valid_target(&fs, t);

        let dir = fs.open_root(t).unwrap();
        assert!(matches!(
            inspect_cargo_target(&fs, &dir, Some(OsStr::new("target")), true, None).unwrap(),
            SignatureOutcome::Match(_)
        ));

        // Unexpected top-level file -> refused
        fs.add_file(&t.join("user-backup.tar"), 1, 1000, 100, b"data".to_vec());
        assert!(matches!(
            inspect_cargo_target(&fs, &dir, Some(OsStr::new("target")), true, None).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("user-backup.tar")
        ));

        // Missing .rustc_info.json in Cargo project target -> refused
        let missing = Path::new("/proj/missing-target");
        fs.add_dir(missing, 1, 1000, 100);
        fs.add_file(
            &missing.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        let missing_dir = fs.open_root(missing).unwrap();
        assert!(matches!(
            inspect_cargo_target(&fs, &missing_dir, Some(OsStr::new("target")), true, None)
                .unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains(".rustc_info.json")
        ));
    }
}
