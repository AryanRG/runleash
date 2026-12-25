//! Named test and linter cache signature verification (section 3.5.2; Milestone 9).
//!
//! Recognized names: `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, and `__pycache__`.
//! Generic names such as `build`, `dist`, and `out` are never matched.

use std::ffi::OsStr;
use std::io;

use runleash_core::reason::ArtifactKind;
use runleash_core::schema::prune::RebuildInfoDoc;
use runleash_core::traits::{FileKind, ReadError, SafeFs};

use crate::signatures::{SignatureMatch, SignatureOutcome};
use crate::{CACHEDIR_TAG_SIGNATURE, MAX_READ_BYTES, read_dir_sorted};

/// Checks whether `dir` matches a recognized cache signature via `SafeFs`.
pub fn check_cache<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<bool> {
    // Without a directory name, check whether it looks like a valid `__pycache__` or tagged cache.
    let entries = read_dir_sorted(fs, dir)?;
    if !entries.is_empty() && all_entries_are_pyc(fs, dir, &entries)? {
        return Ok(true);
    }
    Ok(matches!(validate_cachedir_tag(fs, dir), TagCheck::Valid(_)))
}

/// Full signature inspection for a named cache directory (`.pytest_cache`, `.mypy_cache`,
/// `.ruff_cache`, or `__pycache__`).
pub fn inspect_cache<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    dir_name: &OsStr,
) -> io::Result<SignatureOutcome> {
    let Some(name_str) = dir_name.to_str() else {
        return Ok(SignatureOutcome::NotCandidate);
    };

    match name_str {
        ".pytest_cache" => inspect_pytest_cache(fs, dir),
        ".mypy_cache" => inspect_mypy_cache(fs, dir),
        ".ruff_cache" => inspect_ruff_cache(fs, dir),
        "__pycache__" => inspect_pycache(fs, dir),
        _ => Ok(SignatureOutcome::NotCandidate),
    }
}

enum TagCheck {
    Missing,
    Valid(Option<i128>),
    Invalid(String),
}

fn validate_cachedir_tag<F: SafeFs>(fs: &F, dir: &F::Dir) -> TagCheck {
    match fs.read_regular_file_capped(dir, OsStr::new("CACHEDIR.TAG"), MAX_READ_BYTES) {
        Ok(bytes) => {
            if bytes.starts_with(CACHEDIR_TAG_SIGNATURE) {
                let mtime = fs
                    .lstat_at(dir, OsStr::new("CACHEDIR.TAG"))
                    .ok()
                    .map(|s| s.mtime_ns);
                TagCheck::Valid(mtime)
            } else {
                TagCheck::Invalid(
                    "CACHEDIR.TAG does not start with the standard cache signature".to_owned(),
                )
            }
        }
        Err(ReadError::NotFound) => TagCheck::Missing,
        Err(ReadError::NotRegular) => {
            TagCheck::Invalid("CACHEDIR.TAG is not a regular file".to_owned())
        }
        Err(ReadError::TooLarge) => {
            TagCheck::Invalid("CACHEDIR.TAG exceeds 1 MiB safety cap".to_owned())
        }
        Err(ReadError::Other(err)) => {
            TagCheck::Invalid(format!("failed to read CACHEDIR.TAG: {err}"))
        }
    }
}

fn inspect_pytest_cache<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<SignatureOutcome> {
    const ALLOWED: &[&str] = &["README.md", "CACHEDIR.TAG", ".gitignore", "v", "d"];

    let entries = read_dir_sorted(fs, dir)?;
    for entry in &entries {
        let Some(name) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 entry `{}` in .pytest_cache",
                entry.to_string_lossy()
            )));
        };
        if !ALLOWED.contains(&name) {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected top-level entry `{name}` in .pytest_cache"
            )));
        }
    }

    let mut has_marker = false;
    let mut newest_mtime: Option<i128> = None;

    match validate_cachedir_tag(fs, dir) {
        TagCheck::Valid(mtime) => {
            has_marker = true;
            newest_mtime = mtime;
        }
        TagCheck::Invalid(reason) => return Ok(SignatureOutcome::Refused(reason)),
        TagCheck::Missing => {}
    }

    match fs.read_regular_file_capped(dir, OsStr::new("README.md"), MAX_READ_BYTES) {
        Ok(bytes) => {
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return Ok(SignatureOutcome::Refused(
                    "README.md in .pytest_cache is not valid UTF-8".to_owned(),
                ));
            };
            if text.to_ascii_lowercase().contains("pytest") {
                has_marker = true;
                if let Ok(st) = fs.lstat_at(dir, OsStr::new("README.md")) {
                    newest_mtime = Some(match newest_mtime {
                        Some(prev) => prev.max(st.mtime_ns),
                        None => st.mtime_ns,
                    });
                }
            } else {
                return Ok(SignatureOutcome::Refused(
                    "README.md in .pytest_cache does not contain pytest marker".to_owned(),
                ));
            }
        }
        Err(ReadError::NotFound) => {}
        Err(ReadError::NotRegular) => {
            return Ok(SignatureOutcome::Refused(
                "README.md in .pytest_cache is not a regular file".to_owned(),
            ));
        }
        Err(ReadError::TooLarge) => {
            return Ok(SignatureOutcome::Refused(
                "README.md in .pytest_cache exceeds 1 MiB cap".to_owned(),
            ));
        }
        Err(ReadError::Other(err)) => {
            return Ok(SignatureOutcome::Refused(format!(
                "failed to read README.md in .pytest_cache: {err}"
            )));
        }
    }

    if !has_marker {
        return Ok(SignatureOutcome::Refused(
            ".pytest_cache is missing pytest cache markers (README.md or CACHEDIR.TAG)".to_owned(),
        ));
    }

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::Cache,
        rebuild: RebuildInfoDoc::Tool {
            tool: "pytest".to_owned(),
            lockfile: None,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths: Vec::new(),
    }))
}

fn inspect_mypy_cache<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<SignatureOutcome> {
    let entries = read_dir_sorted(fs, dir)?;
    for entry in &entries {
        let Some(name) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 entry `{}` in .mypy_cache",
                entry.to_string_lossy()
            )));
        };
        if matches!(
            name,
            "CACHEDIR.TAG" | ".gitignore" | "plugins_snapshot.json"
        ) {
            continue;
        }
        let stat = fs.lstat_at(dir, entry)?;
        if stat.kind == FileKind::Directory && is_dotted_version(name) {
            continue;
        }
        return Ok(SignatureOutcome::Refused(format!(
            "unexpected top-level entry `{name}` in .mypy_cache"
        )));
    }

    let newest_mtime = match validate_cachedir_tag(fs, dir) {
        TagCheck::Valid(mtime) => mtime,
        TagCheck::Invalid(reason) => return Ok(SignatureOutcome::Refused(reason)),
        TagCheck::Missing => {
            return Ok(SignatureOutcome::Refused(
                ".mypy_cache is missing CACHEDIR.TAG marker".to_owned(),
            ));
        }
    };

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::Cache,
        rebuild: RebuildInfoDoc::Tool {
            tool: "mypy".to_owned(),
            lockfile: None,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths: Vec::new(),
    }))
}

fn inspect_ruff_cache<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<SignatureOutcome> {
    let entries = read_dir_sorted(fs, dir)?;
    for entry in &entries {
        let Some(name) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 entry `{}` in .ruff_cache",
                entry.to_string_lossy()
            )));
        };
        if matches!(name, "CACHEDIR.TAG" | ".gitignore") {
            continue;
        }
        let stat = fs.lstat_at(dir, entry)?;
        if stat.kind == FileKind::Directory && (name == "content" || is_dotted_version(name)) {
            continue;
        }
        return Ok(SignatureOutcome::Refused(format!(
            "unexpected top-level entry `{name}` in .ruff_cache"
        )));
    }

    let newest_mtime = match validate_cachedir_tag(fs, dir) {
        TagCheck::Valid(mtime) => mtime,
        TagCheck::Invalid(reason) => return Ok(SignatureOutcome::Refused(reason)),
        TagCheck::Missing => {
            return Ok(SignatureOutcome::Refused(
                ".ruff_cache is missing CACHEDIR.TAG marker".to_owned(),
            ));
        }
    };

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::Cache,
        rebuild: RebuildInfoDoc::Tool {
            tool: "ruff".to_owned(),
            lockfile: None,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths: Vec::new(),
    }))
}

fn inspect_pycache<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<SignatureOutcome> {
    let entries = read_dir_sorted(fs, dir)?;
    if entries.is_empty() {
        return Ok(SignatureOutcome::Refused(
            "__pycache__ contains no .pyc files".to_owned(),
        ));
    }

    let mut newest_mtime: Option<i128> = None;
    for entry in &entries {
        let stat = fs.lstat_at(dir, entry)?;
        let Some(name) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 entry `{}` in __pycache__",
                entry.to_string_lossy()
            )));
        };
        if stat.kind != FileKind::Regular || !name.ends_with(".pyc") {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected entry `{name}` in __pycache__ (only regular .pyc files allowed)"
            )));
        }
        newest_mtime = Some(match newest_mtime {
            Some(prev) => prev.max(stat.mtime_ns),
            None => stat.mtime_ns,
        });
    }

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::Cache,
        rebuild: RebuildInfoDoc::Tool {
            tool: "python".to_owned(),
            lockfile: None,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths: Vec::new(),
    }))
}

fn all_entries_are_pyc<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    entries: &[std::ffi::OsString],
) -> io::Result<bool> {
    for entry in entries {
        let stat = fs.lstat_at(dir, entry)?;
        if stat.kind != FileKind::Regular || !entry.to_str().is_some_and(|s| s.ends_with(".pyc")) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_dotted_version(name: &str) -> bool {
    let mut parts = name.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let mut count = 1usize;
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for part in parts {
        count += 1;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    count >= 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;
    use std::path::Path;

    #[test]
    fn cache_signatures_match_valid_and_refuse_invalid_or_generic() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/p"), 1, 1000, 100);

        // Generic names are never candidates.
        for generic in ["build", "dist", "out"] {
            let p = Path::new("/p").join(generic);
            fs.add_dir(&p, 1, 1000, 100);
            let dir = fs.open_root(&p).unwrap();
            assert_eq!(
                inspect_cache(&fs, &dir, OsStr::new(generic)).unwrap(),
                SignatureOutcome::NotCandidate
            );
        }

        // Valid .pytest_cache
        let pt = Path::new("/p/.pytest_cache");
        fs.add_dir(pt, 1, 1000, 100);
        fs.add_file(
            &pt.join("README.md"),
            1,
            1000,
            100,
            b"# pytest cache directory #\n".to_vec(),
        );
        fs.add_file(
            &pt.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        fs.add_dir(&pt.join("v"), 1, 1000, 100);
        let dir = fs.open_root(pt).unwrap();
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new(".pytest_cache")).unwrap(),
            SignatureOutcome::Match(_)
        ));

        // Unexpected entry in .pytest_cache -> refused
        fs.add_file(&pt.join("secret.txt"), 1, 1000, 100, b"nope".to_vec());
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new(".pytest_cache")).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("secret.txt")
        ));

        // Valid .mypy_cache
        let mp = Path::new("/p/.mypy_cache");
        fs.add_dir(mp, 1, 1000, 100);
        fs.add_file(
            &mp.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        fs.add_dir(&mp.join("3.12"), 1, 1000, 100);
        let dir = fs.open_root(mp).unwrap();
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new(".mypy_cache")).unwrap(),
            SignatureOutcome::Match(_)
        ));

        // Valid .ruff_cache
        let rf = Path::new("/p/.ruff_cache");
        fs.add_dir(rf, 1, 1000, 100);
        fs.add_file(
            &rf.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        fs.add_dir(&rf.join("0.8.4"), 1, 1000, 100);
        let dir = fs.open_root(rf).unwrap();
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new(".ruff_cache")).unwrap(),
            SignatureOutcome::Match(_)
        ));

        // Valid __pycache__
        let pyc = Path::new("/p/__pycache__");
        fs.add_dir(pyc, 1, 1000, 100);
        fs.add_file(
            &pyc.join("mod.cpython-312.pyc"),
            1,
            1000,
            100,
            b"\x00\x01".to_vec(),
        );
        let dir = fs.open_root(pyc).unwrap();
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new("__pycache__")).unwrap(),
            SignatureOutcome::Match(_)
        ));

        // Non-.pyc entry inside __pycache__ -> refused
        fs.add_file(&pyc.join("mod.py"), 1, 1000, 100, b"x=1".to_vec());
        assert!(matches!(
            inspect_cache(&fs, &dir, OsStr::new("__pycache__")).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("mod.py")
        ));
    }
}
