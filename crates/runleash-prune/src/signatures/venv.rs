//! Python virtual environment signature verification (section 3.5.2; Milestone 9).
//!
//! All reads go strictly through `SafeFs::read_regular_file_capped` (<= 1 MiB).

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use runleash_core::reason::ArtifactKind;
use runleash_core::schema::prune::{RebuildInfoDoc, VenvDistributionDoc};
use runleash_core::traits::{FileKind, ReadError, SafeFs};

use crate::signatures::{SignatureMatch, SignatureOutcome};
use crate::{MAX_READ_BYTES, read_dir_sorted};

/// Allowed top-level entries inside a recognized Python virtual environment (section 3.5.2).
const ALLOWED_TOP_LEVEL: &[&str] = &[
    "pyvenv.cfg",
    "bin",
    "include",
    "lib",
    "lib64",
    "share",
    "etc",
    "local",
    "man",
    "src",
    "CACHEDIR.TAG",
    ".gitignore",
    ".lock",
    ".project",
];

/// Parsed key-value fields from `pyvenv.cfg`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PyvenvCfg {
    pub entries: BTreeMap<String, String>,
}

impl PyvenvCfg {
    /// Parses `pyvenv.cfg` lines of the form `key = value`.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut entries = BTreeMap::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_owned();
                if !key.is_empty() {
                    entries.insert(key, val);
                }
            }
        }
        Self { entries }
    }

    /// Returns the value for `key` (case-insensitive) if non-empty.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Returns interpreter version string from `version_info` or `version`.
    #[must_use]
    pub fn interpreter_version(&self) -> Option<String> {
        self.get("version_info")
            .or_else(|| self.get("version"))
            .map(str::to_owned)
    }

    /// Returns base-interpreter paths referenced in `pyvenv.cfg` (section 3.5.4).
    #[must_use]
    pub fn interpreter_dependency_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for key in [
            "home",
            "executable",
            "base-executable",
            "base-prefix",
            "base-exec-prefix",
        ] {
            if let Some(val) = self.get(key) {
                let path = PathBuf::from(val);
                if path.is_absolute() {
                    out.push(path);
                }
            }
        }
        out
    }
}

/// Checks whether `dir` matches the strict `venv` signature via `SafeFs`.
pub fn check_venv<F: SafeFs>(fs: &F, dir: &F::Dir) -> io::Result<bool> {
    Ok(matches!(
        inspect_venv(fs, dir, None)?,
        SignatureOutcome::Match(_)
    ))
}

/// Full signature inspection for a candidate Python virtual environment directory.
///
/// A directory is treated as a `venv` candidate if it contains any entry named `pyvenv.cfg`,
/// or if `dir_name` is `.venv` or `venv`.
pub fn inspect_venv<F: SafeFs>(
    fs: &F,
    dir: &F::Dir,
    dir_name: Option<&OsStr>,
) -> io::Result<SignatureOutcome> {
    let entries = read_dir_sorted(fs, dir)?;
    let has_pyvenv_entry = entries
        .iter()
        .any(|n| n.as_os_str() == OsStr::new("pyvenv.cfg"));
    let named_like_venv =
        dir_name.is_some_and(|n| n == OsStr::new(".venv") || n == OsStr::new("venv"));

    if !has_pyvenv_entry && !named_like_venv {
        return Ok(SignatureOutcome::NotCandidate);
    }

    if !has_pyvenv_entry {
        return Ok(SignatureOutcome::Refused(
            "missing pyvenv.cfg in virtual environment".to_owned(),
        ));
    }

    // Read `pyvenv.cfg` strictly via capped regular-file read (section 3.5.2).
    let cfg_bytes = match fs.read_regular_file_capped(dir, OsStr::new("pyvenv.cfg"), MAX_READ_BYTES)
    {
        Ok(bytes) => bytes,
        Err(ReadError::NotFound) => {
            return Ok(SignatureOutcome::Refused(
                "missing pyvenv.cfg in virtual environment".to_owned(),
            ));
        }
        Err(ReadError::NotRegular) => {
            return Ok(SignatureOutcome::Refused(
                "pyvenv.cfg is not a regular file".to_owned(),
            ));
        }
        Err(ReadError::TooLarge) => {
            return Ok(SignatureOutcome::Refused(
                "pyvenv.cfg exceeds 1 MiB safety cap".to_owned(),
            ));
        }
        Err(ReadError::Other(err)) => {
            return Ok(SignatureOutcome::Refused(format!(
                "failed to read pyvenv.cfg: {err}"
            )));
        }
    };

    let Ok(cfg_text) = std::str::from_utf8(&cfg_bytes) else {
        return Ok(SignatureOutcome::Refused(
            "pyvenv.cfg is not valid UTF-8".to_owned(),
        ));
    };

    let cfg = PyvenvCfg::parse(cfg_text);
    if cfg.get("home").is_none() {
        return Ok(SignatureOutcome::Refused(
            "pyvenv.cfg is missing a `home` key".to_owned(),
        ));
    }

    // Track newest signature file mtime.
    let mut newest_mtime = fs
        .lstat_at(dir, OsStr::new("pyvenv.cfg"))
        .ok()
        .map(|s| s.mtime_ns);

    // Verify `bin/python` exists inside a real `bin` directory.
    let bin_stat = match fs.lstat_at(dir, OsStr::new("bin")) {
        Ok(st) if st.kind == FileKind::Directory => st,
        Ok(_) => {
            return Ok(SignatureOutcome::Refused(
                "`bin` inside virtual environment is not a directory".to_owned(),
            ));
        }
        Err(_) => {
            return Ok(SignatureOutcome::Refused(
                "missing `bin` directory in virtual environment".to_owned(),
            ));
        }
    };
    let _ = bin_stat;
    let bin_dir = match fs.open_dir_beneath(dir, Path::new("bin")) {
        Ok(d) => d,
        Err(err) => {
            return Ok(SignatureOutcome::Refused(format!(
                "cannot open `bin` directory in virtual environment: {err}"
            )));
        }
    };
    match fs.lstat_at(&bin_dir, OsStr::new("python")) {
        Ok(py_stat) if matches!(py_stat.kind, FileKind::Regular | FileKind::Symlink) => {
            newest_mtime = Some(match newest_mtime {
                Some(prev) => prev.max(py_stat.mtime_ns),
                None => py_stat.mtime_ns,
            });
        }
        Ok(_) => {
            return Ok(SignatureOutcome::Refused(
                "`bin/python` is neither a regular file nor a symlink".to_owned(),
            ));
        }
        Err(_) => {
            return Ok(SignatureOutcome::Refused(
                "missing `bin/python` in virtual environment".to_owned(),
            ));
        }
    }

    // Check every top-level entry against the allowed layout (section 3.5.2).
    for entry in &entries {
        let Some(name_str) = entry.to_str() else {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected non-UTF-8 top-level entry `{}` in virtual environment",
                entry.to_string_lossy()
            )));
        };
        if !ALLOWED_TOP_LEVEL.contains(&name_str) {
            return Ok(SignatureOutcome::Refused(format!(
                "unexpected top-level entry `{name_str}` in virtual environment"
            )));
        }
        if name_str == "src" {
            let src_stat = match fs.lstat_at(dir, entry) {
                Ok(st) => st,
                Err(err) => {
                    return Ok(SignatureOutcome::Refused(format!(
                        "cannot inspect `src` in virtual environment: {err}"
                    )));
                }
            };
            if src_stat.kind != FileKind::Directory {
                return Ok(SignatureOutcome::Refused(
                    "`src` in virtual environment is not a directory".to_owned(),
                ));
            }
            let src_dir = match fs.open_dir_beneath(dir, Path::new("src")) {
                Ok(d) => d,
                Err(err) => {
                    return Ok(SignatureOutcome::Refused(format!(
                        "cannot open `src` in virtual environment: {err}"
                    )));
                }
            };
            let src_entries = read_dir_sorted(fs, &src_dir)?;
            if !src_entries.is_empty() {
                return Ok(SignatureOutcome::Refused(
                    "non-empty `src` directory in virtual environment may contain editable checkouts"
                        .to_owned(),
                ));
            }
        }
    }

    // Collect installed distributions from site-packages / dist-packages for rebuild info.
    let distributions = collect_venv_distributions(fs, dir);

    Ok(SignatureOutcome::Match(SignatureMatch {
        kind: ArtifactKind::Venv,
        rebuild: RebuildInfoDoc::Venv {
            interpreter_version: cfg.interpreter_version(),
            distributions,
        },
        newest_signature_mtime_ns: newest_mtime,
        activity_paths: Vec::new(),
    }))
}

/// Collects installed Python distributions (`*.dist-info/METADATA` and optional `direct_url.json`)
/// across `lib`, `lib64`, and `local/lib` (never following symlinks).
fn collect_venv_distributions<F: SafeFs>(fs: &F, venv_dir: &F::Dir) -> Vec<VenvDistributionDoc> {
    let mut dists = Vec::new();
    for lib_rel in ["lib", "lib64", "local/lib"] {
        let Ok(lib_dir) = fs.open_dir_beneath(venv_dir, Path::new(lib_rel)) else {
            continue;
        };
        let Ok(lib_entries) = read_dir_sorted(fs, &lib_dir) else {
            continue;
        };
        for py_name in lib_entries {
            let Some(py_str) = py_name.to_str() else {
                continue;
            };
            if !py_str.starts_with("python") {
                continue;
            }
            let Ok(py_dir) = fs.open_dir_beneath(&lib_dir, Path::new(&py_name)) else {
                continue;
            };
            for pkg_subdir in ["site-packages", "dist-packages"] {
                let Ok(sp_dir) = fs.open_dir_beneath(&py_dir, Path::new(pkg_subdir)) else {
                    continue;
                };
                collect_dist_infos(fs, &sp_dir, &mut dists);
            }
        }
    }
    dists.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.direct_url.cmp(&b.direct_url))
    });
    dists.dedup();
    dists
}

fn collect_dist_infos<F: SafeFs>(
    fs: &F,
    site_packages: &F::Dir,
    out: &mut Vec<VenvDistributionDoc>,
) {
    let Ok(entries) = read_dir_sorted(fs, site_packages) else {
        return;
    };
    for name in entries {
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".dist-info") {
            continue;
        }
        let Ok(dist_dir) = fs.open_dir_beneath(site_packages, Path::new(&name)) else {
            continue;
        };
        let Ok(meta_bytes) =
            fs.read_regular_file_capped(&dist_dir, OsStr::new("METADATA"), MAX_READ_BYTES)
        else {
            continue;
        };
        let Ok(meta_text) = std::str::from_utf8(&meta_bytes) else {
            continue;
        };
        let (pkg_name, version) = parse_dist_metadata(meta_text);
        let Some(pkg_name) = pkg_name else {
            continue;
        };
        let direct_url = fs
            .read_regular_file_capped(&dist_dir, OsStr::new("direct_url.json"), MAX_READ_BYTES)
            .ok()
            .and_then(|b| parse_direct_url(&b));
        out.push(VenvDistributionDoc {
            name: pkg_name,
            version,
            direct_url,
        });
    }
}

/// Parses RFC 822 headers (`Name:` and `Version:`) from a Python `.dist-info/METADATA` file.
#[must_use]
pub(crate) fn parse_dist_metadata(text: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut version = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some((key, val)) = line.split_once(':') {
            let trimmed_val = val.trim();
            if trimmed_val.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("Name") && name.is_none() {
                name = Some(trimmed_val.to_owned());
            } else if key.eq_ignore_ascii_case("Version") && version.is_none() {
                version = Some(trimmed_val.to_owned());
            }
        }
    }
    (name, version)
}

/// Extracts the `"url"` string from a Python PEP 610 `direct_url.json` file.
#[must_use]
pub(crate) fn parse_direct_url(bytes: &[u8]) -> Option<String> {
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    val.get("url")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_testkit::fs::FakeSafeFs;

    fn build_valid_venv(fs: &FakeSafeFs, root: &Path) {
        fs.add_dir(root, 1, 1000, 100);
        fs.add_file(
            &root.join("pyvenv.cfg"),
            1,
            1000,
            100,
            b"home = /usr/bin\nversion_info = 3.12.3\n".to_vec(),
        );
        fs.add_dir(&root.join("bin"), 1, 1000, 100);
        fs.add_symlink(
            &root.join("bin/python"),
            1,
            1000,
            100,
            PathBuf::from("/usr/bin/python3"),
        );
        fs.add_dir(&root.join("lib"), 1, 1000, 100);
        fs.add_dir(&root.join("lib/python3.12"), 1, 1000, 100);
        fs.add_dir(&root.join("lib/python3.12/site-packages"), 1, 1000, 100);
    }

    #[test]
    fn accepts_venv_uv_virtualenv_poetry_and_debian_layouts() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);

        // Standard python3 -m venv + Debian `local` + `include` + `share`
        let std_venv = Path::new("/code/std/.venv");
        fs.add_dir(Path::new("/code/std"), 1, 1000, 100);
        build_valid_venv(&fs, std_venv);
        fs.add_dir(&std_venv.join("include"), 1, 1000, 100);
        fs.add_dir(&std_venv.join("local"), 1, 1000, 100);
        fs.add_dir(&std_venv.join("share"), 1, 1000, 100);
        fs.add_dir(&std_venv.join("lib64"), 1, 1000, 100);
        fs.add_file(
            &std_venv.join("CACHEDIR.TAG"),
            1,
            1000,
            100,
            crate::CACHEDIR_TAG_SIGNATURE.to_vec(),
        );
        fs.add_file(&std_venv.join(".gitignore"), 1, 1000, 100, b"*\n".to_vec());
        fs.add_file(&std_venv.join(".lock"), 1, 1000, 100, b"".to_vec());
        fs.add_file(
            &std_venv.join(".project"),
            1,
            1000,
            100,
            b"/code/std\n".to_vec(),
        );
        fs.add_dir(&std_venv.join("src"), 1, 1000, 100); // empty src is fine

        // Add installed distribution with direct_url.json
        let dist = std_venv.join("lib/python3.12/site-packages/demo-1.2.3.dist-info");
        fs.add_dir(&dist, 1, 1000, 100);
        fs.add_file(
            &dist.join("METADATA"),
            1,
            1000,
            100,
            b"Metadata-Version: 2.1\nName: demo\nVersion: 1.2.3\n\nBody\n".to_vec(),
        );
        fs.add_file(
            &dist.join("direct_url.json"),
            1,
            1000,
            100,
            br#"{"url": "file:///code/libdemo", "dir_info": {"editable": true}}"#.to_vec(),
        );

        let dir = fs.open_root(std_venv).unwrap();
        let outcome = inspect_venv(&fs, &dir, Some(OsStr::new(".venv"))).unwrap();
        let SignatureOutcome::Match(m) = outcome else {
            panic!("expected match, got {outcome:?}");
        };
        assert_eq!(m.kind, ArtifactKind::Venv);
        assert_eq!(
            m.rebuild,
            RebuildInfoDoc::Venv {
                interpreter_version: Some("3.12.3".to_owned()),
                distributions: vec![VenvDistributionDoc {
                    name: "demo".to_owned(),
                    version: Some("1.2.3".to_owned()),
                    direct_url: Some("file:///code/libdemo".to_owned()),
                }],
            }
        );
    }

    #[test]
    fn refuses_non_empty_src_unexpected_entry_and_missing_marker() {
        let fs = FakeSafeFs::new();
        fs.add_dir(Path::new("/code"), 1, 1000, 100);

        // Non-empty src
        let with_src = Path::new("/code/with_src");
        build_valid_venv(&fs, with_src);
        fs.add_dir(&with_src.join("src"), 1, 1000, 100);
        fs.add_dir(&with_src.join("src/editable-pkg"), 1, 1000, 100);
        let dir = fs.open_root(with_src).unwrap();
        assert!(matches!(
            inspect_venv(&fs, &dir, Some(OsStr::new("with_src"))).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("src")
        ));

        // Unexpected top-level entry
        let with_notes = Path::new("/code/with_notes");
        build_valid_venv(&fs, with_notes);
        fs.add_file(
            &with_notes.join("notes.txt"),
            1,
            1000,
            100,
            b"keep me".to_vec(),
        );
        let dir = fs.open_root(with_notes).unwrap();
        assert!(matches!(
            inspect_venv(&fs, &dir, Some(OsStr::new("with_notes"))).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("notes.txt")
        ));

        // Named .venv without pyvenv.cfg
        let missing = Path::new("/code/.venv");
        fs.add_dir(missing, 1, 1000, 100);
        let dir = fs.open_root(missing).unwrap();
        assert!(matches!(
            inspect_venv(&fs, &dir, Some(OsStr::new(".venv"))).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("pyvenv.cfg")
        ));

        // Oversized pyvenv.cfg (> 1 MiB)
        let huge = Path::new("/code/huge");
        build_valid_venv(&fs, huge);
        fs.add_file(
            &huge.join("pyvenv.cfg"),
            1,
            1000,
            100,
            vec![b'a'; MAX_READ_BYTES + 1],
        );
        let dir = fs.open_root(huge).unwrap();
        assert!(matches!(
            inspect_venv(&fs, &dir, Some(OsStr::new("huge"))).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("1 MiB")
        ));

        // Symlink pyvenv.cfg
        let sym = Path::new("/code/sym");
        build_valid_venv(&fs, sym);
        fs.add_symlink(
            &sym.join("pyvenv.cfg"),
            1,
            1000,
            100,
            PathBuf::from("/dev/zero"),
        );
        let dir = fs.open_root(sym).unwrap();
        assert!(matches!(
            inspect_venv(&fs, &dir, Some(OsStr::new("sym"))).unwrap(),
            SignatureOutcome::Refused(msg) if msg.contains("not a regular file")
        ));
    }
}
