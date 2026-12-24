//! Read-only Linux cgroup v2 memory scope inspection (section 4.4).

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use runleash_core::traits::{MemoryScope, PressureReading, ScopeKind, SwapReading};

/// Host-level memory readings used to bound and fill in cgroup v2 scopes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostMemoryContext {
    pub total_bytes: u64,
    pub available_bytes: Option<u64>,
    pub swap: Option<SwapReading>,
}

/// Result of discovering cgroup v2 memory scopes and compatibility warnings.
#[derive(Clone, PartialEq, Debug)]
pub struct CgroupDiscovery {
    pub scopes: Vec<MemoryScope>,
    pub degraded: Vec<&'static str>,
}

/// Parsed subset of `/proc/self/cgroup`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ParsedProcCgroup {
    pub v2_path: Option<String>,
    pub v1_memory_non_root: bool,
}

/// Selected `cgroup2` mount from `/proc/self/mountinfo`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cgroup2Mount {
    pub mount_root: PathBuf,
    pub mount_point: PathBuf,
}

/// Parses `/proc/self/cgroup` for the unified cgroup v2 path and any non-root
/// cgroup v1 `memory` controller hierarchy.
#[must_use]
pub fn parse_proc_cgroup(content: &str) -> ParsedProcCgroup {
    let mut v2_path = None;
    let mut v1_memory_non_root = false;

    for line in content.lines() {
        let line = line.trim_end_matches('\r');
        let mut parts = line.splitn(3, ':');
        let (Some(id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };

        if id == "0" && controllers.is_empty() {
            v2_path = Some(path.to_owned());
        } else if id != "0"
            && controllers
                .split(',')
                .any(|controller| controller == "memory")
            && path != "/"
            && !path.is_empty()
        {
            v1_memory_non_root = true;
        }
    }

    ParsedProcCgroup {
        v2_path,
        v1_memory_non_root,
    }
}

/// Decodes octal `\OOO` escape sequences used in `/proc/self/mountinfo`.
///
/// Sequences that are not three ASCII octal digits representing a byte
/// (`000` through `377`) are preserved verbatim.
#[must_use]
pub fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if is_octal_digit(b1) && is_octal_digit(b2) && is_octal_digit(b3) && b1 <= b'3' {
                let decoded = ((b1 - b'0') << 6) | ((b2 - b'0') << 3) | (b3 - b'0');
                out.push(decoded);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

fn is_octal_digit(byte: u8) -> bool {
    (b'0'..=b'7').contains(&byte)
}

/// Finds the best `cgroup2` mount in `/proc/self/mountinfo` for `cgroup_v2_path`.
///
/// Prefers the mount whose `mount_root` matches the longest path-component
/// prefix of `cgroup_v2_path`, falling back to the first `cgroup2` mount.
#[must_use]
pub fn parse_cgroup2_mount(mountinfo: &str, cgroup_v2_path: &str) -> Option<Cgroup2Mount> {
    let target_path = Path::new(cgroup_v2_path);
    let mut first_mount: Option<Cgroup2Mount> = None;
    let mut best_mount: Option<(usize, Cgroup2Mount)> = None;

    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            continue;
        };
        if after.split_whitespace().next() != Some("cgroup2") {
            continue;
        }

        let mut fields = before.split_whitespace();
        let (Some(raw_root), Some(raw_mount_point)) = (fields.nth(3), fields.next()) else {
            continue;
        };

        let mount = Cgroup2Mount {
            mount_root: PathBuf::from(unescape_mountinfo_path(raw_root)),
            mount_point: PathBuf::from(unescape_mountinfo_path(raw_mount_point)),
        };

        if let Some(prefix_len) = component_prefix_len(&mount.mount_root, target_path) {
            let is_better = match best_mount {
                None => true,
                Some((best_len, _)) => prefix_len > best_len,
            };
            if is_better {
                best_mount = Some((prefix_len, mount.clone()));
            }
        }

        if first_mount.is_none() {
            first_mount = Some(mount);
        }
    }

    best_mount.map(|(_, mount)| mount).or(first_mount)
}

fn component_prefix_len(ancestor: &Path, path: &Path) -> Option<usize> {
    if path.strip_prefix(ancestor).is_err() {
        return None;
    }
    Some(ancestor.components().count())
}

/// Resolves `cgroup_v2_path` beneath `mount_point` relative to `mount_root`.
///
/// If `cgroup_v2_path` is outside `mount_root`, returns `mount_point` so
/// walking still inspects the visible mount root.
#[must_use]
pub fn resolve_cgroup_dir(mount_root: &Path, mount_point: &Path, cgroup_v2_path: &str) -> PathBuf {
    match Path::new(cgroup_v2_path).strip_prefix(mount_root) {
        Ok(rel) if rel.as_os_str().is_empty() => mount_point.to_path_buf(),
        Ok(rel) if !rel.components().any(|c| matches!(c, Component::ParentDir)) => {
            mount_point.join(rel)
        }
        _ => mount_point.to_path_buf(),
    }
}

/// Parses a cgroup v2 `memory.max`, `memory.high`, or `memory.swap.max` file.
///
/// Returns `Ok(None)` for `"max"`, `Ok(Some(n))` for a decimal `u64`, and
/// `Err(InvalidData)` for anything else.
pub fn parse_cgroup_limit(content: &str) -> io::Result<Option<u64>> {
    let trimmed = content.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    parse_cgroup_u64(trimmed, "cgroup limit").map(Some)
}

fn parse_cgroup_u64(raw: &str, label: &str) -> io::Result<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid {label} value: {trimmed:?}"),
        ));
    }
    trimmed
        .parse::<u64>()
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

/// Extracts `inactive_file` (in bytes) from a cgroup v2 `memory.stat` file.
#[must_use]
pub fn parse_memory_stat_inactive_file(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("inactive_file") {
            let value = parts.next()?;
            if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                return value.parse::<u64>().ok();
            }
            return None;
        }
    }
    None
}

/// Parses `/proc/pressure/memory` or cgroup v2 `memory.pressure` into
/// `PressureReading::Psi`.
///
/// Rejects missing `some`/`full` lines, parse failures, negative values
/// (including `-0.0`), and non-finite values.
#[must_use]
pub fn parse_psi_memory(content: &str) -> Option<PressureReading> {
    let mut some: Option<f32> = None;
    let mut full: Option<f32> = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("some") => {
                some = Some(parse_psi_avg10(parts)?);
            }
            Some("full") => {
                full = Some(parse_psi_avg10(parts)?);
            }
            _ => {}
        }
    }

    match (some, full) {
        (Some(some), Some(full)) => Some(PressureReading::Psi { some, full }),
        _ => None,
    }
}

fn parse_psi_avg10<'a>(parts: impl Iterator<Item = &'a str>) -> Option<f32> {
    for token in parts {
        if let Some(raw) = token.strip_prefix("avg10=") {
            if raw.starts_with('-') {
                return None;
            }
            let value = raw.parse::<f32>().ok()?;
            if value.is_finite() && value >= 0.0 {
                return Some(value);
            }
            return None;
        }
    }
    None
}

/// Walks cgroup v2 directories from `process_dir` up to and including
/// `mount_point`, collecting finite memory scopes below `host.total_bytes`
/// (or any finite limit when `host.total_bytes == 0`) as well as degraded
/// scopes for unreadable or malformed limit files.
#[must_use]
pub fn walk_cgroup_v2_scopes(
    process_dir: &Path,
    mount_point: &Path,
    host: &HostMemoryContext,
) -> Vec<MemoryScope> {
    let mut scopes = Vec::new();
    let mut current = process_dir.to_path_buf();

    while current.starts_with(mount_point) {
        if let Some(scope) = inspect_cgroup_dir(&current, host) {
            scopes.push(scope);
        }
        if current == mount_point {
            break;
        }
        match current.parent() {
            Some(parent) => current = parent.to_path_buf(),
            None => break,
        }
    }

    scopes
}

fn inspect_cgroup_dir(dir: &Path, host: &HostMemoryContext) -> Option<MemoryScope> {
    let (Ok(max_opt), Ok(high_opt)) = (
        read_optional_limit(dir, "memory.max"),
        read_optional_limit(dir, "memory.high"),
    ) else {
        return Some(MemoryScope {
            kind: ScopeKind::Cgroup(dir.to_path_buf()),
            total: 0,
            available: None,
            pressure: None,
            swap: None,
            degraded: vec!["cgroup_memory_unreadable"],
        });
    };

    let limit = match (max_opt, high_opt) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) | (None, Some(a)) => a,
        (None, None) => return None,
    };

    if host.total_bytes > 0 && limit >= host.total_bytes {
        return None;
    }

    let mut degraded = Vec::new();

    let available = match read_available_bytes(dir, limit, host.available_bytes) {
        Some(avail) => Some(avail),
        None => {
            degraded.push("cgroup_memory_stat_unavailable");
            None
        }
    };

    let pressure = match fs::read_to_string(dir.join("memory.pressure"))
        .ok()
        .and_then(|text| parse_psi_memory(&text))
    {
        Some(reading) => Some(reading),
        None => {
            degraded.push("psi_unavailable");
            None
        }
    };

    let swap = read_cgroup_swap(dir, host.swap, &mut degraded);

    Some(MemoryScope {
        kind: ScopeKind::Cgroup(dir.to_path_buf()),
        total: limit,
        available,
        pressure,
        swap,
        degraded,
    })
}

fn read_optional_limit(dir: &Path, name: &str) -> io::Result<Option<u64>> {
    match fs::read_to_string(dir.join(name)) {
        Ok(content) => parse_cgroup_limit(&content),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn read_available_bytes(dir: &Path, limit: u64, host_available: Option<u64>) -> Option<u64> {
    let current_text = fs::read_to_string(dir.join("memory.current")).ok()?;
    let current = parse_cgroup_u64(&current_text, "memory.current").ok()?;
    let stat_text = fs::read_to_string(dir.join("memory.stat")).ok()?;
    let inactive_file = parse_memory_stat_inactive_file(&stat_text)?;

    let active = current.saturating_sub(inactive_file);
    let mut avail = limit.saturating_sub(active);
    if let Some(host_avail) = host_available {
        avail = avail.min(host_avail);
    }
    Some(avail)
}

enum SwapFileRead<T> {
    Present(T),
    NotFound,
    Error,
}

fn read_swap_limit_file(dir: &Path) -> SwapFileRead<Option<u64>> {
    match fs::read_to_string(dir.join("memory.swap.max")) {
        Ok(content) => match parse_cgroup_limit(&content) {
            Ok(limit) => SwapFileRead::Present(limit),
            Err(_) => SwapFileRead::Error,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => SwapFileRead::NotFound,
        Err(_) => SwapFileRead::Error,
    }
}

fn read_swap_current_file(dir: &Path) -> SwapFileRead<u64> {
    match fs::read_to_string(dir.join("memory.swap.current")) {
        Ok(content) => match parse_cgroup_u64(&content, "memory.swap.current") {
            Ok(current) => SwapFileRead::Present(current),
            Err(_) => SwapFileRead::Error,
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => SwapFileRead::NotFound,
        Err(_) => SwapFileRead::Error,
    }
}

fn read_cgroup_swap(
    dir: &Path,
    host_swap: Option<SwapReading>,
    degraded: &mut Vec<&'static str>,
) -> Option<SwapReading> {
    match (read_swap_limit_file(dir), read_swap_current_file(dir)) {
        (SwapFileRead::Error, _) | (_, SwapFileRead::Error) => {
            degraded.push("cgroup_swap_unavailable");
            None
        }
        (SwapFileRead::NotFound, _) | (_, SwapFileRead::NotFound) => {
            if host_swap.is_none() {
                degraded.push("swap_unavailable");
            }
            host_swap
        }
        (SwapFileRead::Present(Some(0)), SwapFileRead::Present(swap_current)) => {
            Some(SwapReading {
                total: 0,
                used: swap_current,
            })
        }
        (SwapFileRead::Present(Some(max_bytes)), SwapFileRead::Present(swap_current)) => {
            match host_swap {
                Some(hs) => Some(SwapReading {
                    total: max_bytes.min(hs.total),
                    used: swap_current,
                }),
                None => {
                    degraded.push("swap_unavailable");
                    None
                }
            }
        }
        (SwapFileRead::Present(None), SwapFileRead::Present(swap_current)) => match host_swap {
            Some(hs) => Some(SwapReading {
                total: hs.total,
                used: swap_current,
            }),
            None => {
                degraded.push("swap_unavailable");
                None
            }
        },
    }
}

/// Discovers cgroup v2 memory scopes and v1 compatibility flags from pre-read
/// `/proc/self/cgroup` and `/proc/self/mountinfo` text.
#[must_use]
pub fn discover_cgroup_scopes_from_text(
    proc_cgroup: &str,
    mountinfo: &str,
    host: &HostMemoryContext,
) -> CgroupDiscovery {
    let parsed = parse_proc_cgroup(proc_cgroup);
    let mut degraded = Vec::new();
    if parsed.v1_memory_non_root {
        degraded.push("cgroup_v1_unsupported");
    }

    let scopes = match parsed.v2_path {
        Some(ref v2_path) => match parse_cgroup2_mount(mountinfo, v2_path) {
            Some(mount) => {
                let process_dir =
                    resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, v2_path);
                walk_cgroup_v2_scopes(&process_dir, &mount.mount_point, host)
            }
            None => Vec::new(),
        },
        None => Vec::new(),
    };

    CgroupDiscovery { scopes, degraded }
}

/// Reads `/proc/self/cgroup` and `/proc/self/mountinfo`, then walks applicable
/// cgroup v2 memory scopes.
pub fn discover_cgroup_scopes(host: &HostMemoryContext) -> io::Result<CgroupDiscovery> {
    let proc_cgroup = fs::read_to_string("/proc/self/cgroup")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    Ok(discover_cgroup_scopes_from_text(
        &proc_cgroup,
        &mountinfo,
        host,
    ))
}

/// Reads finite cgroup v2 memory scopes applying to the current process.
pub fn read_cgroup_scopes(host_total_bytes: u64) -> io::Result<Vec<MemoryScope>> {
    discover_cgroup_scopes(&HostMemoryContext {
        total_bytes: host_total_bytes,
        available_bytes: None,
        swap: None,
    })
    .map(|discovery| discovery.scopes)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;
    static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let pid = std::process::id();
            loop {
                let seq = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
                let path =
                    std::env::temp_dir().join(format!("runleash-cgroup-{label}-{pid}-{seq}"));
                match fs::create_dir(&path) {
                    Ok(()) => return Self { path },
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("failed to create temp dir {}: {err}", path.display()),
                }
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parse_proc_cgroup_variants() {
        let v2_only = "0::/user.slice/user-1000.slice/session-1.scope\n";
        assert_eq!(
            parse_proc_cgroup(v2_only),
            ParsedProcCgroup {
                v2_path: Some("/user.slice/user-1000.slice/session-1.scope".to_owned()),
                v1_memory_non_root: false,
            }
        );

        let hybrid_root = "5:memory:/\n0::/app\n";
        assert_eq!(
            parse_proc_cgroup(hybrid_root),
            ParsedProcCgroup {
                v2_path: Some("/app".to_owned()),
                v1_memory_non_root: false,
            }
        );

        let hybrid_non_root = "5:cpu,memory,cpuacct:/kubepods/pod1\r\n0::/app:col\r\n";
        assert_eq!(
            parse_proc_cgroup(hybrid_non_root),
            ParsedProcCgroup {
                v2_path: Some("/app:col".to_owned()),
                v1_memory_non_root: true,
            }
        );

        let v1_only = "4:memory:/docker/abc\n";
        assert_eq!(
            parse_proc_cgroup(v1_only),
            ParsedProcCgroup {
                v2_path: None,
                v1_memory_non_root: true,
            }
        );

        let v1_empty_path = "4:memory:\n";
        assert_eq!(
            parse_proc_cgroup(v1_empty_path),
            ParsedProcCgroup {
                v2_path: None,
                v1_memory_non_root: false,
            }
        );
    }

    #[test]
    fn unescape_mountinfo_paths() {
        assert_eq!(
            unescape_mountinfo_path(r"/mnt/my\040dir\134sub"),
            r"/mnt/my dir\sub"
        );
        assert_eq!(unescape_mountinfo_path(r"a\011b\012c"), "a\tb\nc");
        assert_eq!(unescape_mountinfo_path(r"\134040"), r"\040");
        assert_eq!(unescape_mountinfo_path(r"\999\400\04"), r"\999\400\04");
        assert_eq!(unescape_mountinfo_path("/sys/fs/cgroup"), "/sys/fs/cgroup");
    }

    #[test]
    fn parse_mountinfo_prefers_longest_component_prefix_and_decodes_escapes() {
        let mountinfo = "\
28 22 0:25 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw\n\
29 22 0:26 /user /mnt/wrong rw - cgroup2 cgroup2 rw\n\
30 22 0:27 /user.slice /mnt/my\\040cg\\134root rw - cgroup2 cgroup2 rw\n\
31 22 8:1 / / rw - ext4 /dev/sda1 rw\n";

        let mount = parse_cgroup2_mount(mountinfo, "/user.slice/app").unwrap();
        assert_eq!(mount.mount_root, PathBuf::from("/user.slice"));
        assert_eq!(mount.mount_point, PathBuf::from(r"/mnt/my cg\root"));

        assert_eq!(
            resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, "/user.slice/app"),
            PathBuf::from(r"/mnt/my cg\root/app")
        );
        assert_eq!(
            resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, "/user.slice"),
            PathBuf::from(r"/mnt/my cg\root")
        );
        assert_eq!(
            resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, "/outside/path"),
            PathBuf::from(r"/mnt/my cg\root")
        );
        assert_eq!(
            resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, "/user.slice/../bad"),
            PathBuf::from(r"/mnt/my cg\root")
        );
        assert!(parse_cgroup2_mount("31 22 8:1 / / rw - ext4 /dev/sda1 rw\n", "/").is_none());
    }

    #[test]
    fn parse_mountinfo_falls_back_to_first_cgroup2_mount() {
        let mountinfo = "\
28 22 0:25 /container/a /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n\
29 22 0:26 /other /mnt/cg2 rw - cgroup2 cgroup2 rw\n";

        let mount = parse_cgroup2_mount(mountinfo, "/outside").unwrap();
        assert_eq!(mount.mount_root, PathBuf::from("/container/a"));
        assert_eq!(mount.mount_point, PathBuf::from("/sys/fs/cgroup"));
        assert_eq!(
            resolve_cgroup_dir(&mount.mount_root, &mount.mount_point, "/outside"),
            PathBuf::from("/sys/fs/cgroup")
        );
    }

    #[test]
    fn parse_limit_stat_and_psi() {
        assert_eq!(parse_cgroup_limit("max\n").unwrap(), None);
        assert_eq!(
            parse_cgroup_limit("  8589934592 \n").unwrap(),
            Some(8 * GIB)
        );
        assert_eq!(parse_cgroup_limit("0\n").unwrap(), Some(0));
        assert!(parse_cgroup_limit("").is_err());
        assert!(parse_cgroup_limit("abc").is_err());
        assert!(parse_cgroup_limit("-1").is_err());
        assert!(parse_cgroup_limit("+12").is_err());

        let stat = "\
anon 100
inactive_file_extra 999
inactive_file 2048
file 4096
";
        assert_eq!(parse_memory_stat_inactive_file(stat), Some(2048));
        assert_eq!(parse_memory_stat_inactive_file("inactive_file bad\n"), None);
        assert_eq!(parse_memory_stat_inactive_file("anon 100\n"), None);

        let psi = "\
full avg10=1.25 avg60=0.50 avg300=0.10 total=10
some avg10=4.50 avg60=1.00 avg300=0.20 total=20
";
        assert_eq!(
            parse_psi_memory(psi),
            Some(PressureReading::Psi {
                some: 4.5,
                full: 1.25
            })
        );
        assert!(parse_psi_memory("some avg10=1.0 avg60=0.0 avg300=0.0 total=1\n").is_none());
        assert!(parse_psi_memory("some avg10=-0.1\nfull avg10=0.0\n").is_none());
        assert!(parse_psi_memory("some avg10=-0.0\nfull avg10=0.0\n").is_none());
        assert!(parse_psi_memory("some avg10=NaN\nfull avg10=0.0\n").is_none());
        assert!(parse_psi_memory("some avg10=inf\nfull avg10=0.0\n").is_none());
        assert!(parse_psi_memory("some avg10=abc\nfull avg10=0.0\n").is_none());
    }

    #[test]
    fn recorded_tree_8gib_limit_on_256gib_host_clamped_to_host_available() {
        let tmp = TempDir::new("8gib");
        let root = tmp.path();
        let child = root.join("app");
        tmp.write("memory.max", "max\n");
        tmp.write("app/memory.max", &format!("{}\n", 8 * GIB));
        tmp.write("app/memory.current", &format!("{}\n", 6 * GIB));
        tmp.write("app/memory.stat", &format!("inactive_file {}\n", 2 * GIB));
        tmp.write(
            "app/memory.pressure",
            "some avg10=2.50 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=2\n",
        );
        tmp.write("app/memory.swap.max", &format!("{}\n", 10 * GIB));
        tmp.write("app/memory.swap.current", &format!("{}\n", GIB));

        let host = HostMemoryContext {
            total_bytes: 256 * GIB,
            available_bytes: Some(100 * GIB),
            swap: Some(SwapReading {
                total: 4 * GIB,
                used: 2 * GIB,
            }),
        };

        let scopes = walk_cgroup_v2_scopes(&child, root, &host);
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0].kind, ScopeKind::Cgroup(child.clone()));
        assert_eq!(scopes[0].total, 8 * GIB);
        // 8 GiB - (6 GiB - 2 GiB) = 4 GiB
        assert_eq!(scopes[0].available, Some(4 * GIB));
        assert_eq!(
            scopes[0].pressure,
            Some(PressureReading::Psi {
                some: 2.5,
                full: 0.5
            })
        );
        assert_eq!(
            scopes[0].swap,
            Some(SwapReading {
                total: 4 * GIB,
                used: GIB
            })
        );
        assert!(scopes[0].degraded.is_empty());

        let tight_host = HostMemoryContext {
            available_bytes: Some(GIB),
            ..host
        };
        let clamped = walk_cgroup_v2_scopes(&child, root, &tight_host);
        assert_eq!(clamped[0].available, Some(GIB));
    }

    #[test]
    fn recorded_tree_tighter_parent_and_memory_high_and_swap_zero() {
        let tmp = TempDir::new("parent");
        let root = tmp.path();
        let parent = root.join("parent");
        let child = parent.join("child");
        tmp.write("memory.max", "max\n");

        tmp.write("parent/memory.max", &format!("{}\n", 12 * GIB));
        tmp.write("parent/memory.high", &format!("{}\n", 8 * GIB));
        tmp.write("parent/memory.current", &format!("{}\n", 5 * GIB));
        tmp.write("parent/memory.stat", &format!("inactive_file {}\n", GIB));
        tmp.write("parent/memory.swap.max", "0\n");
        tmp.write("parent/memory.swap.current", "0\n");

        tmp.write("parent/child/memory.max", &format!("{}\n", 16 * GIB));
        tmp.write("parent/child/memory.current", &format!("{}\n", 2 * GIB));
        tmp.write("parent/child/memory.stat", "inactive_file 0\n");
        tmp.write(
            "parent/child/memory.pressure",
            "some avg10=0.00\nfull avg10=0.00\n",
        );

        let host = HostMemoryContext {
            total_bytes: 256 * GIB,
            available_bytes: Some(200 * GIB),
            swap: Some(SwapReading {
                total: 4 * GIB,
                used: GIB,
            }),
        };

        let scopes = walk_cgroup_v2_scopes(&child, root, &host);
        assert_eq!(scopes.len(), 2);

        // Child scope: missing memory.swap.* falls back to host swap.
        assert_eq!(scopes[0].kind, ScopeKind::Cgroup(child));
        assert_eq!(scopes[0].total, 16 * GIB);
        assert_eq!(scopes[0].available, Some(14 * GIB));
        assert_eq!(scopes[0].swap, host.swap);
        assert!(scopes[0].degraded.is_empty());

        // Parent scope: memory.high (8 GiB) tighter than memory.max (12 GiB),
        // swap.max = 0, missing memory.pressure marks psi_unavailable.
        assert_eq!(scopes[1].kind, ScopeKind::Cgroup(parent));
        assert_eq!(scopes[1].total, 8 * GIB);
        assert_eq!(scopes[1].available, Some(4 * GIB));
        assert_eq!(scopes[1].pressure, None);
        assert_eq!(scopes[1].swap, Some(SwapReading { total: 0, used: 0 }));
        assert_eq!(scopes[1].degraded, vec!["psi_unavailable"]);
    }

    #[test]
    fn recorded_tree_unreadable_and_malformed_limits_produce_degraded_scope() {
        let tmp = TempDir::new("unreadable");
        let root = tmp.path();
        let malformed = root.join("malformed");
        let is_dir = root.join("isdir");
        let bad_high = root.join("badhigh");

        tmp.write("malformed/memory.max", "corrupt\n");
        fs::create_dir_all(is_dir.join("memory.max")).unwrap();
        tmp.write("badhigh/memory.max", &format!("{}\n", 8 * GIB));
        tmp.write("badhigh/memory.high", "-5\n");

        let host = HostMemoryContext {
            total_bytes: 256 * GIB,
            available_bytes: Some(200 * GIB),
            swap: None,
        };

        for dir in [malformed, is_dir, bad_high] {
            let scopes = walk_cgroup_v2_scopes(&dir, root, &host);
            assert_eq!(scopes.len(), 1);
            assert_eq!(scopes[0].kind, ScopeKind::Cgroup(dir));
            assert_eq!(scopes[0].total, 0);
            assert_eq!(scopes[0].available, None);
            assert_eq!(scopes[0].pressure, None);
            assert_eq!(scopes[0].swap, None);
            assert_eq!(scopes[0].degraded, vec!["cgroup_memory_unreadable"]);
        }
    }

    #[test]
    fn recorded_tree_skips_limit_at_or_above_host_total_and_handles_missing_stat_and_swap() {
        let tmp = TempDir::new("misc");
        let root = tmp.path();
        let big = root.join("big");
        let small = root.join("small");
        tmp.write("big/memory.max", &format!("{}\n", 64 * GIB));
        tmp.write("small/memory.max", &format!("{}\n", 4 * GIB));
        tmp.write("small/memory.swap.max", "max\n");
        tmp.write("small/memory.swap.current", "100\n");

        let host = HostMemoryContext {
            total_bytes: 64 * GIB,
            available_bytes: None,
            swap: None,
        };
        let scopes = walk_cgroup_v2_scopes(&small, root, &host);
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0].available, None);
        assert_eq!(scopes[0].pressure, None);
        assert_eq!(scopes[0].swap, None);
        assert!(
            scopes[0]
                .degraded
                .contains(&"cgroup_memory_stat_unavailable")
        );
        assert!(scopes[0].degraded.contains(&"psi_unavailable"));
        assert!(scopes[0].degraded.contains(&"swap_unavailable"));

        assert!(walk_cgroup_v2_scopes(&big, root, &host).is_empty());

        let zero_host = HostMemoryContext {
            total_bytes: 0,
            available_bytes: None,
            swap: Some(SwapReading {
                total: 2 * GIB,
                used: 0,
            }),
        };
        let scopes_zero = walk_cgroup_v2_scopes(&small, root, &zero_host);
        assert_eq!(scopes_zero.len(), 1);
        assert_eq!(scopes_zero[0].total, 4 * GIB);
        assert_eq!(
            scopes_zero[0].swap,
            Some(SwapReading {
                total: 2 * GIB,
                used: 100
            })
        );
    }

    #[test]
    fn recorded_tree_malformed_swap_reports_cgroup_swap_unavailable() {
        let tmp = TempDir::new("badswap");
        let root = tmp.path();
        let app = root.join("app");
        tmp.write("app/memory.max", &format!("{}\n", 4 * GIB));
        tmp.write("app/memory.current", &format!("{}\n", GIB));
        tmp.write("app/memory.stat", "inactive_file 0\n");
        tmp.write("app/memory.pressure", "some avg10=0.00\nfull avg10=0.00\n");
        tmp.write("app/memory.swap.max", "oops\n");
        tmp.write("app/memory.swap.current", "0\n");

        let host = HostMemoryContext {
            total_bytes: 64 * GIB,
            available_bytes: Some(32 * GIB),
            swap: Some(SwapReading {
                total: 4 * GIB,
                used: 0,
            }),
        };
        let scopes = walk_cgroup_v2_scopes(&app, root, &host);
        assert_eq!(scopes.len(), 1);
        assert_eq!(scopes[0].swap, None);
        assert_eq!(scopes[0].degraded, vec!["cgroup_swap_unavailable"]);
    }

    #[test]
    fn discover_reports_v1_memory_non_root_and_walks_v2() {
        let tmp = TempDir::new("discover");
        let root = tmp.path();
        let app = root.join("app");
        tmp.write("app/memory.max", &format!("{}\n", 4 * GIB));
        tmp.write("app/memory.current", &format!("{}\n", GIB));
        tmp.write("app/memory.stat", "inactive_file 0\n");
        tmp.write("app/memory.pressure", "some avg10=0.10\nfull avg10=0.00\n");
        tmp.write("app/memory.swap.max", "0\n");
        tmp.write("app/memory.swap.current", "0\n");

        let escaped_root = root
            .to_string_lossy()
            .replace('\\', r"\134")
            .replace(' ', r"\040");
        let mountinfo = format!("28 22 0:25 / {escaped_root} rw - cgroup2 cgroup2 rw\n");
        let proc_cgroup = "5:memory:/legacy/box\n0::/app\n";
        let host = HostMemoryContext {
            total_bytes: 64 * GIB,
            available_bytes: Some(32 * GIB),
            swap: None,
        };

        let discovery = discover_cgroup_scopes_from_text(proc_cgroup, &mountinfo, &host);
        assert_eq!(discovery.degraded, vec!["cgroup_v1_unsupported"]);
        assert_eq!(discovery.scopes.len(), 1);
        assert_eq!(discovery.scopes[0].kind, ScopeKind::Cgroup(app));
        assert_eq!(discovery.scopes[0].total, 4 * GIB);
    }

    #[test]
    fn discover_v1_only_reports_unsupported_without_scopes() {
        let host = HostMemoryContext {
            total_bytes: 64 * GIB,
            available_bytes: Some(32 * GIB),
            swap: None,
        };
        let discovery = discover_cgroup_scopes_from_text("4:memory:/group1\n", "", &host);
        assert_eq!(discovery.degraded, vec!["cgroup_v1_unsupported"]);
        assert!(discovery.scopes.is_empty());
    }
}
