//! `SafeFs` and `HandleProbe` contract tests (Milestone 4, sections 4.7, 5.7 and 7.2).
//!
//! Every test works only inside a temporary directory it created, with sentinel files
//! beside the tree that is read or removed.

// Test helpers outside `#[test]` functions fail loudly; `allow-expect-in-tests` only
// covers the test functions themselves.
#![allow(clippy::expect_used)]

use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::ops::ControlFlow;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use runleash_core::paths::{
    PathMatchOptions, file_id_inside, is_inside_for_deletion, is_inside_for_protection,
};
use runleash_core::reason::PruneReason;
use runleash_core::traits::{FileId, FileKind, HandleKind, HandleProbe, ReadError, SafeFs};
use runleash_sys::unix::safe_fs::{UnixDir, UnixSafeFs, refusal_reason};
use tempfile::TempDir;

#[cfg(target_os = "linux")]
use runleash_sys::linux::handles::LinuxHandleProbe as PlatformProbe;
#[cfg(target_os = "macos")]
use runleash_sys::macos::handles::MacOsHandleProbe as PlatformProbe;

const MIB: usize = 1024 * 1024;
const FIXTURE: &str = env!("CARGO_BIN_EXE_leash-fixture");
const MODE_ENV: &str = "LEASH_FIXTURE_FILES_MODE";

/// A temporary directory with its canonical path (macOS `/var` is `/private/var`).
struct Scratch {
    _dir: TempDir,
    path: PathBuf,
}

impl Scratch {
    fn new() -> Self {
        let dir = TempDir::new().expect("create temp dir");
        let path = fs::canonicalize(dir.path()).expect("canonicalize temp dir");
        Self { _dir: dir, path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Give back owner permissions so that `TempDir` can clean up after refusals.
        restore_perms(&self.path);
    }
}

fn restore_perms(dir: &Path) {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            restore_perms(&entry.path());
        }
    }
}

fn write(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, content).expect("write file");
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn open(fs_: &UnixSafeFs, path: &Path) -> UnixDir {
    fs_.open_root(path).expect("open root")
}

fn entry_id(fs_: &UnixSafeFs, parent: &UnixDir, name: &str) -> FileId {
    fs_.lstat_at(parent, OsStr::new(name)).expect("lstat").id
}

fn names(fs_: &UnixSafeFs, dir: &UnixDir) -> Vec<String> {
    let mut out = Vec::new();
    fs_.read_dir(dir, &mut |n| {
        out.push(n.to_string_lossy().into_owned());
        ControlFlow::Continue(())
    })
    .expect("read_dir");
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Descriptor-relative opening and reading
// ---------------------------------------------------------------------------

#[test]
fn open_dir_beneath_refuses_symlink_escape_and_traversal() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    fs::create_dir_all(s.join("root/real/inner")).unwrap();
    write(&s.join("outside/sentinel"), b"keep");
    symlink(s.join("outside"), s.join("root/link")).unwrap();
    symlink("real", s.join("root/rel_link")).unwrap();
    let root = open(&fs_, &s.join("root"));

    for bad in ["link", "link/sentinel", "rel_link", "rel_link/inner"] {
        assert!(
            fs_.open_dir_beneath(&root, Path::new(bad)).is_err(),
            "{bad} must not be followed"
        );
    }
    for bad in [
        "..",
        "real/..",
        "missing/..",
        "link/..",
        "../outside",
        "/tmp",
        "",
        "real/../real",
    ] {
        let err = fs_
            .open_dir_beneath(&root, Path::new(bad))
            .expect_err("forbidden component");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{bad}");
    }
    let inner = fs_
        .open_dir_beneath(&root, Path::new("real/inner"))
        .expect("plain path opens");
    let real = fs_
        .open_dir_beneath(&root, Path::new("real"))
        .expect("plain dir opens");
    assert_eq!(
        fs_.identity(&inner).unwrap(),
        entry_id(&fs_, &real, "inner")
    );

    // A parent component replaced by a symlink after the first open is refused.
    fs::rename(s.join("root/real"), s.join("root/real_moved")).unwrap();
    symlink(s.join("outside"), s.join("root/real")).unwrap();
    assert!(fs_.open_dir_beneath(&root, Path::new("real")).is_err());
    assert_eq!(fs::read(s.join("outside/sentinel")).unwrap(), b"keep");
}

#[test]
fn read_dir_lstat_and_readlink_never_follow() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("root/file"), b"abc");
    fs::create_dir(s.join("root/dir")).unwrap();
    symlink("/nonexistent/target", s.join("root/dangling")).unwrap();
    symlink(s.join("root/dir"), s.join("root/dirlink")).unwrap();
    let root = open(&fs_, &s.join("root"));

    assert_eq!(names(&fs_, &root), ["dangling", "dir", "dirlink", "file"]);

    let mut seen = 0;
    fs_.read_dir(&root, &mut |_| {
        seen += 1;
        ControlFlow::Break(())
    })
    .unwrap();
    assert_eq!(seen, 1, "visitor stops when it has seen enough");

    let file = fs_.lstat_at(&root, OsStr::new("file")).unwrap();
    assert_eq!(file.kind, FileKind::Regular);
    assert_eq!(file.size, 3);
    assert_eq!(file.links, 1);
    assert_eq!(file.uid, fs::metadata(s.join("root/file")).unwrap().uid());
    assert_eq!(
        fs_.lstat_at(&root, OsStr::new("dir")).unwrap().kind,
        FileKind::Directory
    );
    assert_eq!(
        fs_.lstat_at(&root, OsStr::new("dirlink")).unwrap().kind,
        FileKind::Symlink
    );
    assert_eq!(
        fs_.lstat_at(&root, OsStr::new("dangling")).unwrap().kind,
        FileKind::Symlink
    );
    assert_eq!(
        fs_.read_link_at(&root, OsStr::new("dangling")).unwrap(),
        PathBuf::from("/nonexistent/target")
    );
    for bad in ["..", ".", "a/b", ""] {
        assert!(fs_.lstat_at(&root, OsStr::new(bad)).is_err(), "{bad}");
    }
}

#[test]
fn capped_read_accepts_small_regular_files_only() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("root/small"), b"hello");
    write(&s.join("root/exact"), &vec![b'x'; MIB]);
    write(&s.join("root/big"), &vec![b'y'; MIB + 1]);
    fs::create_dir(s.join("root/dir")).unwrap();
    symlink(s.join("root/small"), s.join("root/link_to_small")).unwrap();
    let root = open(&fs_, &s.join("root"));

    assert_eq!(
        fs_.read_regular_file_capped(&root, OsStr::new("small"), 5)
            .unwrap(),
        b"hello"
    );
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("small"), 4),
        Err(ReadError::TooLarge)
    ));
    assert_eq!(
        fs_.read_regular_file_capped(&root, OsStr::new("exact"), MIB)
            .unwrap()
            .len(),
        MIB
    );
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("big"), MIB),
        Err(ReadError::TooLarge)
    ));
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("dir"), MIB),
        Err(ReadError::NotRegular)
    ));
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("link_to_small"), MIB),
        Err(ReadError::NotRegular)
    ));
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("missing"), MIB),
        Err(ReadError::NotFound)
    ));
}

#[test]
fn capped_read_refuses_fifo_and_dev_zero_quickly() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    fs::create_dir(s.join("root")).unwrap();
    let status = Command::new("mkfifo")
        .arg(s.join("root/pyvenv.cfg"))
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    symlink("/dev/zero", s.join("root/zero")).unwrap();
    let root = open(&fs_, &s.join("root"));

    let start = Instant::now();
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("pyvenv.cfg"), MIB),
        Err(ReadError::NotRegular)
    ));
    assert!(matches!(
        fs_.read_regular_file_capped(&root, OsStr::new("zero"), MIB),
        Err(ReadError::NotRegular)
    ));
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "refusals must not block: {:?}",
        start.elapsed()
    );
}

// ---------------------------------------------------------------------------
// Exclusive rename and identity checks
// ---------------------------------------------------------------------------

#[test]
fn rename_exclusive_never_replaces_a_target() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("root/a/content"), b"A");
    write(&s.join("root/b/content"), b"B");
    let root = open(&fs_, &s.join("root"));

    let err = fs_
        .rename_exclusive(&root, OsStr::new("a"), OsStr::new("b"))
        .expect_err("target exists");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(s.join("root/a/content")).unwrap(), b"A");
    assert_eq!(fs::read(s.join("root/b/content")).unwrap(), b"B");

    fs_.rename_exclusive(&root, OsStr::new("a"), OsStr::new("c"))
        .expect("free target");
    assert_eq!(fs::read(s.join("root/c/content")).unwrap(), b"A");
    assert!(!s.join("root/a").exists());

    for (from, to) in [("c", "../x"), ("..", "x"), ("c", ""), ("c/content", "x")] {
        assert!(
            fs_.rename_exclusive(&root, OsStr::new(from), OsStr::new(to))
                .is_err(),
            "{from} -> {to}"
        );
    }
    fs_.sync_dir(&root).expect("sync_dir");
}

#[test]
fn remove_tree_refuses_a_swapped_root() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("root/art/file"), b"artifact");
    write(&s.join("outside/sentinel"), b"keep");
    write(&s.join("outside/key"), b"secret");
    set_mode(&s.join("outside/key"), 0o600);
    let root = open(&fs_, &s.join("root"));
    let planned = entry_id(&fs_, &root, "art");

    // Swapped for another directory.
    fs::rename(s.join("root/art"), s.join("root/art_old")).unwrap();
    write(&s.join("root/art/other"), b"other");
    let err = fs_
        .remove_tree(&root, OsStr::new("art"), planned)
        .expect_err("identity changed");
    assert_eq!(refusal_reason(&err), Some(PruneReason::ChangedSincePlan));
    assert!(s.join("root/art/other").exists());
    fs::remove_dir_all(s.join("root/art")).unwrap();

    // Swapped for a symlink to a directory outside.
    symlink(s.join("outside"), s.join("root/art")).unwrap();
    let err = fs_
        .remove_tree(&root, OsStr::new("art"), planned)
        .expect_err("symlink");
    assert_eq!(refusal_reason(&err), Some(PruneReason::ChangedSincePlan));
    fs::remove_file(s.join("root/art")).unwrap();

    // Swapped for a hard link to a private file.
    fs::hard_link(s.join("outside/key"), s.join("root/art")).unwrap();
    let err = fs_
        .remove_tree(&root, OsStr::new("art"), planned)
        .expect_err("file");
    assert_eq!(refusal_reason(&err), Some(PruneReason::ChangedSincePlan));
    fs::remove_file(s.join("root/art")).unwrap();

    assert_eq!(fs::read(s.join("outside/sentinel")).unwrap(), b"keep");
    let key = fs::metadata(s.join("outside/key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o7777, 0o600);
    assert_eq!(fs::read(s.join("root/art_old/file")).unwrap(), b"artifact");
}

#[test]
fn remove_tree_refuses_a_swapped_unreadable_root_without_chmod() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    fs::create_dir_all(s.join("root/art")).unwrap();
    fs::create_dir_all(s.join("root/decoy/inner")).unwrap();
    write(&s.join("outside/key"), b"secret");
    set_mode(&s.join("outside/key"), 0o600);
    let root = open(&fs_, &s.join("root"));
    let planned = entry_id(&fs_, &root, "art");

    // The planned directory of mode 0000 is replaced by another 0000 directory.
    fs::remove_dir(s.join("root/art")).unwrap();
    fs::rename(s.join("root/decoy"), s.join("root/art")).unwrap();
    set_mode(&s.join("root/art"), 0o000);
    let err = fs_
        .remove_tree(&root, OsStr::new("art"), planned)
        .expect_err("swapped dir");
    assert_eq!(refusal_reason(&err), Some(PruneReason::ChangedSincePlan));
    let mode = fs::symlink_metadata(s.join("root/art"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0, "a swapped directory is never repaired");
    set_mode(&s.join("root/art"), 0o700);
    assert!(s.join("root/art/inner").exists());
    assert_eq!(
        fs::metadata(s.join("outside/key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o600
    );
}

// ---------------------------------------------------------------------------
// remove_tree
// ---------------------------------------------------------------------------

#[test]
fn remove_tree_removes_tree_with_odd_modes_and_never_follows_links() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("outside/sentinel"), b"keep");
    write(&s.join("outside/dir/inner"), b"keep too");
    write(&s.join("outside/key"), b"secret");
    set_mode(&s.join("outside/key"), 0o600);

    let art = s.join("root/art");
    write(&art.join("a/b/c/file"), b"1");
    write(&art.join("top"), b"2");
    symlink(s.join("outside/sentinel"), art.join("link_file")).unwrap();
    symlink(s.join("outside"), art.join("link_dir")).unwrap();
    symlink(s.join("outside/dir"), art.join("a/b/link_inner")).unwrap();
    fs::hard_link(s.join("outside/key"), art.join("hard_key")).unwrap();
    let status = Command::new("mkfifo")
        .arg(art.join("fifo"))
        .status()
        .expect("run mkfifo");
    assert!(status.success());
    // R7: subdirectories of mode 0555 and 0000, also nested.
    write(&art.join("ro/file"), b"3");
    write(&art.join("locked/nested/file"), b"4");
    write(&art.join("xonly/file"), b"5");
    fs::create_dir(art.join("locked_empty")).unwrap();
    set_mode(&art.join("locked/nested"), 0o000);
    set_mode(&art.join("locked"), 0o000);
    set_mode(&art.join("ro"), 0o555);
    set_mode(&art.join("xonly"), 0o100);
    set_mode(&art.join("locked_empty"), 0o000);
    // Deeper than the descriptor budget, so ancestors are closed and reopened.
    let mut deep = art.join("deep");
    for i in 0..80 {
        deep.push(format!("d{i}"));
    }
    write(&deep.join("leaf"), b"6");

    let root = open(&fs_, &s.join("root"));
    let planned = entry_id(&fs_, &root, "art");
    fs_.remove_tree(&root, OsStr::new("art"), planned)
        .expect("remove_tree");

    assert!(fs::symlink_metadata(&art).is_err(), "artifact is gone");
    assert_eq!(fs::read(s.join("outside/sentinel")).unwrap(), b"keep");
    assert_eq!(fs::read(s.join("outside/dir/inner")).unwrap(), b"keep too");
    let key = fs::metadata(s.join("outside/key")).unwrap();
    assert_eq!(key.permissions().mode() & 0o7777, 0o600);
    assert_eq!(key.nlink(), 1);
    assert_eq!(names(&fs_, &root), Vec::<String>::new());
}

#[test]
fn remove_tree_refuses_a_root_that_is_a_symlink() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("outside/sentinel"), b"keep");
    fs::create_dir(s.join("root")).unwrap();
    symlink(s.join("outside"), s.join("root/art")).unwrap();
    let outside_root = open(&fs_, &s.path);
    let outside_id = entry_id(&fs_, &outside_root, "outside");
    let root = open(&fs_, &s.join("root"));
    assert!(
        fs_.remove_tree(&root, OsStr::new("art"), outside_id)
            .is_err()
    );
    assert_eq!(fs::read(s.join("outside/sentinel")).unwrap(), b"keep");
}

#[test]
fn remove_tree_handles_deep_tree_with_files_at_many_levels() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("outside/sentinel"), b"keep");

    let art = s.join("root/art");
    let mut dir = art.clone();
    for i in 0..90 {
        dir.push(format!("d{i}"));
        if i % 10 == 0 {
            write(&dir.join(format!("f{i}")), b"x");
        }
    }
    write(&dir.join("leaf"), b"leaf");

    let root = open(&fs_, &s.join("root"));
    let planned = entry_id(&fs_, &root, "art");
    fs_.remove_tree(&root, OsStr::new("art"), planned)
        .expect("remove deep tree");

    assert!(fs::symlink_metadata(&art).is_err());
    assert!(names(&fs_, &root).is_empty());
    assert_eq!(fs::read(s.join("outside/sentinel")).unwrap(), b"keep");
}

#[test]
fn racing_thread_swapping_directories_never_escapes() {
    const ROUNDS: usize = 1000;
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    write(&s.join("outside/sentinel"), b"keep");
    write(&s.join("outside/sub/inner"), b"keep");
    fs::create_dir(s.join("root")).unwrap();
    let root = open(&fs_, &s.join("root"));
    let art = s.join("root/art");

    for round in 0..ROUNDS {
        for i in 0..4 {
            write(&art.join(format!("sub/f{i}")), b"x");
            write(&art.join(format!("sub/deeper/g{i}")), b"x");
        }
        let planned = entry_id(&fs_, &root, "art");
        let stop = Arc::new(AtomicBool::new(false));
        let swapper = {
            let stop = Arc::clone(&stop);
            let art = art.clone();
            let outside = s.join("outside");
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = fs::rename(art.join("sub"), art.join("sub_moved"));
                    let _ = symlink(&outside, art.join("sub"));
                    let _ = fs::rename(art.join("sub/deeper"), art.join("deeper_moved"));
                    let _ = fs::remove_file(art.join("sub"));
                    let _ = fs::rename(art.join("sub_moved"), art.join("sub"));
                }
            })
        };
        // Errors are allowed. Escaping is not.
        let _ = fs_.remove_tree(&root, OsStr::new("art"), planned);
        stop.store(true, Ordering::Relaxed);
        swapper.join().expect("swapper thread");

        assert_eq!(
            fs::read(s.join("outside/sentinel")).ok().as_deref(),
            Some(&b"keep"[..]),
            "round {round}"
        );
        assert!(s.join("outside/sub/inner").exists(), "round {round}");
        if fs::symlink_metadata(&art).is_ok() {
            fs::remove_dir_all(&art).expect("clean up the round");
        }
    }
}

// ---------------------------------------------------------------------------
// resolve and mounts
// ---------------------------------------------------------------------------

#[test]
fn resolve_follows_symlinks_and_reports_the_id_chain() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    fs::create_dir_all(s.join("root/real/dir")).unwrap();
    symlink(s.join("root/real"), s.join("root/link")).unwrap();
    let real = open(&fs_, &s.join("root/real"));
    let dir_id = entry_id(&fs_, &real, "dir");
    let real_id = fs_.identity(&real).unwrap();
    let slash = fs_.identity(&open(&fs_, Path::new("/"))).unwrap();

    let r = fs_.resolve(&s.join("root/link/dir")).unwrap();
    assert_eq!(r.path, s.join("root/real/dir"));
    assert_eq!(r.ids.first(), Some(&dir_id));
    assert_eq!(r.ids.get(1), Some(&real_id));
    assert_eq!(r.ids.last(), Some(&slash));
    assert_eq!(r.ids.len(), r.path.components().count());

    let missing = fs_.resolve(&s.join("root/link/missing/child")).unwrap();
    assert_eq!(missing.path, s.join("root/real/missing/child"));
    assert_eq!(missing.ids.first(), Some(&real_id));

    assert!(fs_.resolve(Path::new("relative/path")).is_err());
}

#[test]
fn resolve_nonexistent_sibling_does_not_protect_existing_sibling() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    fs::create_dir_all(s.join("root/real/existing/child")).unwrap();

    let parent = fs_.resolve(&s.join("root/real")).unwrap();
    let existing = fs_.resolve(&s.join("root/real/existing")).unwrap();
    let missing_sibling = fs_.resolve(&s.join("root/real/missing")).unwrap();
    let under_missing = fs_.resolve(&s.join("root/real/missing/sub")).unwrap();

    let opts = PathMatchOptions::platform_default();
    assert!(!file_id_inside(&existing, &missing_sibling));
    assert!(!is_inside_for_protection(&existing, &missing_sibling, opts));
    assert!(!is_inside_for_deletion(&existing, &missing_sibling, opts));
    assert!(is_inside_for_protection(
        &under_missing,
        &missing_sibling,
        opts
    ));
    assert!(is_inside_for_protection(&existing, &parent, opts));
    assert!(is_inside_for_deletion(&existing, &parent, opts));
}

#[test]
fn mounts_beneath_reads_the_mount_table() {
    let s = Scratch::new();
    let fs_ = UnixSafeFs;
    let slash = open(&fs_, Path::new("/"));
    let all = fs_.mounts_beneath(&slash).unwrap();
    assert!(all.iter().any(|m| m == Path::new("/")), "{all:?}");
    #[cfg(target_os = "linux")]
    assert!(all.iter().any(|m| m == Path::new("/proc")), "{all:?}");
    #[cfg(target_os = "macos")]
    assert!(all.iter().any(|m| m == Path::new("/dev")), "{all:?}");

    fs::create_dir(s.join("root")).unwrap();
    let root = open(&fs_, &s.join("root"));
    for m in fs_.mounts_beneath(&root).unwrap() {
        assert!(m.starts_with(s.join("root")), "{m:?}");
    }
}

// ---------------------------------------------------------------------------
// Open handles
// ---------------------------------------------------------------------------

/// A running `leash-fixture files` process. Dropping it closes stdin and reaps it.
struct Fixture {
    child: Child,
}

impl Fixture {
    fn spawn(exe: &Path, mode: &str, touch: Option<&Path>) -> Self {
        let mut cmd = Command::new(exe);
        cmd.arg("files");
        if let Some(t) = touch {
            cmd.arg("--touch").arg(t);
        }
        let mut child = cmd
            .env(MODE_ENV, mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn leash-fixture");
        let stdout = child.stdout.take().expect("fixture stdout");
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        let line = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("fixture became ready within the deadline");
        assert_eq!(line.trim(), "ready", "fixture output");
        Self { child }
    }

    fn pid(&self) -> i32 {
        i32::try_from(self.child.id()).expect("pid fits i32")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn uses_of(pid: i32, root: &Path) -> Vec<(HandleKind, PathBuf)> {
    let report = PlatformProbe
        .users_of(&[root.to_path_buf()])
        .expect("users_of");
    assert!(
        report
            .uses
            .iter()
            .all(|u| u.proc.id.pid != i32::try_from(std::process::id()).expect("pid fits i32")),
        "the calling process is never reported"
    );
    report
        .uses
        .into_iter()
        .filter(|u| u.proc.id.pid == pid)
        .map(|u| (u.kind, u.path))
        .collect()
}

#[test]
fn handle_probe_finds_an_open_file_descriptor() {
    let s = Scratch::new();
    write(&s.join("app/target/held.txt"), b"x");
    fs::create_dir_all(s.join("app/target-two")).unwrap();
    let fixture = Fixture::spawn(
        Path::new(FIXTURE),
        "hold",
        Some(&s.join("app/target/held.txt")),
    );

    let uses = uses_of(fixture.pid(), &s.join("app/target"));
    assert!(
        uses.iter().any(|(k, p)| *k == HandleKind::OpenFd
            && p.file_name() == Some(OsStr::new("held.txt"))),
        "{uses:?}"
    );
    // String-prefix sibling is not in use.
    assert!(uses_of(fixture.pid(), &s.join("app/target-two")).is_empty());
}

#[test]
fn handle_probe_finds_an_open_directory_descriptor() {
    let s = Scratch::new();
    fs::create_dir_all(s.join("app/node_modules/pkg")).unwrap();
    let fixture = Fixture::spawn(
        Path::new(FIXTURE),
        "hold",
        Some(&s.join("app/node_modules/pkg")),
    );
    let uses = uses_of(fixture.pid(), &s.join("app/node_modules"));
    assert!(
        uses.iter().any(|(k, _)| *k == HandleKind::OpenFd),
        "{uses:?}"
    );
}

#[test]
fn handle_probe_finds_a_working_directory() {
    let s = Scratch::new();
    fs::create_dir_all(s.join("app/.venv/lib")).unwrap();
    let fixture = Fixture::spawn(Path::new(FIXTURE), "cwd", Some(&s.join("app/.venv/lib")));
    let uses = uses_of(fixture.pid(), &s.join("app/.venv"));
    assert!(uses.iter().any(|(k, _)| *k == HandleKind::Cwd), "{uses:?}");
    // The parent project is not the artifact.
    assert!(
        uses_of(fixture.pid(), &s.join("app"))
            .iter()
            .any(|(k, _)| *k == HandleKind::Cwd)
    );
    fs::create_dir_all(s.join("app/.venv-other")).unwrap();
    assert!(uses_of(fixture.pid(), &s.join("app/.venv-other")).is_empty());
}

#[test]
fn handle_probe_finds_a_mapping_without_a_descriptor() {
    let s = Scratch::new();
    let copy = s.join("app/.venv/bin/leash-fixture-copy");
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::copy(FIXTURE, &copy).expect("copy fixture binary");
    set_mode(&copy, 0o755);
    let fixture = Fixture::spawn(&copy, "wait", None);
    let uses = uses_of(fixture.pid(), &s.join("app/.venv"));
    assert!(
        uses.iter().any(|(k, p)| *k == HandleKind::Mapping
            && p.file_name() == Some(OsStr::new("leash-fixture-copy"))),
        "{uses:?}"
    );
    assert!(uses.iter().any(|(k, _)| *k == HandleKind::Exe), "{uses:?}");
}

#[test]
fn handle_probe_ignores_missing_roots() {
    let s = Scratch::new();
    let report = PlatformProbe
        .users_of(&[s.join("does-not-exist")])
        .expect("users_of");
    assert!(report.uses.is_empty());
}
