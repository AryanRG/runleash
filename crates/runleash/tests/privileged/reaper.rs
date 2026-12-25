//! Privileged reaper mount tests (Milestone 4, sections 4.7, 6.4 and 7.4; expanded in
//! Milestone 10).
//!
//! The tests run as the normal user and call `sudo -n` only for `mount` and `umount`.
//! If `sudo -n` fails they fail. Every mount lives under a temporary directory with the
//! prefix `/tmp/runleash-priv-`, which `scripts/run-privileged-tests.sh` cleans up after a
//! failed run.

// Test helpers outside `#[test]` functions fail loudly; `allow-expect-in-tests` only
// covers the test functions themselves.
#![allow(clippy::expect_used)]

use std::process::Command;

#[test]
#[ignore = "needs mounts or sudo"]
fn privileged_mount_tool_available() {
    let status = Command::new("sudo")
        .args(["-n", "mount", "--version"])
        .status()
        .expect("invoke sudo -n mount --version");
    assert!(
        status.success(),
        "privileged reaper tests require sudo -n mount: {status:?}"
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use runleash_core::reason::PruneReason;
    use runleash_core::traits::{FileId, SafeFs};
    use runleash_sys::unix::safe_fs::{UnixDir, UnixSafeFs, refusal_reason};
    use tempfile::TempDir;

    /// A temporary directory under `/tmp` with the prefix the cleanup script knows.
    struct Scratch {
        _dir: TempDir,
        path: PathBuf,
    }

    impl Scratch {
        fn new() -> Self {
            let dir = tempfile::Builder::new()
                .prefix("runleash-priv-")
                .tempdir_in("/tmp")
                .expect("create temp dir under /tmp");
            let path = fs::canonicalize(dir.path()).expect("canonicalize temp dir");
            Self { _dir: dir, path }
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.path.join(rel)
        }
    }

    /// Unmounts on drop, so that a failing assertion does not leave a mount behind.
    /// Declare it after the `Scratch` it lives in, so that it is dropped first.
    struct Mounted {
        target: PathBuf,
    }

    impl Mounted {
        fn new(args: &[&OsStr], target: &Path) -> Self {
            let status = Command::new("sudo")
                .arg("-n")
                .arg("mount")
                .args(args)
                .arg(target)
                .status()
                .expect("invoke sudo -n mount");
            assert!(
                status.success(),
                "sudo -n mount {args:?} {} failed: {status:?}",
                target.display()
            );
            Self {
                target: target.to_path_buf(),
            }
        }

        fn bind(source: &Path, target: &Path) -> Self {
            Self::new(&[OsStr::new("--bind"), source.as_os_str()], target)
        }

        fn tmpfs(target: &Path) -> Self {
            // The test user owns the directory that is mounted over.
            let meta = fs::metadata(target).expect("stat mount target");
            let owner = format!("{}:{}", meta.uid(), meta.gid());
            let args = [
                OsStr::new("-t"),
                OsStr::new("tmpfs"),
                OsStr::new("-o"),
                OsStr::new("size=1m"),
                OsStr::new("tmpfs"),
            ];
            let mounted = Self::new(&args, target);
            // The mount root belongs to root; let the test user write into it.
            let status = Command::new("sudo")
                .args(["-n", "chown", &owner])
                .arg(target)
                .status()
                .expect("invoke sudo -n chown");
            assert!(status.success(), "sudo -n chown failed: {status:?}");
            mounted
        }
    }

    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = Command::new("sudo")
                .args(["-n", "umount", "-l"])
                .arg(&self.target)
                .status();
        }
    }

    /// Restores owner permissions on drop so `Scratch` can remove the directory.
    struct RestoreMode(PathBuf);

    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    fn open(fs_: &UnixSafeFs, path: &Path) -> UnixDir {
        fs_.open_root(path).expect("open root")
    }

    fn id_of(path: &Path) -> FileId {
        let meta = fs::symlink_metadata(path).expect("lstat");
        FileId {
            device: meta.dev(),
            inode: meta.ino(),
        }
    }

    /// Builds `art/{a.txt,sub/b.txt,inner/}` and a bind source with a sentinel file.
    fn artifact_and_source(scratch: &Scratch) -> (PathBuf, PathBuf) {
        let art = scratch.join("art");
        fs::create_dir_all(art.join("sub")).expect("mkdir art/sub");
        fs::create_dir(art.join("inner")).expect("mkdir art/inner");
        fs::write(art.join("a.txt"), b"a").expect("write a.txt");
        fs::write(art.join("sub/b.txt"), b"b").expect("write b.txt");
        let src = scratch.join("source");
        fs::create_dir(&src).expect("mkdir source");
        fs::write(src.join("keep.txt"), b"keep").expect("write sentinel");
        (art, src)
    }

    fn assert_mount_boundary(result: std::io::Result<()>) {
        let err = result.expect_err("removal must refuse a mount boundary");
        assert_eq!(
            refusal_reason(&err),
            Some(PruneReason::MountBoundary),
            "unexpected error: {err}"
        );
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn same_device_bind_mount_is_listed_and_refused() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        let inner = art.join("inner");
        let _mount = Mounted::bind(&src, &inner);
        assert_eq!(
            id_of(&inner).device,
            id_of(&art).device,
            "a bind mount from the same filesystem keeps the device number"
        );

        let fs_ = UnixSafeFs;
        let art_dir = open(&fs_, &art);
        let mounts = fs_.mounts_beneath(&art_dir).expect("mounts_beneath");
        assert!(mounts.contains(&inner), "{inner:?} not in {mounts:?}");

        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
        assert!(art.exists(), "the artifact root must still exist");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn bind_mount_after_scan_is_refused_by_mount_id() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        let inner = art.join("inner");
        let fs_ = UnixSafeFs;
        let parent = open(&fs_, &scratch.path);
        let expected = id_of(&art);
        let art_dir = open(&fs_, &art);
        assert!(
            fs_.mounts_beneath(&art_dir)
                .expect("mounts_beneath")
                .is_empty(),
            "no mount at scan time"
        );

        // The mount appears after the scan; only the per-descriptor mount ID can see it.
        let _mount = Mounted::bind(&src, &inner);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), expected));
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn mount_point_with_space_and_backslash_is_decoded() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        let odd = art.join("sub/a b\\c\td");
        fs::create_dir(&odd).expect("mkdir odd name");
        let _mount = Mounted::bind(&src, &odd);

        let fs_ = UnixSafeFs;
        let art_dir = open(&fs_, &art);
        let mounts = fs_.mounts_beneath(&art_dir).expect("mounts_beneath");
        assert_eq!(mounts, vec![odd.clone()], "decoded mount point");

        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn tmpfs_inside_artifact_is_refused() {
        let scratch = Scratch::new();
        let (art, _src) = artifact_and_source(&scratch);
        let inner = art.join("inner");
        let _mount = Mounted::tmpfs(&inner);
        fs::write(inner.join("on-tmpfs.txt"), b"t").expect("write on tmpfs");
        assert_ne!(id_of(&inner).device, id_of(&art).device);

        let fs_ = UnixSafeFs;
        let art_dir = open(&fs_, &art);
        let mounts = fs_.mounts_beneath(&art_dir).expect("mounts_beneath");
        assert!(mounts.contains(&inner), "{inner:?} not in {mounts:?}");

        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        assert_eq!(
            fs::read(inner.join("on-tmpfs.txt")).expect("tmpfs file"),
            b"t"
        );
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn artifact_root_that_is_a_mount_point_is_refused() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        let _mount = Mounted::bind(&src, &art);

        let fs_ = UnixSafeFs;
        let art_dir = open(&fs_, &art);
        let mounts = fs_.mounts_beneath(&art_dir).expect("mounts_beneath");
        assert!(mounts.contains(&art), "{art:?} not in {mounts:?}");

        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn removal_succeeds_once_unmounted() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        let inner = art.join("inner");
        let fs_ = UnixSafeFs;
        let parent = open(&fs_, &scratch.path);
        {
            let _mount = Mounted::bind(&src, &inner);
            assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        }
        let art_dir = open(&fs_, &art);
        assert!(
            fs_.mounts_beneath(&art_dir)
                .expect("mounts_beneath")
                .is_empty()
        );
        drop(art_dir);
        fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art))
            .expect("remove without mounts");
        assert!(!art.exists());
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn unreadable_bind_mounted_root_is_refused_without_chmod() {
        let scratch = Scratch::new();
        let (art, src) = artifact_and_source(&scratch);
        // Declare `_restore` before `_mount` so drop unmounts before chmodding `src` back.
        let _restore = RestoreMode(src.clone());
        let _mount = Mounted::bind(&src, &art);
        fs::set_permissions(&src, fs::Permissions::from_mode(0o000)).expect("chmod 0000 source");
        let art_mode = fs::symlink_metadata(&art)
            .expect("lstat art")
            .permissions()
            .mode();
        assert_eq!(art_mode & 0o7777, 0);

        let fs_ = UnixSafeFs;
        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));

        let src_mode = fs::symlink_metadata(&src)
            .expect("lstat src")
            .permissions()
            .mode();
        assert_eq!(
            src_mode & 0o7777,
            0,
            "bind-mounted source must stay mode 0000"
        );

        drop(_mount);
        drop(_restore);
        assert_eq!(fs::read(src.join("keep.txt")).expect("sentinel"), b"keep");
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn tmpfs_mounted_root_is_refused() {
        let scratch = Scratch::new();
        let (art, _src) = artifact_and_source(&scratch);
        let _mount = Mounted::tmpfs(&art);
        fs::write(art.join("on-tmpfs.txt"), b"t").expect("write on tmpfs");
        assert_ne!(id_of(&art).device, id_of(&scratch.path).device);

        let fs_ = UnixSafeFs;
        let parent = open(&fs_, &scratch.path);
        assert_mount_boundary(fs_.remove_tree(&parent, OsStr::new("art"), id_of(&art)));
        assert_eq!(
            fs::read(art.join("on-tmpfs.txt")).expect("tmpfs file"),
            b"t"
        );
    }

    #[test]
    #[ignore = "needs mounts or sudo"]
    fn same_device_bind_mount_between_deleting_and_descent_fails_and_preserves_sentinel() {
        use std::cell::RefCell;
        use std::time::Duration;

        use runleash_core::reason::PruneApplyResult;
        use runleash_core::traits::{Journal, JournalRecordKind, LiveRuns};
        use runleash_prune::apply::{
            ApplyFaultPoint, ApplyOptions, FaultAction, apply_plan_with_hooks,
        };
        use runleash_prune::git::CliGitInspector;
        use runleash_prune::scan::{ScanOptions, scan_roots_with_options};
        use runleash_sys::linux::handles::LinuxHandleProbe;
        use runleash_sys::unix::flock::current_euid;
        use runleash_testkit::fs::FakeJournal;

        struct NoLiveRuns;
        impl LiveRuns for NoLiveRuns {
            fn working_directories(&self) -> std::io::Result<Vec<PathBuf>> {
                Ok(Vec::new())
            }
        }

        let scratch = Scratch::new();
        let workspace = scratch.join("workspace");
        let venv = workspace.join("app/.venv");
        fs::create_dir_all(venv.join("bin")).expect("mkdir bin");
        fs::create_dir_all(venv.join("lib/inner")).expect("mkdir lib/inner");
        fs::write(
            venv.join("pyvenv.cfg"),
            b"home = /usr/bin\nversion_info = 3.12.3\n",
        )
        .expect("write pyvenv.cfg");
        fs::write(venv.join("bin/python"), b"#!/bin/sh\n").expect("write bin/python");

        let src = scratch.join("bind-source");
        fs::create_dir(&src).expect("mkdir bind-source");
        fs::write(src.join("sentinel.txt"), b"must-survive").expect("write sentinel");

        let fs_ = UnixSafeFs;
        let handles = LinuxHandleProbe;
        let git = CliGitInspector::new(UnixSafeFs, current_euid());
        let live = NoLiveRuns;
        let scan_opts = ScanOptions {
            older_than: Duration::ZERO,
            min_size_bytes: 0,
            current_uid: current_euid(),
            ..ScanOptions::default()
        };

        let plan = scan_roots_with_options(
            &fs_,
            &handles,
            &git,
            &live,
            std::slice::from_ref(&workspace),
            &scan_opts,
        )
        .expect("scan workspace");
        assert_eq!(plan.totals.remove_count, 1);

        let mut journal = FakeJournal::default();
        let apply_opts = ApplyOptions {
            apply_id: "priv-bind-deleting".to_owned(),
            roots: vec![workspace.clone()],
            scan_options: scan_opts,
        };

        // Keep the bind mount alive across `remove_tree`, then unmount cleanly on drop.
        let mount_guard: RefCell<Option<Mounted>> = RefCell::new(None);
        let mut hook = |pt: ApplyFaultPoint<'_>| {
            if let ApplyFaultPoint::AfterDeletingRecord { trash_paths, .. } = pt {
                let trash_root = &trash_paths[0];
                let mount_target = trash_root.join("lib/inner");
                let mounted = Mounted::bind(&src, &mount_target);
                assert_eq!(
                    id_of(&mount_target).device,
                    id_of(trash_root).device,
                    "same-device bind mount must preserve device number"
                );
                *mount_guard.borrow_mut() = Some(mounted);
            }
            FaultAction::Continue
        };

        let outcome = apply_plan_with_hooks(
            &fs_,
            &handles,
            &git,
            &live,
            &mut journal,
            &plan,
            &apply_opts,
            &mut hook,
        )
        .expect("apply_plan_with_hooks");

        // Unmount before assertions/cleanup.
        drop(mount_guard.borrow_mut().take());

        assert!(outcome.any_issue, "bind mount must fail the apply item");
        assert_eq!(
            outcome.report.items[0].result,
            Some(PruneApplyResult::Failed),
            "item result must be failed: {:?}",
            outcome.report.items[0]
        );
        assert!(journal.unfinished().expect("unfinished").is_empty());
        assert_eq!(
            journal.records.last().map(|r| r.kind),
            Some(JournalRecordKind::Failed),
            "item must end with FAILED final record: {:?}",
            journal.records
        );
        assert_eq!(
            fs::read(src.join("sentinel.txt")).expect("read bind source sentinel"),
            b"must-survive",
            "mount source sentinel files must be completely untouched"
        );
    }
}
