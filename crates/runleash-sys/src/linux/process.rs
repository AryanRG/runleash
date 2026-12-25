//! Linux process enumeration, identity, pipe inspection, and pidfd signalling (section 4.4).

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;

use rustix::fs::{fstat, stat};
use rustix::io::Errno;
use rustix::process::{
    Pid, PidfdFlags, Signal as RustixSignal, kill_process, kill_process_group, pidfd_open,
    pidfd_send_signal,
};

use runleash_core::traits::{
    CommandLine, PipeId, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable, RunMarker,
    Signal,
};
use runleash_core::tree::RUN_ID_ENV_VAR;

/// Upper bound on bytes read from `/proc/<pid>/environ` or `/proc/<pid>/cmdline`.
const MAX_PROC_TEXT_BYTES: u64 = 8 * 1024 * 1024;

/// Reads `/proc/sys/kernel/random/boot_id` for cross-boot state invalidation (section 4.4).
pub fn boot_id() -> io::Result<String> {
    let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty kernel boot_id",
        ));
    }
    Ok(trimmed.to_owned())
}

/// Returns the kernel pipe identity (device and inode) for an open pipe descriptor.
pub fn pipe_id_for_fd<Fd: AsFd>(fd: Fd) -> io::Result<PipeId> {
    let st = fstat(&fd).map_err(io::Error::from)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFIFO {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file descriptor is not a pipe",
        ));
    }
    Ok(PipeId {
        device: st.st_dev,
        id: st.st_ino,
    })
}

/// Marks the calling process as a child subreaper so orphaned descendants are reparented
/// to the supervisor instead of PID 1 (section 4.4).
pub fn set_child_subreaper() -> io::Result<()> {
    // SAFETY: `PR_SET_CHILD_SUBREAPER` with arg2 = 1 and unused trailing zeros is a
    // standard Linux prctl that sets a flag on the current process with no pointer args.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_CHILD_SUBREAPER,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Parses `/proc/<pid>/stat` bytes into a `ProcInfo` (section 4.4).
///
/// Parses fields after the last `)` so process names containing spaces, parentheses, or
/// arbitrary non-UTF-8 bytes are handled accurately.
pub fn parse_proc_stat(bytes: &[u8], uid: u32) -> io::Result<ProcInfo> {
    let open = bytes
        .iter()
        .position(|&b| b == b'(')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing '(' in /proc stat"))?;
    let close = bytes
        .iter()
        .rposition(|&b| b == b')')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing ')' in /proc stat"))?;
    if close <= open {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed comm delimiters in /proc stat",
        ));
    }

    let pid_str = std::str::from_utf8(&bytes[..open])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 pid in /proc stat"))?
        .trim();
    let pid: i32 = pid_str
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pid in /proc stat"))?;

    let name = OsString::from_vec(bytes[open + 1..close].to_vec());
    let rest = std::str::from_utf8(&bytes[close + 1..]).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 fields after comm in /proc stat",
        )
    })?;
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // After `(comm)`, field 3 (state) is index 0, field 4 (ppid) is index 1,
    // field 5 (pgrp) is index 2, field 6 (session) is index 3, and field 22 (starttime)
    // is index 19.
    if fields.len() < 20 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "too few fields in /proc stat",
        ));
    }

    let state = fields[0];
    let zombie = matches!(state, "Z" | "X" | "x");
    let ppid: i32 = fields[1]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid ppid in /proc stat"))?;
    let pgid: i32 = fields[2]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid pgid in /proc stat"))?;
    let sid: i32 = fields[3]
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid sid in /proc stat"))?;
    let start: u64 = fields[19].parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid starttime in /proc stat",
        )
    })?;

    Ok(ProcInfo {
        id: ProcId {
            pid,
            start: Some(start),
        },
        ppid,
        pgid,
        sid,
        uid,
        name,
        zombie,
    })
}

/// Parses NUL-separated `/proc/<pid>/environ` bytes for `var_name`.
///
/// An empty environment is always reported as `RunMarker::Unreadable`, never `Absent`
/// (sections 4.2 and 4.4).
#[must_use]
pub fn parse_environ_marker(bytes: &[u8], var_name: &[u8]) -> RunMarker {
    let mut saw_entry = false;
    for entry in bytes.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        saw_entry = true;
        if entry.len() > var_name.len()
            && entry.starts_with(var_name)
            && entry[var_name.len()] == b'='
        {
            return RunMarker::Value(OsString::from_vec(entry[var_name.len() + 1..].to_vec()));
        }
    }
    if saw_entry {
        RunMarker::Absent
    } else {
        RunMarker::Unreadable
    }
}

/// Parses NUL-separated `/proc/<pid>/cmdline` bytes into argument strings.
#[must_use]
pub fn parse_cmdline(bytes: &[u8]) -> Vec<OsString> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let trimmed = bytes.strip_suffix(b"\0").unwrap_or(bytes);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|part| OsString::from_vec(part.to_vec()))
        .collect()
}

pub(crate) fn map_io_to_probe_error(err: io::Error) -> ProbeError {
    if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ESRCH) {
        return ProbeError::Gone;
    }
    if err.kind() == io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM))
    {
        return ProbeError::Denied;
    }
    ProbeError::Other(err)
}

fn read_file_bounded(path: &str, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut buf = Vec::new();
    file.take(max_bytes).read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_proc_stat_info(pid: i32) -> Result<ProcInfo, ProbeError> {
    if pid <= 0 {
        return Err(ProbeError::Gone);
    }
    let path = format!("/proc/{pid}/stat");
    let mut file = File::open(&path).map_err(map_io_to_probe_error)?;
    let uid = file.metadata().map_err(map_io_to_probe_error)?.uid();
    let mut buf = Vec::with_capacity(256);
    file.read_to_end(&mut buf).map_err(map_io_to_probe_error)?;
    if buf.is_empty() {
        return Err(ProbeError::Gone);
    }
    parse_proc_stat(&buf, uid).map_err(ProbeError::Other)
}

/// Linux `ProcessTable` backed by `/proc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxProcessTable;

impl LinuxProcessTable {
    fn verify_identity(&self, id: ProcId) -> Result<ProcInfo, ProbeError> {
        if id.pid <= 0 || id.start.is_none() {
            return Err(ProbeError::Denied);
        }
        let info = self.lookup(id.pid)?;
        if info.id != id {
            return Err(ProbeError::Gone);
        }
        Ok(info)
    }
}

impl ProcessTable for LinuxProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
        let mut procs = Vec::new();
        for entry in fs::read_dir("/proc")? {
            let Ok(entry) = entry else {
                continue;
            };
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = name_str.parse::<i32>() else {
                continue;
            };
            match read_proc_stat_info(pid) {
                Ok(info) => procs.push(info),
                Err(ProbeError::Gone | ProbeError::Denied) => {}
                Err(ProbeError::Other(_)) => {}
            }
        }
        Ok(procs)
    }

    fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
        read_proc_stat_info(pid)
    }

    fn run_marker(&self, id: ProcId) -> RunMarker {
        if self.verify_identity(id).is_err() {
            return RunMarker::Unreadable;
        }
        let path = format!("/proc/{}/environ", id.pid);
        let Ok(bytes) = read_file_bounded(&path, MAX_PROC_TEXT_BYTES) else {
            return RunMarker::Unreadable;
        };
        // Re-check identity to guard against PID reuse during the read.
        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return RunMarker::Unreadable,
            Err(ProbeError::Denied) => return RunMarker::Unreadable,
            _ => {}
        }
        parse_environ_marker(&bytes, RUN_ID_ENV_VAR.as_bytes())
    }

    fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError> {
        self.verify_identity(id)?;
        if pipes.is_empty() {
            return Ok(false);
        }

        let fd_dir = format!("/proc/{}/fd", id.pid);
        let entries = fs::read_dir(&fd_dir).map_err(map_io_to_probe_error)?;
        let mut matched = false;
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let fd_path = entry.path();
            match stat(&fd_path) {
                Ok(st) => {
                    if (st.st_mode & libc::S_IFMT) == libc::S_IFIFO {
                        let pipe_id = PipeId {
                            device: st.st_dev,
                            id: st.st_ino,
                        };
                        if pipes.contains(&pipe_id) {
                            matched = true;
                            break;
                        }
                    }
                }
                Err(Errno::NOENT | Errno::SRCH | Errno::ACCESS | Errno::PERM) => {}
                Err(_) => {}
            }
        }

        // Guard against PID reuse during directory traversal.
        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return Err(ProbeError::Gone),
            Err(ProbeError::Denied) => return Err(ProbeError::Gone),
            _ => {}
        }

        Ok(matched)
    }

    fn command(&self, id: ProcId) -> Option<CommandLine> {
        if self.verify_identity(id).is_err() {
            return None;
        }
        let exe = fs::read_link(format!("/proc/{}/exe", id.pid)).ok();
        let args = read_file_bounded(&format!("/proc/{}/cmdline", id.pid), MAX_PROC_TEXT_BYTES)
            .map(|bytes| parse_cmdline(&bytes))
            .unwrap_or_default();

        match self.lookup(id.pid) {
            Ok(after) if after.id != id => return None,
            Err(ProbeError::Denied) => return None,
            _ => {}
        }

        if exe.is_none() && args.is_empty() {
            return None;
        }
        Some(CommandLine { exe, args })
    }
}

fn to_rustix_signal(signal: Signal) -> RustixSignal {
    match signal {
        Signal::Interrupt => RustixSignal::Int,
        Signal::Terminate => RustixSignal::Term,
        Signal::Continue => RustixSignal::Cont,
        Signal::Stop => RustixSignal::Stop,
        Signal::Kill => RustixSignal::Kill,
    }
}

fn map_errno_to_probe_error(err: Errno) -> ProbeError {
    match err {
        Errno::SRCH => ProbeError::Gone,
        Errno::PERM | Errno::ACCESS => ProbeError::Denied,
        other => ProbeError::Other(io::Error::from(other)),
    }
}

/// Linux `ProcessControl` backed by `pidfd_open`/`pidfd_send_signal` with fallback.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxProcessControl;

impl LinuxProcessControl {
    fn fallback_signal_process(id: ProcId, pid: Pid, sig: RustixSignal) -> Result<(), ProbeError> {
        let info = LinuxProcessTable.lookup(id.pid)?;
        if info.id != id {
            return Err(ProbeError::Gone);
        }
        kill_process(pid, sig).map_err(map_errno_to_probe_error)
    }
}

impl ProcessControl for LinuxProcessControl {
    fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
        if pgid <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to signal invalid process group",
            ));
        }
        let Some(pgrp) = Pid::from_raw(pgid) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid process group id",
            ));
        };
        kill_process_group(pgrp, to_rustix_signal(signal)).map_err(io::Error::from)
    }

    fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError> {
        if id.pid <= 1 || id.start.is_none() {
            return Err(ProbeError::Denied);
        }
        let Some(pid) = Pid::from_raw(id.pid) else {
            return Err(ProbeError::Denied);
        };
        let sig = to_rustix_signal(signal);

        // Open pidfd first (always O_CLOEXEC on Linux), then verify start time while
        // the pidfd pins the kernel `struct pid`, then send the signal via pidfd.
        match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(pidfd) => {
                let info = LinuxProcessTable.lookup(id.pid)?;
                if info.id != id {
                    return Err(ProbeError::Gone);
                }
                match pidfd_send_signal(&pidfd, sig) {
                    Ok(()) => Ok(()),
                    Err(Errno::NOSYS) => Self::fallback_signal_process(id, pid, sig),
                    Err(err) => Err(map_errno_to_probe_error(err)),
                }
            }
            Err(Errno::NOSYS) => Self::fallback_signal_process(id, pid, sig),
            Err(err) => Err(map_errno_to_probe_error(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    use super::*;

    #[test]
    fn parse_proc_stat_handles_spaces_and_parentheses_in_comm() {
        let line = b"4242 (my (weird) proc ) name) S 100 4242 4242 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654321 12345 67 18446744073709551615\n";
        let info = parse_proc_stat(line, 1000).unwrap();
        assert_eq!(info.id.pid, 4242);
        assert_eq!(info.id.start, Some(987654321));
        assert_eq!(info.ppid, 100);
        assert_eq!(info.pgid, 4242);
        assert_eq!(info.sid, 4242);
        assert_eq!(info.uid, 1000);
        assert_eq!(info.name.as_os_str(), OsStr::new("my (weird) proc ) name"));
        assert!(!info.zombie);
    }

    #[test]
    fn parse_proc_stat_marks_zombie_and_dead_states() {
        for state in ["Z", "X", "x"] {
            let line =
                format!("77 (defunct) {state} 10 77 77 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 12345\n");
            let info = parse_proc_stat(line.as_bytes(), 500).unwrap();
            assert!(info.zombie, "expected state {state} to be zombie");
        }
    }

    #[test]
    fn parse_environ_marker_distinguishes_value_absent_and_unreadable() {
        assert_eq!(
            parse_environ_marker(b"", RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Unreadable
        );
        assert_eq!(
            parse_environ_marker(b"\0\0", RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Unreadable
        );
        assert_eq!(
            parse_environ_marker(b"PATH=/usr/bin\0HOME=/tmp\0", RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Absent
        );
        assert_eq!(
            parse_environ_marker(
                b"PATH=/usr/bin\0RUNLEASH_RUN_ID=run-abc\0",
                RUN_ID_ENV_VAR.as_bytes()
            ),
            RunMarker::Value(OsString::from("run-abc"))
        );
        // Must not match prefix-extended variable names.
        assert_eq!(
            parse_environ_marker(b"RUNLEASH_RUN_ID_EXTRA=nope\0", RUN_ID_ENV_VAR.as_bytes()),
            RunMarker::Absent
        );
    }

    #[test]
    fn parse_cmdline_handles_empty_and_nul_separated_args() {
        assert!(parse_cmdline(b"").is_empty());
        assert!(parse_cmdline(b"\0").is_empty());
        let args = parse_cmdline(b"/bin/sleep\x0060\0");
        assert_eq!(args.len(), 2);
        assert_eq!(args[0].as_bytes(), b"/bin/sleep");
        assert_eq!(args[1].as_bytes(), b"60");
    }

    #[test]
    fn live_lookup_snapshot_command_and_identity_guards_for_self() {
        let table = LinuxProcessTable;
        let ctl = LinuxProcessControl;
        let pid = i32::try_from(std::process::id()).unwrap();

        let info = table.lookup(pid).expect("lookup current process");
        assert_eq!(info.id.pid, pid);
        assert!(info.id.start.is_some());
        assert!(!info.zombie);

        let snap = table.snapshot().expect("snapshot");
        assert!(snap.iter().any(|p| p.id == info.id));

        let cmd = table.command(info.id).expect("command line");
        assert!(!cmd.args.is_empty());

        // Wrong start time must not signal the process.
        let wrong_id = ProcId {
            pid,
            start: Some(info.id.start.unwrap().wrapping_add(1)),
        };
        assert!(matches!(
            ctl.signal_process(wrong_id, Signal::Kill),
            Err(ProbeError::Gone)
        ));

        // Missing start time and PID 1 must be denied.
        assert!(matches!(
            ctl.signal_process(ProcId { pid, start: None }, Signal::Kill),
            Err(ProbeError::Denied)
        ));
        assert!(matches!(
            ctl.signal_process(
                ProcId {
                    pid: 1,
                    start: Some(1)
                },
                Signal::Kill
            ),
            Err(ProbeError::Denied)
        ));
    }

    #[test]
    fn boot_id_reads_non_empty_string() {
        let id = boot_id().expect("read boot_id");
        assert!(!id.is_empty());
    }
}
