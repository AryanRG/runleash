//! Separate stdout and stderr output relays with log cap truncation, kill notification,
//! caller early-close handling, and bounded post-reap drain (sections 3.3.6, 3.3.7, 5.2).

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use runleash_core::config::{OnLogCap, OutputMode};
use runleash_sys::unix::spawn::{poll_readable, poll_writable, read_fd, set_nonblocking, write_fd};

/// Ring buffer tail size preserved when `on_log_cap = "truncate"` (section 3.3.7: 256 KiB).
pub const TRUNCATE_TAIL_BYTES: usize = 256 * 1024;

/// Maximum time the relays drain after reaping completes (section 5.2: 2 seconds).
pub const POST_REAP_DRAIN_LIMIT: Duration = Duration::from_secs(2);

/// Marker written between the capped prefix and the 256 KiB ring-buffer tail.
const TRUNCATION_MARKER: &[u8] =
    b"\n--- runleash: log output truncated at cap; final 256 KiB follow ---\n";

/// Read chunk size for pipe relays.
const RELAY_CHUNK_BYTES: usize = 16 * 1024;

/// Poll slice duration while watching for data or shutdown drain deadline.
const RELAY_POLL_MS: i32 = 50;

/// Summary of bytes relayed to the run output log.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct RelaySummary {
    pub bytes_written: u64,
    pub truncated: bool,
    pub log_cap_hit: bool,
}

/// Shared log sink enforcing `log_cap` in both `truncate` and `kill` modes.
#[derive(Debug)]
struct LogSink {
    file: Option<File>,
    cap_bytes: u64,
    on_log_cap: OnLogCap,
    file_bytes: u64,
    truncated: bool,
    cap_hit: bool,
    tail: VecDeque<u8>,
    notify_cap_hit: Option<mpsc::Sender<()>>,
    cap_notified: bool,
}

impl LogSink {
    fn new(
        file: Option<File>,
        cap_bytes: u64,
        on_log_cap: OnLogCap,
        notify_cap_hit: Option<mpsc::Sender<()>>,
    ) -> Self {
        Self {
            file,
            cap_bytes,
            on_log_cap,
            file_bytes: 0,
            truncated: false,
            cap_hit: false,
            tail: VecDeque::new(),
            notify_cap_hit,
            cap_notified: false,
        }
    }

    fn write_chunk(&mut self, data: &[u8], live_bytes: &AtomicU64, hit_flag: &AtomicBool) {
        if data.is_empty() || self.file.is_none() {
            return;
        }

        // If cap_bytes == 0, treat as unlimited (or immediate cap? In config parse log_cap >= 1
        // or 0; if 0, write nothing? No, treat 0 as capped immediately if Kill, or unlimited if
        // not positive. In practice config enforces positive log_cap, and 0 disables).
        if self.cap_bytes == 0 {
            if let Some(ref mut file) = self.file {
                if file.write_all(data).is_ok() {
                    self.file_bytes = self.file_bytes.saturating_add(data.len() as u64);
                    live_bytes.store(self.file_bytes, Ordering::Relaxed);
                }
            }
            return;
        }

        let remaining = self.cap_bytes.saturating_sub(self.file_bytes);
        if remaining > 0 {
            let take = usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(data.len());
            if let Some(ref mut file) = self.file {
                if file.write_all(&data[..take]).is_ok() {
                    self.file_bytes = self.file_bytes.saturating_add(take as u64);
                    live_bytes.store(self.file_bytes, Ordering::Relaxed);
                }
            }
            if take < data.len() {
                self.handle_overflow(&data[take..], hit_flag);
            } else if self.file_bytes >= self.cap_bytes && self.on_log_cap == OnLogCap::Kill {
                self.signal_kill_cap(hit_flag);
            }
        } else {
            self.handle_overflow(data, hit_flag);
        }
    }

    fn handle_overflow(&mut self, overflow: &[u8], hit_flag: &AtomicBool) {
        match self.on_log_cap {
            OnLogCap::Truncate => {
                self.truncated = true;
                self.push_tail(overflow);
            }
            OnLogCap::Kill => {
                self.signal_kill_cap(hit_flag);
            }
        }
    }

    fn signal_kill_cap(&mut self, hit_flag: &AtomicBool) {
        self.cap_hit = true;
        hit_flag.store(true, Ordering::Release);
        if !self.cap_notified {
            self.cap_notified = true;
            if let Some(ref tx) = self.notify_cap_hit {
                let _ = tx.send(());
            }
        }
    }

    fn push_tail(&mut self, data: &[u8]) {
        if data.len() >= TRUNCATE_TAIL_BYTES {
            self.tail.clear();
            let start = data.len() - TRUNCATE_TAIL_BYTES;
            self.tail.extend(&data[start..]);
            return;
        }
        let needed = self
            .tail
            .len()
            .saturating_add(data.len())
            .saturating_sub(TRUNCATE_TAIL_BYTES);
        for _ in 0..needed {
            self.tail.pop_front();
        }
        self.tail.extend(data);
    }

    fn finish(&mut self, live_bytes: &AtomicU64) -> RelaySummary {
        if let Some(ref mut file) = self.file {
            if self.truncated && !self.tail.is_empty() {
                if file.write_all(TRUNCATION_MARKER).is_ok() {
                    self.file_bytes = self
                        .file_bytes
                        .saturating_add(TRUNCATION_MARKER.len() as u64);
                }
                let (head, tail_slice) = self.tail.as_slices();
                if file.write_all(head).is_ok() {
                    self.file_bytes = self.file_bytes.saturating_add(head.len() as u64);
                }
                if file.write_all(tail_slice).is_ok() {
                    self.file_bytes = self.file_bytes.saturating_add(tail_slice.len() as u64);
                }
            }
            let _ = file.flush();
            live_bytes.store(self.file_bytes, Ordering::Relaxed);
        }
        // A thread still inside a slow caller write must not retain the cap notifier
        // (the supervisor joins its receiver) or append any more bytes after finish.
        self.notify_cap_hit = None;
        self.file = None;
        RelaySummary {
            bytes_written: self.file_bytes,
            truncated: self.truncated,
            log_cap_hit: self.cap_hit,
        }
    }
}

/// Shared relay state. Never hold the sink or a Rust stdio lock while forwarding.
#[derive(Debug)]
struct RelayState {
    sink: Mutex<LogSink>,
    live_log_bytes: AtomicU64,
    log_cap_hit: AtomicBool,
    truncated: AtomicBool,
    deadline: OnceLock<Instant>,
    forward_to_caller: bool,
}

/// Live handle to the running stdout and stderr relay threads.
#[derive(Debug)]
pub struct RelayHandle {
    state: Arc<RelayState>,
    threads: Vec<JoinHandle<()>>,
}

impl RelayHandle {
    #[must_use]
    pub fn log_bytes(&self) -> u64 {
        self.state.live_log_bytes.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn log_cap_hit(&self) -> bool {
        self.state.log_cap_hit.load(Ordering::Acquire)
    }

    pub(crate) fn truncated(&self) -> bool {
        self.state.truncated.load(Ordering::Relaxed)
    }

    /// Open the log and configure input pipes before forking. Start threads only after exec.
    pub(crate) fn prepare(
        stdout_read: &OwnedFd,
        stderr_read: &OwnedFd,
        cfg: RelayConfig<'_>,
    ) -> io::Result<Self> {
        set_nonblocking(stdout_read, true)?;
        set_nonblocking(stderr_read, true)?;
        let log_file = if matches!(cfg.output_mode, OutputMode::Log | OutputMode::Both) {
            #[cfg(feature = "test-hooks")]
            if std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("fail_log_create") {
                return Err(io::Error::other("injected log creation failure"));
            }
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(cfg.log_path)?;
            Some(file)
        } else {
            None
        };
        let sink = LogSink::new(
            log_file,
            cfg.log_cap_bytes,
            cfg.on_log_cap,
            cfg.notify_cap_hit,
        );
        let forward_to_caller = matches!(cfg.output_mode, OutputMode::Stream | OutputMode::Both);
        Ok(Self {
            state: Arc::new(RelayState {
                sink: Mutex::new(sink),
                live_log_bytes: AtomicU64::new(0),
                log_cap_hit: AtomicBool::new(false),
                truncated: AtomicBool::new(false),
                deadline: OnceLock::new(),
                forward_to_caller,
            }),
            threads: Vec::with_capacity(2),
        })
    }

    pub(crate) fn start(mut self, stdout: OwnedFd, stderr: OwnedFd) -> io::Result<Self> {
        self.spawn_relay("runleash-stdout", stdout, io::stdout())?;
        if let Err(err) = self.spawn_relay("runleash-stderr", stderr, io::stderr()) {
            self.drain_and_finish(Duration::ZERO);
            return Err(err);
        }
        Ok(self)
    }

    fn spawn_relay(
        &mut self,
        name: &str,
        pipe: OwnedFd,
        output: impl AsFd + Send + 'static,
    ) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        if name == "runleash-stderr"
            && std::env::var("RUNLEASH_TEST_FAULT").as_deref() == Ok("fail_stderr_relay")
        {
            return Err(io::Error::other("injected relay startup failure"));
        }
        let state = Arc::clone(&self.state);
        let handle = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || relay_loop(pipe, output.as_fd(), &state))?;
        self.threads.push(handle);
        Ok(())
    }

    /// Both input and output waits share the same post-reap deadline (section 5.2).
    pub fn drain_and_finish(self, max_drain: Duration) -> RelaySummary {
        let deadline = Instant::now() + max_drain;
        let _ = self.state.deadline.set(deadline);
        for handle in self.threads {
            join_until(handle, deadline);
        }
        let mut sink = self
            .state
            .sink
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        sink.finish(&self.state.live_log_bytes)
    }
}

// Readiness can race with other writers, and some devices ignore nonblocking mode.
// Never join an unfinished thread past the deadline, even if a syscall is still pending.
fn join_until(handle: JoinHandle<()>, deadline: Instant) {
    while !handle.is_finished() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        thread::sleep(remaining.min(Duration::from_millis(2)));
    }
    let _ = handle.join();
}

/// A blocked stderr must not hold the slot even when receipt storage also fails.
pub(crate) fn write_stderr_line(mut line: String) {
    line.push('\n');
    let deadline = Instant::now() + Duration::from_millis(250);
    let writer = thread::Builder::new()
        .name("runleash-diagnostic".to_owned())
        .spawn(move || {
            let stop = OnceLock::new();
            let _ = stop.set(deadline);
            let _ = forward(io::stderr().as_fd(), line.as_bytes(), &stop);
        });
    if let Ok(handle) = writer {
        join_until(handle, deadline);
    }
}

/// Configuration for starting stdout and stderr relays.
#[derive(Debug)]
pub struct RelayConfig<'a> {
    pub log_path: &'a Path,
    pub output_mode: OutputMode,
    pub log_cap_bytes: u64,
    pub on_log_cap: OnLogCap,
    pub notify_cap_hit: Option<mpsc::Sender<()>>,
}

/// Starts separate stdout and stderr relay threads for a running workload
/// (sections 3.3.6, 3.3.7, and 5.2).
pub fn start_relays(
    stdout_read: OwnedFd,
    stderr_read: OwnedFd,
    cfg: RelayConfig<'_>,
) -> io::Result<RelayHandle> {
    RelayHandle::prepare(&stdout_read, &stderr_read, cfg)?.start(stdout_read, stderr_read)
}

fn poll_slice(deadline: &OnceLock<Instant>) -> Option<i32> {
    let Some(end) = deadline.get() else {
        return Some(RELAY_POLL_MS);
    };
    let remaining = end.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    Some(
        i32::try_from(remaining.as_millis())
            .unwrap_or(RELAY_POLL_MS)
            .clamp(1, RELAY_POLL_MS),
    )
}

fn forward(
    output: BorrowedFd<'_>,
    mut data: &[u8],
    deadline: &OnceLock<Instant>,
) -> io::Result<()> {
    // O_NONBLOCK on inherited stdio (even a dup) would also change the caller's
    // open file description. Poll in short slices and write at most POSIX PIPE_BUF.
    while !data.is_empty() {
        let Some(ms) = poll_slice(deadline) else {
            return Err(io::ErrorKind::TimedOut.into());
        };
        let status = poll_writable(output, ms)?;
        if status.hup {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // Some descriptors cannot be polled. Let the write distinguish EPIPE
        // from other errors in that case.
        if !status.ready && !status.err {
            continue;
        }
        match write_fd(output, &data[..data.len().min(512)]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn relay_loop(pipe: OwnedFd, output: BorrowedFd<'_>, state: &RelayState) {
    let mut buf = [0u8; RELAY_CHUNK_BYTES];
    while let Some(ms) = poll_slice(&state.deadline) {
        let Ok(status) = poll_readable(pipe.as_fd(), ms) else {
            break;
        };
        if !status.ready && !status.hup && !status.err {
            continue;
        }
        match read_fd(pipe.as_fd(), &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                if let Ok(mut sink) = state.sink.lock() {
                    sink.write_chunk(chunk, &state.live_log_bytes, &state.log_cap_hit);
                    state.truncated.store(sink.truncated, Ordering::Relaxed);
                }
                if state.forward_to_caller {
                    if let Err(err) = forward(output, chunk, &state.deadline) {
                        // On early close, let the matching workload pipe deliver SIGPIPE.
                        if matches!(
                            err.kind(),
                            io::ErrorKind::BrokenPipe | io::ErrorKind::TimedOut
                        ) {
                            break;
                        }
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock && !status.hup && !status.err => {}
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use runleash_sys::unix::spawn::{cloexec_pipe, write_fd};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn truncate_mode_caps_file_and_appends_256kib_tail() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("output.log");
        let (out_r, out_w) = cloexec_pipe().unwrap();
        let (err_r, err_w) = cloexec_pipe().unwrap();

        let cap = 64 * 1024u64;
        let handle = start_relays(
            out_r,
            err_r,
            RelayConfig {
                log_path: &log_path,
                output_mode: OutputMode::Log,
                log_cap_bytes: cap,
                on_log_cap: OnLogCap::Truncate,
                notify_cap_hit: None,
            },
        )
        .unwrap();

        // Write 512 KiB of identifiable bytes followed by a unique final marker.
        let writer = thread::spawn(move || {
            let chunk = vec![b'A'; 16 * 1024];
            for _ in 0..32 {
                let _ = write_fd(out_w.as_fd(), &chunk);
            }
            let _ = write_fd(out_w.as_fd(), b"TAIL-SENTINEL-END\n");
            drop(out_w);
            drop(err_w);
        });
        writer.join().unwrap();

        let summary = handle.drain_and_finish(Duration::from_secs(2));
        assert!(summary.truncated);
        assert!(!summary.log_cap_hit);

        let contents = fs::read(&log_path).unwrap();
        let max_expected =
            usize::try_from(cap).unwrap() + TRUNCATION_MARKER.len() + TRUNCATE_TAIL_BYTES;
        assert!(
            contents.len() <= max_expected,
            "log size {} exceeded cap+marker+tail {}",
            contents.len(),
            max_expected
        );
        assert!(contents.ends_with(b"TAIL-SENTINEL-END\n"));
        assert_eq!(summary.bytes_written, contents.len() as u64);
    }

    #[test]
    fn kill_mode_notifies_immediately_and_bounds_file_at_cap() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("output.log");
        let (out_r, out_w) = cloexec_pipe().unwrap();
        let (err_r, err_w) = cloexec_pipe().unwrap();
        let (tx, rx) = mpsc::channel();

        let cap = 8 * 1024u64;
        let handle = start_relays(
            out_r,
            err_r,
            RelayConfig {
                log_path: &log_path,
                output_mode: OutputMode::Log,
                log_cap_bytes: cap,
                on_log_cap: OnLogCap::Kill,
                notify_cap_hit: Some(tx),
            },
        )
        .unwrap();

        let writer = thread::spawn(move || {
            let chunk = vec![b'Z'; 4 * 1024];
            for _ in 0..10 {
                let _ = write_fd(out_w.as_fd(), &chunk);
            }
            drop(out_w);
            drop(err_w);
        });

        rx.recv_timeout(Duration::from_secs(2))
            .expect("kill mode should notify cap hit");
        writer.join().unwrap();

        let summary = handle.drain_and_finish(Duration::from_secs(2));
        assert!(summary.log_cap_hit);
        assert!(!summary.truncated);
        let contents = fs::read(&log_path).unwrap();
        assert_eq!(contents.len() as u64, cap);
    }

    #[test]
    fn post_reap_drain_completes_within_deadline_even_if_write_end_stays_open() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("output.log");
        let (out_r, _held_out_w) = cloexec_pipe().unwrap();
        let (err_r, _held_err_w) = cloexec_pipe().unwrap();

        let handle = start_relays(
            out_r,
            err_r,
            RelayConfig {
                log_path: &log_path,
                output_mode: OutputMode::Log,
                log_cap_bytes: 64 * 1024,
                on_log_cap: OnLogCap::Truncate,
                notify_cap_hit: None,
            },
        )
        .unwrap();

        let start = Instant::now();
        let _summary = handle.drain_and_finish(Duration::from_millis(150));
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "relay drain blocked despite bounded deadline"
        );
    }

    #[test]
    fn post_reap_drain_completes_within_deadline_even_while_surviving_child_floods_pipe() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("output.log");
        let (out_r, out_w) = cloexec_pipe().unwrap();
        let (err_r, _held_err_w) = cloexec_pipe().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_writer = Arc::clone(&stop);

        let handle = start_relays(
            out_r,
            err_r,
            RelayConfig {
                log_path: &log_path,
                output_mode: OutputMode::Log,
                log_cap_bytes: 64 * 1024,
                on_log_cap: OnLogCap::Truncate,
                notify_cap_hit: None,
            },
        )
        .unwrap();

        // Continuously flood stdout so the relay stays in its inner read_fd loop.
        let flooder = thread::spawn(move || {
            let chunk = [b'F'; 4096];
            while !stop_writer.load(Ordering::Relaxed) {
                if write_fd(out_w.as_fd(), &chunk).is_err() {
                    break;
                }
            }
        });

        thread::sleep(Duration::from_millis(40));
        let start = Instant::now();
        let _summary = handle.drain_and_finish(Duration::from_millis(150));
        let elapsed = start.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = flooder.join();

        assert!(
            elapsed < Duration::from_secs(1),
            "relay drain blocked past deadline under continuous flood: {elapsed:?}"
        );
    }
}
