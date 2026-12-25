//! Separate stdout and stderr output relays with log cap truncation, kill notification,
//! caller early-close handling, and bounded post-reap drain (sections 3.3.6, 3.3.7, 5.2).

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use runleash_core::config::{OnLogCap, OutputMode};
use runleash_sys::unix::spawn::{poll_readable, read_fd, set_nonblocking};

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
        RelaySummary {
            bytes_written: self.file_bytes,
            truncated: self.truncated,
            log_cap_hit: self.cap_hit,
        }
    }
}

/// Which caller stream a relay forwards bytes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CallerStream {
    Stdout,
    Stderr,
}

/// Live handle to the running stdout and stderr relay threads.
#[derive(Debug)]
pub struct RelayHandle {
    sink: Arc<Mutex<LogSink>>,
    live_log_bytes: Arc<AtomicU64>,
    log_cap_hit: Arc<AtomicBool>,
    drain_active: Arc<AtomicBool>,
    drain_deadline: Arc<Mutex<Option<Instant>>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl RelayHandle {
    /// Returns the live byte count written to `output.log` so far.
    #[must_use]
    pub fn log_bytes(&self) -> u64 {
        self.live_log_bytes.load(Ordering::Relaxed)
    }

    /// Returns `true` if `on_log_cap = "kill"` reached `log_cap_bytes`.
    #[must_use]
    pub fn log_cap_hit(&self) -> bool {
        self.log_cap_hit.load(Ordering::Acquire)
    }

    /// Transitions both relays to post-reap drain mode with a bounded deadline (up to 2 s,
    /// section 5.2), joins both threads, flushes any truncation tail, and returns the
    /// final [`RelaySummary`].
    pub fn drain_and_finish(mut self, max_drain: Duration) -> RelaySummary {
        let deadline = Instant::now() + max_drain;
        if let Ok(mut guard) = self.drain_deadline.lock() {
            *guard = Some(deadline);
        }
        self.drain_active.store(true, Ordering::Release);
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
        match self.sink.lock() {
            Ok(mut sink) => sink.finish(&self.live_log_bytes),
            Err(poisoned) => poisoned.into_inner().finish(&self.live_log_bytes),
        }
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
    set_nonblocking(&stdout_read, true)?;
    set_nonblocking(&stderr_read, true)?;

    let write_to_log = matches!(cfg.output_mode, OutputMode::Log | OutputMode::Both);
    let forward_to_caller = matches!(cfg.output_mode, OutputMode::Stream | OutputMode::Both);

    let log_file = if write_to_log {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(cfg.log_path)?;
        Some(file)
    } else {
        None
    };

    let sink = Arc::new(Mutex::new(LogSink::new(
        log_file,
        cfg.log_cap_bytes,
        cfg.on_log_cap,
        cfg.notify_cap_hit,
    )));
    let live_log_bytes = Arc::new(AtomicU64::new(0));
    let log_cap_hit = Arc::new(AtomicBool::new(false));
    let drain_active = Arc::new(AtomicBool::new(false));
    let drain_deadline: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));

    let stdout_thread = {
        let sink = Arc::clone(&sink);
        let live_bytes = Arc::clone(&live_log_bytes);
        let hit_flag = Arc::clone(&log_cap_hit);
        let drain_flag = Arc::clone(&drain_active);
        let deadline = Arc::clone(&drain_deadline);
        thread::Builder::new()
            .name("runleash-stdout".to_owned())
            .spawn(move || {
                relay_loop(
                    stdout_read,
                    CallerStream::Stdout,
                    forward_to_caller,
                    sink,
                    live_bytes,
                    hit_flag,
                    drain_flag,
                    deadline,
                );
            })?
    };

    let stderr_thread = {
        let sink = Arc::clone(&sink);
        let live_bytes = Arc::clone(&live_log_bytes);
        let hit_flag = Arc::clone(&log_cap_hit);
        let drain_flag = Arc::clone(&drain_active);
        let deadline = Arc::clone(&drain_deadline);
        thread::Builder::new()
            .name("runleash-stderr".to_owned())
            .spawn(move || {
                relay_loop(
                    stderr_read,
                    CallerStream::Stderr,
                    forward_to_caller,
                    sink,
                    live_bytes,
                    hit_flag,
                    drain_flag,
                    deadline,
                );
            })?
    };

    Ok(RelayHandle {
        sink,
        live_log_bytes,
        log_cap_hit,
        drain_active,
        drain_deadline,
        stdout_thread: Some(stdout_thread),
        stderr_thread: Some(stderr_thread),
    })
}

#[allow(clippy::too_many_arguments)]
fn relay_loop(
    pipe_read: OwnedFd,
    stream: CallerStream,
    forward_to_caller: bool,
    sink: Arc<Mutex<LogSink>>,
    live_bytes: Arc<AtomicU64>,
    hit_flag: Arc<AtomicBool>,
    drain_active: Arc<AtomicBool>,
    drain_deadline: Arc<Mutex<Option<Instant>>>,
) {
    let mut buf = [0u8; RELAY_CHUNK_BYTES];
    let mut deadline_opt: Option<Instant> = None;

    loop {
        if deadline_opt.is_none() && drain_active.load(Ordering::Acquire) {
            deadline_opt = drain_deadline.lock().ok().and_then(|g| *g);
        }
        let poll_ms = match deadline_opt {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    break;
                }
                let rem_ms = dl.saturating_duration_since(now).as_millis();
                i32::try_from(rem_ms)
                    .unwrap_or(RELAY_POLL_MS)
                    .clamp(1, RELAY_POLL_MS)
            }
            None => RELAY_POLL_MS,
        };

        let status = match poll_readable(pipe_read.as_fd(), poll_ms) {
            Ok(s) => s,
            Err(_) => break,
        };

        if !status.ready && !status.hup && !status.err {
            continue;
        }

        loop {
            // Section 5.2: enforce the 2 s drain bound even if a surviving child
            // (`REAP_INCOMPLETE`) continuously floods the pipe without hitting WouldBlock.
            if deadline_opt.is_none() && drain_active.load(Ordering::Acquire) {
                deadline_opt = drain_deadline.lock().ok().and_then(|g| *g);
            }
            if deadline_opt.is_some_and(|dl| Instant::now() >= dl) {
                return;
            }

            match read_fd(pipe_read.as_fd(), &mut buf) {
                Ok(0) => {
                    // Clean EOF on workload pipe.
                    return;
                }
                Ok(n) => {
                    let chunk = &buf[..n];
                    if let Ok(mut guard) = sink.lock() {
                        guard.write_chunk(chunk, &live_bytes, &hit_flag);
                    }
                    if forward_to_caller {
                        let write_res = match stream {
                            CallerStream::Stdout => {
                                let mut out = io::stdout().lock();
                                out.write_all(chunk).and_then(|()| out.flush())
                            }
                            CallerStream::Stderr => {
                                let mut err = io::stderr().lock();
                                err.write_all(chunk).and_then(|()| err.flush())
                            }
                        };
                        if let Err(err) = write_res {
                            if err.kind() == io::ErrorKind::BrokenPipe {
                                // Section 3.3.6: caller closed stdout/stderr early; close the
                                // matching workload pipe immediately so the workload sees
                                // SIGPIPE/EPIPE and does not hang.
                                drop(pipe_read);
                                return;
                            }
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    if status.hup || status.err {
                        return;
                    }
                    break;
                }
                Err(_) => return,
            }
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
