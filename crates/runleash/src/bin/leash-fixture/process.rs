//! Process workload fixtures (memory allocation, ramping, multi-child memory spread,
//! read-only mmap, zombie spawning, signal ignoring, lingering children, delayed setsid,
//! Unix socket bind in TMPDIR, read-only TMPDIR subdirs, log flooding, and fork bursts).

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use runleash_sys::unix::signals::{SUPERVISOR_CANCEL_SIGNALS, ignore_signal};
use runleash_sys::unix::spawn::{ReadOnlyFileMap, setsid};

/// Maximum memory any test fixture may allocate (section 7.3: at most 512 MiB).
const MAX_ALLOC_MIB: usize = 512;

/// Default safety deadline so a leaked test fixture cannot hang CI forever.
const DEFAULT_WATCHDOG_MS: u64 = 30_000;

struct FixtureChild {
    child: Child,
    reap_on_drop: bool,
}

impl FixtureChild {
    fn new(child: Child, reap_on_drop: bool) -> Self {
        Self {
            child,
            reap_on_drop,
        }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for FixtureChild {
    fn drop(&mut self) {
        if self.reap_on_drop {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// Allocates and touches `alloc_mib` MiB of incompressible pages using a deterministic
/// xorshift64* stream so neither Linux nor macOS can collapse pages via zero-page sharing
/// or memory compression.
fn allocate_incompressible_mib(alloc_mib: usize) -> io::Result<Vec<u8>> {
    if alloc_mib > MAX_ALLOC_MIB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("alloc_mib {alloc_mib} exceeds test limit of {MAX_ALLOC_MIB} MiB"),
        ));
    }
    if alloc_mib == 0 {
        return Ok(Vec::new());
    }

    let total_bytes = alloc_mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "allocation size overflow"))?;
    let mut buf = vec![0u8; total_bytes];
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ u64::from(std::process::id());
    for chunk in buf.chunks_exact_mut(8) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        chunk.copy_from_slice(&word.to_ne_bytes());
    }
    // Prevent the optimizer from eliding writes to the buffer.
    std::hint::black_box(buf.as_slice());
    Ok(buf)
}

fn spawn_unreaped_zombie() -> io::Result<FixtureChild> {
    let exe = env::current_exe()?;
    let child = Command::new(exe)
        .args(["exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(FixtureChild::new(child, true))
}

fn spawn_descendant(depth: usize) -> io::Result<(FixtureChild, Vec<String>)> {
    let exe = env::current_exe()?;
    let child_setsid = env::var_os("LEASH_FIXTURE_CHILD_SETSID").is_some();
    let orphan_child = env::var_os("LEASH_FIXTURE_ORPHAN_CHILD").is_some();

    let mut cmd = Command::new(exe);
    cmd.args(["process", "--alloc-mib", "0"])
        .env("LEASH_FIXTURE_SPAWN_DEPTH", (depth - 1).to_string())
        .env_remove("LEASH_FIXTURE_DETACH_SHELL_CMD")
        .env_remove("LEASH_FIXTURE_MMAP_FILE")
        .env_remove("LEASH_FIXTURE_ZOMBIE")
        .env_remove("LEASH_FIXTURE_SPIKE_DROP")
        .env_remove("LEASH_FIXTURE_CHILD_SETSID")
        .env_remove("LEASH_FIXTURE_ORPHAN_CHILD")
        .env_remove("LEASH_FIXTURE_HOLD_UNTIL_KILLED")
        .env_remove("LEASH_FIXTURE_IGNORE_INT_TERM")
        .env_remove("LEASH_FIXTURE_EXIT_AFTER_MS")
        .env_remove("LEASH_FIXTURE_RAMP_PLAN")
        .env_remove("LEASH_FIXTURE_CHILDREN")
        .env_remove("LEASH_FIXTURE_CHILD_ALLOC_MIB")
        .env_remove("LEASH_FIXTURE_LINGER_MS")
        .env_remove("LEASH_FIXTURE_DELAY_CHILD_SETSID_MS")
        .env_remove("LEASH_FIXTURE_BIND_SOCKET_NAME")
        .env_remove("LEASH_FIXTURE_CREATE_RO_SUBDIRS")
        .env_remove("LEASH_FIXTURE_FLOOD_BYTES")
        .env_remove("LEASH_FIXTURE_FORK_BURST")
        .env_remove("LEASH_FIXTURE_HOLD_PID_FILE")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());

    if child_setsid {
        cmd.env("LEASH_FIXTURE_SETSID", "1");
    } else {
        cmd.env_remove("LEASH_FIXTURE_SETSID");
    }

    if orphan_child {
        cmd.stdin(Stdio::null())
            .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1");
    } else {
        cmd.stdin(Stdio::piped());
    }

    let mut child = FixtureChild::new(cmd.spawn()?, !orphan_child);
    let stdout = child
        .child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing piped stdout on descendant fixture"))?;

    let mut reader = BufReader::new(stdout);
    let mut forwarded = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "descendant fixture closed stdout before READY",
            ));
        }
        let trimmed = line.trim();
        if trimmed == "READY" {
            break;
        }
        if trimmed.starts_with("DESCENDANT ") {
            forwarded.push(trimmed.to_owned());
        }
    }

    Ok((child, forwarded))
}

fn spawn_parallel_alloc_children(
    count: usize,
    child_alloc_mib: usize,
) -> io::Result<Vec<FixtureChild>> {
    let exe = env::current_exe()?;
    let mut children = Vec::with_capacity(count);
    for _ in 0..count {
        let mut cmd = Command::new(&exe);
        cmd.args(["process", "--alloc-mib", &child_alloc_mib.to_string()])
            .env("LEASH_FIXTURE_HOLD_UNTIL_KILLED", "1")
            .env_remove("LEASH_FIXTURE_CHILDREN")
            .env_remove("LEASH_FIXTURE_CHILD_ALLOC_MIB")
            .env_remove("LEASH_FIXTURE_EXIT_AFTER_MS")
            .env_remove("LEASH_FIXTURE_HOLD_PID_FILE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut child = FixtureChild::new(cmd.spawn()?, true);
        if let Some(stdout) = child.child.stdout.take() {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
        }
        children.push(child);
    }
    Ok(children)
}

/// Entry point for `leash-fixture process [--alloc-mib N]`.
///
/// Supported environment controls:
/// - `LEASH_FIXTURE_TIMEOUT_MS`: watchdog lifetime in milliseconds (default 30,000).
/// - `LEASH_FIXTURE_SETSID=1`: call `setsid()` before spawning children and print `SID <sid>`.
/// - `LEASH_FIXTURE_DELAY_SETSID_MS=<ms>`: sleep `<ms>` ms then call `setsid()` and hold.
/// - `LEASH_FIXTURE_IGNORE_INT_TERM=1`: ignore `SIGINT` and `SIGTERM` (requires `SIGKILL`).
/// - `LEASH_FIXTURE_SPIKE_DROP=1`: drop `alloc_mib` allocation after touching it.
/// - `LEASH_FIXTURE_RAMP_PLAN=<mib1:ms1,mib2:ms2,...>`: ramp incompressible allocations.
/// - `LEASH_FIXTURE_CHILDREN=<N>` + `LEASH_FIXTURE_CHILD_ALLOC_MIB=<M>`: spawn N child allocators.
/// - `LEASH_FIXTURE_LINGER_MS=<ms>`: spawn a background child sleeping `<ms>` and exit 0 at once.
/// - `LEASH_FIXTURE_DELAY_CHILD_SETSID_MS=<ms>`: spawn a child that calls `setsid()` after `<ms>`.
/// - `LEASH_FIXTURE_CHILD_PID_FILE=<path>`: write lingering/delayed child's PID to `<path>`.
/// - `LEASH_FIXTURE_HOLD_PID_FILE=<path>`: write this process's PID to `<path>`.
/// - `LEASH_FIXTURE_BIND_SOCKET_NAME=<name>`: bind a Unix domain socket at `$TMPDIR/<name>`.
/// - `LEASH_FIXTURE_CREATE_RO_SUBDIRS=1`: create `0555` and `0000` subdirs inside `$TMPDIR`.
/// - `LEASH_FIXTURE_FLOOD_BYTES=<N>`: flood `<N>` bytes to stdout (then exit 0).
/// - `LEASH_FIXTURE_FORK_BURST=<N>`: fork `<N>` short-lived children rapidly.
/// - `LEASH_FIXTURE_EXIT_AFTER_MS=<ms>`: hold allocations for `<ms>` ms and exit 0.
/// - `LEASH_FIXTURE_MMAP_FILE=<path>`: map a read-only file, fault every page, print `MMAP_SUM <n>`.
/// - `LEASH_FIXTURE_ZOMBIE=1`: spawn an unreaped child and print `ZOMBIE <pid>`.
/// - `LEASH_FIXTURE_DETACH_SHELL_CMD=<cmd>`: run `/bin/sh -c <cmd>` inheriting stdout/stderr and wait.
/// - `LEASH_FIXTURE_SPAWN_DEPTH=<N>`: spawn a chain of `N` descendant `leash-fixture` processes.
/// - `LEASH_FIXTURE_CHILD_SETSID=1`: have the direct spawned descendant call `setsid()`.
/// - `LEASH_FIXTURE_ORPHAN_CHILD=1`: keep the direct descendant alive after this process exits.
/// - `LEASH_FIXTURE_HOLD_UNTIL_KILLED=1`: sleep until signalled or watchdog fires instead of reading stdin.
pub fn run_process_fixture(alloc_mib: usize) -> io::Result<()> {
    let watchdog_ms = env::var("LEASH_FIXTURE_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_WATCHDOG_MS);

    let _watchdog = thread::spawn(move || {
        thread::sleep(Duration::from_millis(watchdog_ms));
        std::process::exit(0);
    });

    if env::var_os("LEASH_FIXTURE_IGNORE_INT_TERM").is_some() {
        // Ignore SIGINT and SIGTERM so only SIGKILL stops this fixture.
        ignore_signal(SUPERVISOR_CANCEL_SIGNALS[0])?; // SIGINT
        ignore_signal(SUPERVISOR_CANCEL_SIGNALS[1])?; // SIGTERM
    }

    if let Some(pid_path) = env::var_os("LEASH_FIXTURE_HOLD_PID_FILE") {
        fs::write(&pid_path, format!("{}\n", std::process::id()))?;
    }

    if env::var_os("LEASH_FIXTURE_SETSID").is_some() {
        let sid = setsid()?;
        writeln!(io::stdout(), "SID {sid}")?;
        io::stdout().flush()?;
    }

    if let Ok(delay_ms) = env::var("LEASH_FIXTURE_DELAY_SETSID_MS")
        .unwrap_or_default()
        .parse::<u64>()
    {
        thread::sleep(Duration::from_millis(delay_ms));
        let _ = setsid();
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    if let Some(sock_name) = env::var_os("LEASH_FIXTURE_BIND_SOCKET_NAME") {
        let tmp_dir = env::var_os("TMPDIR")
            .ok_or_else(|| io::Error::other("TMPDIR not set for socket bind test"))?;
        let sock_path = PathBuf::from(tmp_dir).join(sock_name);
        let listener = UnixListener::bind(&sock_path)?;
        writeln!(io::stdout(), "SOCKET_OK {}", sock_path.display())?;
        io::stdout().flush()?;
        drop(listener);
        return Ok(());
    }

    if env::var_os("LEASH_FIXTURE_CREATE_RO_SUBDIRS").is_some() {
        let tmp_dir = PathBuf::from(
            env::var_os("TMPDIR")
                .ok_or_else(|| io::Error::other("TMPDIR not set for ro subdirs test"))?,
        );
        let ro_dir = tmp_dir.join("mode-0555");
        let no_dir = tmp_dir.join("mode-0000");
        fs::create_dir(&ro_dir)?;
        fs::write(ro_dir.join("nested.txt"), b"immutable\n")?;
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555))?;
        fs::create_dir(&no_dir)?;
        fs::write(no_dir.join("secret.txt"), b"hidden\n")?;
        fs::set_permissions(&no_dir, fs::Permissions::from_mode(0o000))?;
        writeln!(io::stdout(), "RO_SUBDIRS_CREATED {}", tmp_dir.display())?;
        io::stdout().flush()?;
        return Ok(());
    }

    if let Ok(flood_bytes) = env::var("LEASH_FIXTURE_FLOOD_BYTES")
        .unwrap_or_default()
        .parse::<usize>()
    {
        let mut out = io::stdout().lock();
        let line = vec![b'X'; 4095];
        let mut written = 0usize;
        while written < flood_bytes {
            let take = (flood_bytes - written).min(line.len());
            out.write_all(&line[..take])?;
            out.write_all(b"\n")?;
            written = written.saturating_add(take + 1);
        }
        out.write_all(b"FLOOD-DONE-MARKER\n")?;
        out.flush()?;
        return Ok(());
    }

    if let Ok(linger_ms) = env::var("LEASH_FIXTURE_LINGER_MS")
        .unwrap_or_default()
        .parse::<u64>()
    {
        let exe = env::current_exe()?;
        let child = Command::new(exe)
            .args(["sleep", "--ms", &linger_ms.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(pid_path) = env::var_os("LEASH_FIXTURE_CHILD_PID_FILE") {
            fs::write(pid_path, format!("{}\n", child.id()))?;
        }
        // Intentionally do NOT wait on `child`: leader exits 0 immediately while child lingers.
        return Ok(());
    }

    if let Ok(delay_ms) = env::var("LEASH_FIXTURE_DELAY_CHILD_SETSID_MS")
        .unwrap_or_default()
        .parse::<u64>()
    {
        let exe = env::current_exe()?;
        let child = Command::new(exe)
            .args(["process", "--alloc-mib", "0"])
            .env("LEASH_FIXTURE_DELAY_SETSID_MS", delay_ms.to_string())
            .env_remove("LEASH_FIXTURE_DELAY_CHILD_SETSID_MS")
            .env_remove("LEASH_FIXTURE_HOLD_UNTIL_KILLED")
            .env_remove("LEASH_FIXTURE_HOLD_PID_FILE")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Some(pid_path) = env::var_os("LEASH_FIXTURE_CHILD_PID_FILE") {
            fs::write(pid_path, format!("{}\n", child.id()))?;
        }
        writeln!(io::stdout(), "READY")?;
        io::stdout().flush()?;
        loop {
            thread::sleep(Duration::from_secs(1));
        }
    }

    if let Ok(burst_count) = env::var("LEASH_FIXTURE_FORK_BURST")
        .unwrap_or_default()
        .parse::<usize>()
    {
        let exe = env::current_exe()?;
        let mut live: Vec<Child> = Vec::new();
        for _ in 0..burst_count {
            if let Ok(child) = Command::new(&exe)
                .args(["sleep", "--ms", "150"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                live.push(child);
            }
            if live.len() >= 16 {
                for mut c in live.drain(..8) {
                    let _ = c.wait();
                }
            }
        }
        for mut c in live {
            let _ = c.wait();
        }
        return Ok(());
    }

    let mut held_memory = allocate_incompressible_mib(alloc_mib)?;
    let mut ramp_blocks: Vec<Vec<u8>> = Vec::new();

    if let Ok(plan) = env::var("LEASH_FIXTURE_RAMP_PLAN") {
        let mut total_mib = alloc_mib;
        for step in plan.split(',').filter(|s| !s.trim().is_empty()) {
            let Some((mib_s, ms_s)) = step.split_once(':') else {
                continue;
            };
            let add_mib: usize = mib_s.trim().parse().unwrap_or(0);
            let sleep_ms: u64 = ms_s.trim().parse().unwrap_or(0);
            if total_mib + add_mib <= MAX_ALLOC_MIB && add_mib > 0 {
                ramp_blocks.push(allocate_incompressible_mib(add_mib)?);
                total_mib += add_mib;
            }
            if sleep_ms > 0 {
                thread::sleep(Duration::from_millis(sleep_ms));
            }
        }
    }

    if env::var_os("LEASH_FIXTURE_SPIKE_DROP").is_some() {
        std::hint::black_box(held_memory.as_slice());
        held_memory.clear();
        held_memory.shrink_to_fit();
    }

    let parallel_children = if let Ok(count) = env::var("LEASH_FIXTURE_CHILDREN")
        .unwrap_or_default()
        .parse::<usize>()
    {
        let per_child = env::var("LEASH_FIXTURE_CHILD_ALLOC_MIB")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        spawn_parallel_alloc_children(count, per_child)?
    } else {
        Vec::new()
    };

    let held_mmap = if let Some(path) = env::var_os("LEASH_FIXTURE_MMAP_FILE") {
        let map = ReadOnlyFileMap::open(Path::new(&path))?;
        let sum = map.touch_pages();
        std::hint::black_box(sum);
        writeln!(io::stdout(), "MMAP_SUM {sum}")?;
        Some(map)
    } else {
        None
    };

    let mut zombie_child = if env::var_os("LEASH_FIXTURE_ZOMBIE").is_some() {
        let child = spawn_unreaped_zombie()?;
        writeln!(io::stdout(), "ZOMBIE {}", child.id())?;
        Some(child)
    } else {
        None
    };

    if let Some(shell_cmd) = env::var_os("LEASH_FIXTURE_DETACH_SHELL_CMD") {
        io::stdout().flush()?;
        let status = Command::new("/bin/sh")
            .arg("-c")
            .arg(shell_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::other(format!(
                "detached /bin/sh exited with {status}"
            )));
        }
    }

    let spawn_depth = env::var("LEASH_FIXTURE_SPAWN_DEPTH")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let descendant = if spawn_depth > 0 {
        let (child, forwarded) = spawn_descendant(spawn_depth)?;
        writeln!(io::stdout(), "DESCENDANT {}", child.id())?;
        for line in forwarded {
            writeln!(io::stdout(), "{line}")?;
        }
        Some(child)
    } else {
        None
    };

    writeln!(io::stdout(), "READY")?;
    io::stdout().flush()?;

    if let Ok(exit_ms) = env::var("LEASH_FIXTURE_EXIT_AFTER_MS")
        .unwrap_or_default()
        .parse::<u64>()
    {
        let start = Instant::now();
        let target = Duration::from_millis(exit_ms);
        while start.elapsed() < target {
            thread::sleep(Duration::from_millis(25));
        }
        std::hint::black_box(&held_memory);
        std::hint::black_box(&ramp_blocks);
        std::hint::black_box(&parallel_children);
        std::hint::black_box(&held_mmap);
        drop(descendant);
        return Ok(());
    }

    if env::var_os("LEASH_FIXTURE_HOLD_UNTIL_KILLED").is_some() {
        loop {
            std::hint::black_box(&held_memory);
            std::hint::black_box(&ramp_blocks);
            thread::sleep(Duration::from_secs(1));
        }
    }

    // Hold until caller closes stdin (or signals us / watchdog fires).
    let mut drain = [0u8; 64];
    let mut stdin = io::stdin();
    loop {
        match stdin.read(&mut drain) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }

    // Keep allocation and read-only mapping alive across the entire wait.
    std::hint::black_box(&held_memory);
    std::hint::black_box(&ramp_blocks);
    std::hint::black_box(&parallel_children);
    std::hint::black_box(&held_mmap);
    drop(descendant);
    if let Some(ref mut child) = zombie_child {
        child.reap_on_drop = false;
        let _ = child.child.wait();
    }
    Ok(())
}
