//! Process workload fixtures (memory allocation, read-only mmap, zombie spawning,
//! session creation, descendant chains, and holding until EOF).

use std::env;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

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

/// Entry point for `leash-fixture process [--alloc-mib N]`.
///
/// Supported environment controls:
/// - `LEASH_FIXTURE_TIMEOUT_MS`: watchdog lifetime in milliseconds (default 30,000).
/// - `LEASH_FIXTURE_SETSID=1`: call `setsid()` before spawning children and print `SID <sid>`.
/// - `LEASH_FIXTURE_SPIKE_DROP=1`: drop `alloc_mib` allocation after touching it.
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

    if env::var_os("LEASH_FIXTURE_SETSID").is_some() {
        let sid = setsid()?;
        writeln!(io::stdout(), "SID {sid}")?;
        io::stdout().flush()?;
    }

    let mut held_memory = allocate_incompressible_mib(alloc_mib)?;

    if env::var_os("LEASH_FIXTURE_SPIKE_DROP").is_some() {
        std::hint::black_box(held_memory.as_slice());
        held_memory.clear();
        held_memory.shrink_to_fit();
    }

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

    if env::var_os("LEASH_FIXTURE_HOLD_UNTIL_KILLED").is_some() {
        loop {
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
    std::hint::black_box(&held_mmap);
    drop(descendant);
    if let Some(ref mut child) = zombie_child {
        child.reap_on_drop = false;
        let _ = child.child.wait();
    }
    Ok(())
}
