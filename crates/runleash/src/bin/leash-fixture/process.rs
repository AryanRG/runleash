//! Process workload fixtures (memory allocation, zombie spawning, holding until EOF).

use std::env;
use std::io::{self, Read, Write};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

/// Maximum memory any test fixture may allocate (section 7.3: at most 512 MiB).
const MAX_ALLOC_MIB: usize = 512;

/// Default safety deadline so a leaked test fixture cannot hang CI forever.
const DEFAULT_WATCHDOG_MS: u64 = 30_000;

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

fn spawn_unreaped_zombie() -> io::Result<Child> {
    let exe = env::current_exe()?;
    Command::new(exe)
        .args(["exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// Entry point for `leash-fixture process [--alloc-mib N]`.
///
/// Allocates `alloc_mib` MiB of incompressible pages, optionally spawns an unreaped zombie
/// child (`LEASH_FIXTURE_ZOMBIE=1`) or drops the allocation after touching it
/// (`LEASH_FIXTURE_SPIKE_DROP=1`), prints `READY` to stdout, and then waits until stdin
/// reaches EOF (or a bounded watchdog expires).
pub fn run_process_fixture(alloc_mib: usize) -> io::Result<()> {
    let watchdog_ms = env::var("LEASH_FIXTURE_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_WATCHDOG_MS);

    let _watchdog = thread::spawn(move || {
        thread::sleep(Duration::from_millis(watchdog_ms));
        std::process::exit(0);
    });

    let mut held_memory = allocate_incompressible_mib(alloc_mib)?;

    if env::var_os("LEASH_FIXTURE_SPIKE_DROP").is_some() {
        std::hint::black_box(held_memory.as_slice());
        held_memory.clear();
        held_memory.shrink_to_fit();
    }

    let mut zombie_child = if env::var_os("LEASH_FIXTURE_ZOMBIE").is_some() {
        let child = spawn_unreaped_zombie()?;
        writeln!(io::stdout(), "ZOMBIE {}", child.id())?;
        Some(child)
    } else {
        None
    };

    writeln!(io::stdout(), "READY")?;
    io::stdout().flush()?;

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

    // Keep allocation alive across the entire wait when not dropped.
    std::hint::black_box(&held_memory);
    if let Some(ref mut child) = zombie_child {
        let _ = child.wait();
    }
    Ok(())
}
