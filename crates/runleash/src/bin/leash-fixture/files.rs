//! Filesystem fixture helpers for open handles, mappings, and directory races.
//!
//! The mode is chosen with the `LEASH_FIXTURE_FILES_MODE` environment variable, so that
//! the shared argument parser in `main.rs` only needs `--touch <path>`:
//!
//! | Mode | Behavior |
//! | --- | --- |
//! | `touch` (default) | Create `--touch` as an empty file if it is missing, then exit. |
//! | `hold` | Open `--touch` (file or directory) read-only and keep it open. |
//! | `cwd` | Change the working directory to `--touch` and stay there. |
//! | `wait` | Hold nothing extra. Used with a copy of this binary inside a root, which keeps an executable mapping without a descriptor. |
//!
//! The holding modes print `ready` on stdout once the handle exists, then wait until
//! stdin reaches end of file. A test ends the fixture by closing its stdin, and a
//! crashed test cannot leave it behind.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

/// Environment variable that selects the fixture mode.
pub const MODE_ENV: &str = "LEASH_FIXTURE_FILES_MODE";

fn require(touch: Option<&Path>) -> io::Result<&Path> {
    touch.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "this files mode needs --touch <path>",
        )
    })
}

/// Announces readiness and blocks until stdin is closed.
fn ready_and_wait() -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(b"ready\n")?;
    out.flush()?;
    drop(out);
    let mut stdin = io::stdin().lock();
    let mut buf = [0u8; 256];
    loop {
        match stdin.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

/// Entry point for file-oriented fixture modes (expanded in Milestones 9 and 10).
pub fn run_files_fixture(touch: Option<&Path>) -> io::Result<()> {
    let mode = std::env::var(MODE_ENV).unwrap_or_else(|_| "touch".to_owned());
    match mode.as_str() {
        "touch" => {
            let path = require(touch)?;
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map(drop)
        }
        "hold" => {
            let path = require(touch)?;
            let handle = File::open(path)?;
            let res = ready_and_wait();
            drop(handle);
            res
        }
        "cwd" => {
            let path = require(touch)?;
            std::env::set_current_dir(path)?;
            ready_and_wait()
        }
        "wait" => ready_and_wait(),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unknown {MODE_ENV} value {other:?}"),
        )),
    }
}
