#![forbid(unsafe_code)]

//! Privileged Linux tests requiring mounts or `sudo -n` (sections 6.4, 7.3, 7.4).
//!
//! Every test in this target must carry `#[ignore = "needs mounts or sudo"]`.

mod governor;
mod reaper;
