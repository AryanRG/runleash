//! FIFO ticket queue and slot acquisition (section 3.3.3).

use std::io;

/// Acquired slot lease held for the duration of a run.
#[derive(Debug)]
pub struct SlotLease {
    pub slot_index: usize,
}

/// Joins the queue and waits for a slot and capacity.
pub fn acquire_slot() -> io::Result<SlotLease> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "governor::queue not yet implemented",
    ))
}
