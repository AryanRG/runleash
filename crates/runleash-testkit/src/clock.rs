//! Deterministic fake `Clock` for testing timeouts, grace windows, and age checks.

use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use runleash_core::traits::Clock;

#[derive(Debug)]
struct ClockInner {
    monotonic: Duration,
    utc: SystemTime,
    sleeps: Vec<Duration>,
}

/// Deterministic controllable `Clock` implementation.
#[derive(Debug)]
pub struct FakeClock {
    inner: Mutex<ClockInner>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000))
    }
}

impl FakeClock {
    #[must_use]
    pub fn new(start_utc: SystemTime) -> Self {
        Self {
            inner: Mutex::new(ClockInner {
                monotonic: Duration::ZERO,
                utc: start_utc,
                sleeps: Vec::new(),
            }),
        }
    }

    pub fn advance(&self, delta: Duration) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.monotonic += delta;
        inner.utc += delta;
    }

    #[must_use]
    pub fn recorded_sleeps(&self) -> Vec<Duration> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.sleeps.clone()
    }
}

impl Clock for FakeClock {
    fn monotonic(&self) -> Duration {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.monotonic
    }

    fn utc(&self) -> SystemTime {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.utc
    }

    fn sleep(&self, duration: Duration) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        inner.sleeps.push(duration);
        inner.monotonic += duration;
        inner.utc += duration;
    }
}
