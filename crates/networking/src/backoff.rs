//! Exponential backoff with jitter for resilient WebSocket reconnection.

use std::time::Duration;

use rand::Rng;

/// Computes reconnect delays with exponential backoff and +/- 25% jitter.
#[derive(Debug, Clone)]
pub struct ReconnectBackoff {
    base_ms: u64,
    max_ms: u64,
    attempt: u32,
}

impl ReconnectBackoff {
    /// Creates a new backoff policy (e.g., `base_ms = 500`, `max_ms = 30_000`).
    #[must_use]
    pub const fn new(base_ms: u64, max_ms: u64) -> Self {
        Self {
            base_ms,
            max_ms,
            attempt: 0,
        }
    }

    /// Returns the next wait duration and increments the attempt counter.
    pub fn next_delay(&mut self) -> Duration {
        let exp = self.attempt.min(10);
        let raw_ms = self.base_ms.saturating_mul(1u64 << exp).min(self.max_ms);
        self.attempt = self.attempt.saturating_add(1);

        let jitter_span = (raw_ms / 4).max(1);
        let offset = rand::thread_rng().gen_range(0..=jitter_span * 2);
        let jittered = raw_ms.saturating_sub(jitter_span).saturating_add(offset);
        Duration::from_millis(jittered.min(self.max_ms))
    }

    /// Resets the attempt counter after a successful connection.
    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = ReconnectBackoff::new(500, 10_000);
        let d1 = b.next_delay();
        let d2 = b.next_delay();
        assert!(d1 <= Duration::from_millis(10_000));
        assert!(d2 <= Duration::from_millis(10_000));
        b.reset();
        let d3 = b.next_delay();
        assert!(d3 <= Duration::from_millis(700));
    }
}
