// Copyright (C) 2026 Cipher Sentinel Contributors
// SPDX-License-Identifier: AGPL-3.0-only

use crate::permits::ConnectionPermit;

/// Hard upper ceiling on requests-per-second configurable by an operator,
/// guaranteeing bounded non-intrusive scanning and stack-allocated ring storage.
pub const MAX_ALLOWED_RPS: usize = 100;

/// Zero-heap, clock-injected sliding-window rate limiter (`1_000 ms` window).
///
/// Using a fixed-size ring buffer avoids dynamic heap reallocations so Kani
/// proves the sliding-window bound without heap pointer blowup.
#[derive(Debug)]
pub struct RateLimiter {
    max_rps: usize,
    timestamps_ms: [u64; MAX_ALLOWED_RPS],
    head: usize,
    len: usize,
    last_now_ms: u64,
}

impl RateLimiter {
    /// Creates a rate limiter capped to `1..=MAX_ALLOWED_RPS` connections per 1000ms window.
    pub fn new(requested_rps: u32) -> Self {
        let clamped = (requested_rps as usize).clamp(1, MAX_ALLOWED_RPS);
        Self {
            max_rps: clamped,
            timestamps_ms: [0; MAX_ALLOWED_RPS],
            head: 0,
            len: 0,
            last_now_ms: 0,
        }
    }

    pub const fn max_rps(&self) -> usize {
        self.max_rps
    }

    pub const fn active_in_window(&self) -> usize {
        self.len
    }

    /// Attempts to mint a `ConnectionPermit` at monotonic timestamp `now_ms`.
    ///
    /// Monotonicity is enforced defensively (`effective_now = now_ms.max(self.last_now_ms)`),
    /// eliminating any possibility of arithmetic underflow even if a caller supplies non-monotonic timestamps.
    pub fn try_acquire(&mut self, now_ms: u64) -> Option<ConnectionPermit> {
        let effective_now = if now_ms >= self.last_now_ms {
            now_ms
        } else {
            self.last_now_ms
        };
        self.last_now_ms = effective_now;

        while self.len > 0 {
            let oldest = self.timestamps_ms[self.head];
            if effective_now.saturating_sub(oldest) >= 1_000 {
                self.head = (self.head + 1) % MAX_ALLOWED_RPS;
                self.len -= 1;
            } else {
                break;
            }
        }

        if self.len < self.max_rps {
            let tail = (self.head + self.len) % MAX_ALLOWED_RPS;
            self.timestamps_ms[tail] = effective_now;
            self.len += 1;
            Some(ConnectionPermit { _private: () })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_rps_and_evicts_after_one_second() {
        let mut rl = RateLimiter::new(3);
        assert!(rl.try_acquire(100).is_some());
        assert!(rl.try_acquire(200).is_some());
        assert!(rl.try_acquire(999).is_some());
        assert!(rl.try_acquire(1050).is_none());
        // At 1100ms, the 100ms entry has aged >= 1000ms and evicts
        assert!(rl.try_acquire(1100).is_some());
        assert!(rl.try_acquire(1100).is_none());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn prove_rate_limiter_sliding_window_bound() {
        let rps: u32 = kani::any();
        kani::assume(rps >= 1 && rps <= 4);
        let mut limiter = RateLimiter::new(rps);

        let t0: u64 = kani::any();
        kani::assume(t0 <= 1_000_000);

        // Over 8 arbitrary calls within < 1000ms of t0, granted permits NEVER exceed `rps`.
        let mut granted: usize = 0;
        let mut step: usize = 0;
        while step < 8 {
            let delta: u64 = kani::any();
            kani::assume(delta < 1_000);
            if let Some(_permit) = limiter.try_acquire(t0 + delta) {
                granted += 1;
            }
            step += 1;
        }
        assert!(granted <= rps as usize);
        assert!(limiter.active_in_window() <= limiter.max_rps());
    }
}
