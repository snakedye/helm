//! Deterministic logical pacing for experiment controllers.
//!
//! Cadence uses a logical millisecond clock and seeded exponential intervals,
//! independent of wall-clock scheduling noise.

use rand::{Rng, SeedableRng, rngs::StdRng};

/// Hash-rate drop factor for the fork-recovery scenario (90% drop).
pub const HASH_RATE_DROP_FACTOR: f64 = 0.10;

/// Aggregate attempt rate split by a miner's basis-point weight.
pub fn miner_rate(attempts_per_sec: u64, weight_bps: u16) -> f64 {
    attempts_per_sec as f64 * weight_bps as f64 / 10_000.0
}

/// Apply the 90% hash-rate drop to an individual logical rate.
pub fn apply_rate_drop(rate_per_sec: f64, dropped: bool) -> f64 {
    if dropped {
        rate_per_sec * HASH_RATE_DROP_FACTOR
    } else {
        rate_per_sec
    }
}

/// Deterministic exponential interval in milliseconds for a uniform sample.
pub fn interval_ms(rate_per_sec: f64, difficulty: u16, uniform: f64) -> u64 {
    if rate_per_sec <= 0.0 {
        return u64::MAX;
    }
    let u = uniform.clamp(1e-12, 1.0 - 1e-12);
    let mean_ms = 1_000.0 * 2_f64.powi(difficulty as i32) / rate_per_sec;
    let delta = -((1.0 - u).ln()) * mean_ms;
    if delta.is_finite() && delta >= 0.0 {
        delta.round().min(u64::MAX as f64) as u64
    } else {
        u64::MAX
    }
}

/// Per-miner deterministic logical scheduler.
pub struct MinerClock {
    pub index: usize,
    pub id: String,
    pub base_rate: f64,
    pub dropped: bool,
    rng: StdRng,
    next_at_ms: u64,
}

impl MinerClock {
    /// Create a seeded per-miner scheduler (`seed ^ miner_index`).
    pub fn new(seed: u64, index: usize, id: impl Into<String>, base_rate: f64) -> Self {
        Self {
            index,
            id: id.into(),
            base_rate,
            dropped: false,
            rng: StdRng::seed_from_u64(seed ^ index as u64),
            next_at_ms: 0,
        }
    }

    /// Effective logical attempt rate after any active drop.
    pub fn rate(&self) -> f64 {
        apply_rate_drop(self.base_rate, self.dropped)
    }

    /// Apply or clear the 90% hash-rate drop.
    pub fn set_dropped(&mut self, dropped: bool) {
        self.dropped = dropped;
    }

    /// Logical timestamp of the next scheduled attempt.
    pub fn next_at_ms(&self) -> u64 {
        self.next_at_ms
    }

    /// Schedule the next attempt for a branch at inherited Mask Difficulty `d`.
    pub fn schedule_next(&mut self, difficulty: u16) -> u64 {
        let uniform: f64 = self.rng.random();
        let delta = interval_ms(self.rate(), difficulty, uniform);
        self.next_at_ms = self.next_at_ms.saturating_add(delta);
        self.next_at_ms
    }

    /// Logical timestamp of the next attempt without mutating RNG state (for
    /// event ordering when an attempt is already scheduled).
    pub fn current_at_ms(&self) -> u64 {
        self.next_at_ms
    }
}

/// Hash attempts a real bounded Nonce search may try for Difficulty `d`.
pub fn nonce_attempt_cap(difficulty: u16) -> u64 {
    let doubled = 64_u64.checked_shl(difficulty as u32).unwrap_or(u64::MAX);
    doubled.min(1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_split_and_drop_are_exact() {
        assert_eq!(miner_rate(4096, 5000), 2048.0);
        assert_eq!(miner_rate(4096, 10000), 4096.0);
        assert!(miner_rate(4096, 0) == 0.0);
        assert!((apply_rate_drop(4096.0, true) - 409.6).abs() < 1e-9);
        assert_eq!(apply_rate_drop(4096.0, false), 4096.0);
    }

    #[test]
    fn exponential_interval_scales_with_difficulty_rate_and_drop() {
        let baseline = interval_ms(4096.0, 16, 0.5);
        let doubled = interval_ms(2048.0, 16, 0.5);
        assert!(doubled.abs_diff(baseline.saturating_mul(2)) <= 1);
        let dropped = interval_ms(apply_rate_drop(4096.0, true), 16, 0.5);
        assert!(dropped >= baseline.saturating_mul(9));
        assert_eq!(interval_ms(0.0, 4, 0.5), u64::MAX);
    }

    #[test]
    fn clocks_are_deterministic_by_seed_and_miner_index() {
        let mut a = MinerClock::new(7, 0, "m0", 2048.0);
        let mut b = MinerClock::new(7, 0, "m0", 2048.0);
        let mut c = MinerClock::new(7, 1, "m1", 2048.0);
        let seq_a: Vec<u64> = (0..5).map(|_| a.schedule_next(4)).collect();
        let seq_b: Vec<u64> = (0..5).map(|_| b.schedule_next(4)).collect();
        let seq_c: Vec<u64> = (0..5).map(|_| c.schedule_next(4)).collect();
        assert_eq!(seq_a, seq_b);
        assert_ne!(seq_a, seq_c);
        assert!(seq_a.windows(2).all(|pair| pair[0] <= pair[1]));
    }

    #[test]
    fn drop_changes_rate_and_nonce_cap_is_bounded() {
        let mut clock = MinerClock::new(11, 0, "m0", 1000.0);
        let before = clock.schedule_next(4);
        assert_eq!(clock.rate(), 1000.0);
        clock.set_dropped(true);
        assert_eq!(clock.rate(), 100.0);
        let after = clock.schedule_next(4);
        assert!(after >= before);
        let baseline = interval_ms(1000.0, 4, 0.8);
        let dropped = interval_ms(apply_rate_drop(1000.0, true), 4, 0.8);
        assert!(dropped >= baseline.saturating_mul(9));
        assert_eq!(nonce_attempt_cap(0), 64);
        assert_eq!(nonce_attempt_cap(4), 1024);
        assert_eq!(nonce_attempt_cap(16), 1_000_000);
    }
}
