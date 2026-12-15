//! Deterministic logical pacing for experiment controllers.
//!
//! Cadence uses a logical millisecond clock and seeded exponential intervals,
//! independent of wall-clock scheduling noise.

use helm_core::{Hash, NetworkProfile};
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
        (delta.round() as u64).max(1)
    } else {
        u64::MAX
    }
}

/// Choose the next Mask Difficulty from the miner utility model:
/// maximize `R(d') - cost_rate * 2^d'` for allowed `d'`, lowest on ties.
pub fn choose_next_difficulty(
    profile: &NetworkProfile,
    solved_difficulty: u16,
    cost_rate: f64,
) -> u16 {
    let upper = profile
        .max_difficulty
        .min(solved_difficulty.saturating_add(profile.max_increase));
    let mut best_difficulty = 0u16;
    let mut best_utility = f64::NEG_INFINITY;
    for difficulty in 0..=upper {
        let reward = profile.reward(difficulty) as f64;
        let cost = cost_rate * 2f64.powi(difficulty as i32);
        let utility = reward - cost;
        if utility > best_utility {
            best_utility = utility;
            best_difficulty = difficulty;
        }
    }
    best_difficulty
}

/// Build a deterministic Mask with `difficulty` set bits, taking bit positions
/// from `base_mask` first (so distinct starting Masks yield distinct patterns).
pub fn mask_for_difficulty(base_mask: &Hash, difficulty: u16) -> Hash {
    let mut selected = Vec::with_capacity(difficulty as usize);
    for bit in 0..256usize {
        if selected.len() >= difficulty as usize {
            break;
        }
        if base_mask[bit / 8] & (1 << (7 - (bit % 8))) != 0 {
            selected.push(bit);
        }
    }
    for bit in 0..256usize {
        if selected.len() >= difficulty as usize {
            break;
        }
        if !selected.contains(&bit) {
            selected.push(bit);
        }
    }
    let mut mask = [0u8; 32];
    for bit in selected {
        mask[bit / 8] |= 1 << (7 - (bit % 8));
    }
    mask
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

    /// Reschedule the next attempt from `now_ms` for a branch at Difficulty `d`.
    pub fn reset_from(&mut self, now_ms: u64, difficulty: u16) -> u64 {
        self.next_at_ms = now_ms;
        self.schedule_next(difficulty)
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
    fn utility_strategy_prefers_reward_then_lowest_cost_and_mask_patterns() {
        let profile = NetworkProfile::pilot();
        // Zero cost pushes to the allowed upper bound.
        assert_eq!(choose_next_difficulty(&profile, 4, 0.0), 6);
        // Very high cost falls to Difficulty zero.
        assert_eq!(choose_next_difficulty(&profile, 8, 100_000.0), 0);
        // Intermediate cost selects a lower Difficulty than the upper bound.
        let mid = choose_next_difficulty(&profile, 8, 50.0);
        assert!(mid > 0 && mid < 10);
        // R(0)=0 and any positive cost makes every positive Difficulty negative.
        assert_eq!(choose_next_difficulty(&profile, 2, 10_000.0), 0);

        let base = {
            let mut mask = [0u8; 32];
            mask[0] = 0x0f;
            mask
        };
        let generated = mask_for_difficulty(&base, 6);
        assert_eq!(helm_core::mask_difficulty(&generated), 6);
        assert_eq!(mask_for_difficulty(&base, 0), [0u8; 32]);
        let alt_base = {
            let mut mask = [0u8; 32];
            mask[1] = 0x0f;
            mask
        };
        assert_ne!(
            mask_for_difficulty(&base, 4),
            mask_for_difficulty(&alt_base, 4)
        );
    }

    #[test]
    fn reset_schedule_advances_from_logical_clock() {
        let mut clock = MinerClock::new(3, 0, "m0", 100.0);
        let first = clock.reset_from(0, 1);
        assert!(first >= 1);
        let second = clock.reset_from(500, 1);
        assert!(second > 500);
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
