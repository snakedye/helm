//! Exact arbitrary-precision Cumulative Work representation.
//!
//! Limbs are normalized little-endian `u64` values with zero stored as an
//! empty vector. Consensus comparisons use exact numeric `Ord`; serde encodes
//! the canonical lowercase decimal string.

use std::{cmp::Ordering, fmt, str::FromStr};

use ethnum::U256;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use smallvec::SmallVec;

/// Errors from Cumulative Work arithmetic or encoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkError {
    /// Difficulty must be in `0..=256`.
    DifficultyOutOfRange(u16),
    /// Subtraction would produce a negative value.
    Underflow,
    /// A value does not fit the requested bounded representation.
    Overflow,
    /// A decimal string is not canonical lowercase decimal notation.
    InvalidDecimal,
}

impl fmt::Display for WorkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DifficultyOutOfRange(difficulty) => {
                write!(f, "work difficulty out of range: {difficulty}")
            }
            Self::Underflow => write!(f, "work subtraction underflow"),
            Self::Overflow => write!(f, "work value overflow"),
            Self::InvalidDecimal => write!(f, "invalid canonical decimal work string"),
        }
    }
}

impl std::error::Error for WorkError {}

// Small totals fit in one inline limb. Larger values spill to the heap
// without changing the arbitrary-precision representation.
type Limbs = SmallVec<[u64; 1]>;

/// Arbitrary-precision Cumulative Work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CumulativeWork(Limbs);

impl CumulativeWork {
    /// Zero work: the Genesis Block contribution and initial cumulative value.
    pub const ZERO: Self = Self(Limbs::new_const());

    fn normalize(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    /// Add exactly `2^difficulty` (`difficulty` in `0..=256`).
    pub fn add_pow2(&mut self, difficulty: u16) -> Result<(), WorkError> {
        if difficulty > 256 {
            return Err(WorkError::DifficultyOutOfRange(difficulty));
        }
        let index = (difficulty / 64) as usize;
        let bit = difficulty % 64;
        if self.0.len() <= index {
            self.0.resize(index + 1, 0);
        }
        let addend = 1_u64 << bit;
        let (sum, mut carry) = self.0[index].overflowing_add(addend);
        self.0[index] = sum;
        let mut index = index + 1;
        while carry {
            if index == self.0.len() {
                self.0.push(1);
                break;
            }
            let (sum, next_carry) = self.0[index].overflowing_add(1);
            self.0[index] = sum;
            index += 1;
            carry = next_carry;
        }
        self.normalize();
        Ok(())
    }

    /// Exact arbitrary-precision addition.
    pub fn checked_add(&self, other: &Self) -> Result<Self, WorkError> {
        let mut out = self.0.clone();
        if other.0.len() > out.len() {
            out.resize(other.0.len(), 0);
        }
        let mut carry = 0_u128;
        for (index, limb) in out.iter_mut().enumerate() {
            let rhs = other.0.get(index).copied().unwrap_or(0) as u128;
            let sum = (*limb as u128) + rhs + carry;
            *limb = sum as u64;
            carry = sum >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        let mut result = Self(out);
        result.normalize();
        Ok(result)
    }

    /// Exact subtraction, failing on underflow.
    pub fn checked_sub(&self, other: &Self) -> Result<Self, WorkError> {
        if self < other {
            return Err(WorkError::Underflow);
        }
        let mut out = self.0.clone();
        let mut borrow = false;
        for (index, value) in out.iter_mut().enumerate() {
            let rhs = other.0.get(index).copied().unwrap_or(0);
            let (diff, borrow1) = value.overflowing_sub(rhs);
            let (diff, borrow2) = if borrow {
                diff.overflowing_sub(1)
            } else {
                (diff, false)
            };
            *value = diff;
            borrow = borrow1 || borrow2;
        }
        debug_assert!(!borrow);
        let mut result = Self(out);
        result.normalize();
        Ok(result)
    }

    /// Minimal big-endian bytes; zero encodes as an empty byte string.
    pub fn to_be_bytes(&self) -> Vec<u8> {
        if self.0.is_empty() {
            return Vec::new();
        }
        let mut bytes = Vec::with_capacity(self.0.len() * 8);
        let mut first = true;
        for limb in self.0.iter().rev() {
            let encoded = limb.to_be_bytes();
            if first {
                let start = encoded.iter().position(|&byte| byte != 0).unwrap_or(8);
                bytes.extend_from_slice(&encoded[start..]);
                first = false;
            } else {
                bytes.extend_from_slice(&encoded);
            }
        }
        bytes
    }

    /// Decode minimal or zero-padded big-endian bytes into normalized work.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let start = bytes
            .iter()
            .position(|&byte| byte != 0)
            .unwrap_or(bytes.len());
        let trimmed = &bytes[start..];
        let mut limbs = Limbs::with_capacity(trimmed.len().div_ceil(8));
        for chunk in trimmed.rchunks(8) {
            let mut encoded = [0u8; 8];
            let offset = 8 - chunk.len();
            encoded[offset..].copy_from_slice(chunk);
            limbs.push(u64::from_be_bytes(encoded));
        }
        let mut result = Self(limbs);
        result.normalize();
        result
    }

    /// Convert from a legacy 256-bit bounded integer losslessly.
    pub fn from_u256(value: U256) -> Self {
        Self::from_be_bytes(&value.to_be_bytes())
    }

    /// Convert to a 256-bit integer, failing if any higher bit is set.
    pub fn to_u256(&self) -> Result<U256, WorkError> {
        if self.0.len() > 4 {
            return Err(WorkError::Overflow);
        }
        let mut bytes = [0; 32];
        for (limb, chunk) in self.0.iter().zip(bytes.as_chunks_mut::<8>().0) {
            chunk.copy_from_slice(&limb.to_le_bytes());
        }
        Ok(U256::from_le_bytes(bytes))
    }

    fn div_rem_small(limbs: &mut Limbs, divisor: u64) -> u64 {
        let mut remainder = 0_u128;
        for limb in limbs.iter_mut().rev() {
            let current = (remainder << 64) | (*limb as u128);
            *limb = (current / divisor as u128) as u64;
            remainder = current % divisor as u128;
        }
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        remainder as u64
    }

    fn parse_decimal(input: &str) -> Result<Self, WorkError> {
        // Consensus work is bounded by u32::MAX descendants each crediting at
        // most 2^256 (< 2^288, 87 decimal digits). Cap peer-supplied decimal
        // strings before the O(n^2) limb conversion to prevent CPU DoS.
        const MAX_DECIMAL_DIGITS: usize = 128;
        if input.is_empty() || input.len() > MAX_DECIMAL_DIGITS {
            return Err(WorkError::InvalidDecimal);
        }
        if input.len() > 1 && input.starts_with('0') {
            return Err(WorkError::InvalidDecimal);
        }
        if !input.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(WorkError::InvalidDecimal);
        }
        if input == "0" {
            return Ok(Self::ZERO);
        }
        let mut limbs = Limbs::new();
        for byte in input.bytes() {
            let digit = (byte - b'0') as u128;
            let mut carry = digit;
            for limb in &mut limbs {
                let current = (*limb as u128) * 10 + carry;
                *limb = current as u64;
                carry = current >> 64;
            }
            if carry != 0 {
                limbs.push(carry as u64);
            }
        }
        let mut result = Self(limbs);
        result.normalize();
        Ok(result)
    }
}

impl From<u64> for CumulativeWork {
    fn from(value: u64) -> Self {
        if value == 0 {
            Self::ZERO
        } else {
            Self(Limbs::from_buf([value]))
        }
    }
}

impl fmt::Display for CumulativeWork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0[..] {
            [] => return f.write_str("0"),
            [value] => return write!(f, "{value}"),
            _ => {}
        }

        // Extract 19 digits per division. Five groups cover all consensus
        // values, with room to grow for larger arbitrary-precision totals.
        let mut limbs = self.0.clone();
        let mut groups = SmallVec::<[u64; 5]>::new();
        while !limbs.is_empty() {
            groups.push(Self::div_rem_small(&mut limbs, 10_u64.pow(19)));
        }
        write!(f, "{}", groups.pop().unwrap())?;
        for group in groups.iter().rev() {
            write!(f, "{group:019}")?;
        }
        Ok(())
    }
}

impl FromStr for CumulativeWork {
    type Err = WorkError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_decimal(s)
    }
}

impl Serialize for CumulativeWork {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CumulativeWork {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

impl Ord for CumulativeWork {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl PartialOrd for CumulativeWork {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_encoding_and_ordering() {
        assert_eq!(CumulativeWork::ZERO, CumulativeWork::default());
        assert_eq!(CumulativeWork::ZERO.to_be_bytes(), Vec::<u8>::new());
        assert_eq!(CumulativeWork::from_be_bytes(&[]), CumulativeWork::ZERO);
        assert_eq!(
            CumulativeWork::from_be_bytes(&[0, 0, 0]),
            CumulativeWork::ZERO
        );
        assert_eq!(CumulativeWork::from(0), CumulativeWork::ZERO);
        assert!(CumulativeWork::from(1) > CumulativeWork::ZERO);
    }

    #[test]
    fn checked_add_preserves_exact_totals_beyond_old_width() {
        let mut a = CumulativeWork::ZERO;
        a.add_pow2(256).unwrap();
        let mut b = CumulativeWork::from(u64::MAX);
        b.add_pow2(256).unwrap();
        let sum = a.checked_add(&b).unwrap();
        assert_eq!(sum.checked_sub(&b).unwrap(), a);
        assert_eq!(CumulativeWork::ZERO.checked_add(&a).unwrap(), a);
        assert_eq!(a.checked_add(&CumulativeWork::ZERO).unwrap(), a);
    }

    #[test]
    fn add_pow2_covers_zero_one_255_and_256() {
        let mut work = CumulativeWork::ZERO;
        work.add_pow2(0).unwrap();
        assert_eq!(work, CumulativeWork::from(1));
        assert_eq!(work.to_be_bytes(), vec![1]);

        let mut work = CumulativeWork::ZERO;
        work.add_pow2(255).unwrap();
        assert_eq!(work.to_be_bytes().len(), 32);
        assert_eq!(work.to_be_bytes()[0], 0x80);
        assert!(work.to_be_bytes()[1..].iter().all(|&byte| byte == 0));

        let mut work = CumulativeWork::ZERO;
        work.add_pow2(256).unwrap();
        assert_eq!(work.to_be_bytes().len(), 33);
        assert_eq!(work.to_be_bytes()[0], 1);
        assert!(work.to_be_bytes()[1..].iter().all(|&byte| byte == 0));
        assert_eq!(
            work.to_string(),
            "115792089237316195423570985008687907853269984665640564039457584007913129639936"
        );
    }

    #[test]
    fn totals_beyond_old_width_preserve_ordering_and_subtraction() {
        let mut a = CumulativeWork::ZERO;
        a.add_pow2(255).unwrap();
        let mut b = a.clone();
        b.add_pow2(255).unwrap();
        assert_eq!(b.to_be_bytes().len(), 33);
        assert!(b > a);

        let mut c = b.clone();
        for _ in 0..4 {
            c.add_pow2(256).unwrap();
        }
        assert!(c > b);
        assert_eq!(c.checked_sub(&b).unwrap(), {
            let mut diff = CumulativeWork::ZERO;
            for _ in 0..4 {
                diff.add_pow2(256).unwrap();
            }
            diff
        });
        assert_eq!(c.checked_sub(&c).unwrap(), CumulativeWork::ZERO);
        assert_eq!(a.checked_sub(&b), Err(WorkError::Underflow));
        assert_eq!(a.checked_sub(&b).err(), Some(WorkError::Underflow));
    }

    #[test]
    fn add_pow2_rejects_out_of_range_difficulty() {
        let mut work = CumulativeWork::ZERO;
        assert_eq!(
            work.add_pow2(257),
            Err(WorkError::DifficultyOutOfRange(257))
        );
        assert_eq!(work, CumulativeWork::ZERO);
    }

    #[test]
    fn be_bytes_roundtrip_minimal_and_padded() {
        let values: &[&[u8]] = &[
            &[],
            &[1],
            &[0x01, 0x02],
            &[0xFF; 8],
            &[0x01, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0xAB; 33],
        ];
        for bytes in values {
            let work = CumulativeWork::from_be_bytes(bytes);
            let canonical = work.to_be_bytes();
            let trimmed = {
                let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
                &bytes[start..]
            };
            assert_eq!(canonical.as_slice(), trimmed);
            assert_eq!(CumulativeWork::from_be_bytes(&canonical), work);
        }
    }

    #[test]
    fn decimal_string_serde_is_canonical_and_exact() {
        let two_256 = CumulativeWork::from_be_bytes(&{
            let mut bytes = vec![1u8];
            bytes.extend_from_slice(&[0u8; 32]);
            bytes
        });
        let expected =
            "115792089237316195423570985008687907853269984665640564039457584007913129639936";
        assert_eq!(two_256.to_string(), expected);
        assert_eq!(expected.parse::<CumulativeWork>().unwrap(), two_256);
        let json = serde_json::to_string(&two_256).unwrap();
        assert_eq!(json, format!("\"{expected}\""));
        assert_eq!(
            serde_json::from_str::<CumulativeWork>(&json).unwrap(),
            two_256
        );
        assert_eq!(
            serde_json::to_string(&CumulativeWork::ZERO).unwrap(),
            "\"0\""
        );
        assert_eq!(
            serde_json::from_str::<CumulativeWork>("\"0\"").unwrap(),
            CumulativeWork::ZERO
        );
        for invalid in ["\"\"", "\"00\"", "\"01\"", "\"-1\"", "\"+1\"", "\"1a\""] {
            assert!(
                serde_json::from_str::<CumulativeWork>(invalid).is_err(),
                "accepted invalid decimal {invalid}"
            );
        }
    }

    #[test]
    fn oversized_decimal_string_is_rejected_before_limb_conversion() {
        let oversized = "9".repeat(129);
        assert_eq!(
            oversized.parse::<CumulativeWork>(),
            Err(WorkError::InvalidDecimal)
        );
        assert!(serde_json::from_str::<CumulativeWork>(&format!("\"{oversized}\"")).is_err());

        let max = "9".repeat(128);
        assert_eq!(max.parse::<CumulativeWork>().unwrap().to_string(), max);
        let padded = format!("1{}1", "0".repeat(113));
        assert_eq!(
            padded.parse::<CumulativeWork>().unwrap().to_string(),
            padded
        );
    }

    #[test]
    fn u256_conversion_is_lossless_and_rejects_overflow() {
        for value in [U256::MIN, U256::from(1u8), U256::MAX] {
            let work = CumulativeWork::from_u256(value);
            assert_eq!(work.to_u256().unwrap(), value);
        }
        let mut huge = CumulativeWork::ZERO;
        huge.add_pow2(256).unwrap();
        assert_eq!(huge.to_u256(), Err(WorkError::Overflow));
    }

    #[test]
    fn ordering_is_numeric_not_lexicographic() {
        let mut work = CumulativeWork::ZERO;
        for _ in 0..2 {
            work.add_pow2(64).unwrap();
        }
        let mut other = CumulativeWork::ZERO;
        for _ in 0..3 {
            other.add_pow2(64).unwrap();
        }
        assert!(other > work);
        assert_eq!(
            CumulativeWork::from_u256(U256::from(999u64))
                .cmp(&CumulativeWork::from_u256(U256::from(1000u64))),
            Ordering::Less
        );
    }
}
