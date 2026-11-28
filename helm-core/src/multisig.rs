/*! Native m-of-n multisig spending policies.

A [`MultisigPolicy`] owns a threshold and a sorted, duplicate-free list of
[`PublicKey`]s. It builds a version 2 Script Output whose script carries the
threshold and key count, and whose commitment binds the complete key list. It
also encodes the canonical witness layout that the
`OP_CHECKMULTISIGVERIFY` VM primitive consumes.

# Consensus activation

`OP_CHECKMULTISIGVERIFY` is a consensus change. Nodes that predate the opcode
treat its byte as the end of the script and accept the spend without verifying
it. Do not use this policy on a live network until a coordinated activation
makes every validating node enforce the opcode; otherwise an old node can
accept a spend that upgraded nodes reject.

# Caller obligations

The key list is not recoverable from the 32-byte commitment. Callers must keep
the [`MultisigPolicy`] off-chain to identify eligible keys and build witnesses.

[`MultisigPolicy::witness`] returns only keys 2..=n and the indexed signature
entries. The caller must also set the spending [`Input`]'s Public Key field to
the first element of [`MultisigPolicy::keys`], so that the commitment covers
the complete key list. The Input Signature field is unused by this policy and
may remain zero-filled.

[`Input`]: crate::Input
*/

use blake2::{Blake2s256, Digest};

use crate::{
    PublicKey, Signature,
    transaction::{MAX_WITNESS_SIZE, Output},
    vm::op::{OP_CHECKMULTISIGVERIFY, OP_SIGHASH_ALL},
};

/// Error returned by [`MultisigPolicy`] construction and witness encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultisigError {
    /// The threshold is zero or exceeds the number of keys.
    InvalidThreshold { threshold: u8, key_count: usize },
    /// The same public key appears more than once in the policy.
    DuplicateKey(PublicKey),
    /// The key list does not fit in the one-byte key-count operand.
    TooManyKeys(usize),
    /// The witness required by the policy exceeds the protocol bound.
    WitnessTooLarge {
        threshold: u8,
        key_count: usize,
        size: usize,
    },
    /// The number of supplied signatures differs from the threshold.
    InvalidSignatureCount { expected: usize, actual: usize },
    /// The same key index was used for more than one signature.
    DuplicateSignatureIndex(u8),
    /// A signature index is outside `1..=n`.
    SignatureIndexOutOfRange { index: u8, key_count: usize },
}

impl core::fmt::Display for MultisigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MultisigError::InvalidThreshold {
                threshold,
                key_count,
            } => write!(
                f,
                "invalid multisig threshold {threshold} for {key_count} keys"
            ),
            MultisigError::DuplicateKey(key) => {
                write!(f, "duplicate multisig public key: {key:?}")
            }
            MultisigError::TooManyKeys(key_count) => {
                write!(f, "multisig policy has too many keys: {key_count}")
            }
            MultisigError::WitnessTooLarge {
                threshold,
                key_count,
                size,
            } => write!(
                f,
                "{threshold}-of-{key_count} multisig witness is {size} bytes, exceeding {MAX_WITNESS_SIZE}"
            ),
            MultisigError::InvalidSignatureCount { expected, actual } => write!(
                f,
                "multisig witness needs exactly {expected} signatures, got {actual}"
            ),
            MultisigError::DuplicateSignatureIndex(index) => {
                write!(f, "duplicate multisig signature index: {index}")
            }
            MultisigError::SignatureIndexOutOfRange { index, key_count } => write!(
                f,
                "multisig signature index {index} is outside 1..={key_count}"
            ),
        }
    }
}

impl std::error::Error for MultisigError {}

/// An m-of-n spending policy over a sorted, duplicate-free key list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigPolicy {
    threshold: u8,
    keys: Vec<PublicKey>,
}

impl MultisigPolicy {
    /// Creates a policy from a threshold and key list.
    ///
    /// Keys are sorted in strictly ascending bytewise order. The policy is
    /// rejected when the threshold is zero or exceeds the key count, when a
    /// key is duplicated, when there are more than 255 keys, or when the
    /// required witness would exceed the protocol bound.
    pub fn new(threshold: u8, mut keys: Vec<PublicKey>) -> Result<Self, MultisigError> {
        if threshold == 0 || threshold as usize > keys.len() {
            return Err(MultisigError::InvalidThreshold {
                threshold,
                key_count: keys.len(),
            });
        }
        if keys.len() > u8::MAX as usize {
            return Err(MultisigError::TooManyKeys(keys.len()));
        }

        keys.sort_unstable();
        for pair in keys.windows(2) {
            if pair[0] == pair[1] {
                return Err(MultisigError::DuplicateKey(pair[0]));
            }
        }

        let size = witness_size(threshold as usize, keys.len());
        if size > MAX_WITNESS_SIZE {
            return Err(MultisigError::WitnessTooLarge {
                threshold,
                key_count: keys.len(),
                size,
            });
        }

        Ok(Self { threshold, keys })
    }

    /// Returns the threshold.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// Returns the number of keys in the policy.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// Returns the sorted, duplicate-free key list.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }

    /// Builds the version 2 Script Output controlled by this policy.
    pub fn script_output(&self, amount: u64) -> Output {
        Output::new_v2_with_commitment(amount, &self.script(), &self.commitment())
    }

    /// Encodes a selected signature set into the canonical witness layout.
    ///
    /// `signatures` must contain exactly `m` entries. Each entry is a one-based
    /// key index into [`MultisigPolicy::keys`] and the Ed25519 signature made
    /// by that key. Entries are sorted by index; duplicate and out-of-range
    /// indexes are rejected.
    ///
    /// The returned witness carries keys 2..=n but not the first key. The
    /// caller must set the spending [`Input`]'s Public Key field to the first
    /// element of [`MultisigPolicy::keys`]; otherwise the VM cannot rebuild
    /// the committed key list and the spend is rejected.
    ///
    /// [`Input`]: crate::Input
    pub fn witness(&self, signatures: &[(u8, Signature)]) -> Result<Vec<u8>, MultisigError> {
        if signatures.len() != self.threshold as usize {
            return Err(MultisigError::InvalidSignatureCount {
                expected: self.threshold as usize,
                actual: signatures.len(),
            });
        }
        for (index, _) in signatures {
            if *index == 0 || *index as usize > self.keys.len() {
                return Err(MultisigError::SignatureIndexOutOfRange {
                    index: *index,
                    key_count: self.keys.len(),
                });
            }
        }

        let mut entries = signatures.to_vec();
        entries.sort_unstable_by_key(|(index, _)| *index);
        for pair in entries.windows(2) {
            if pair[0].0 == pair[1].0 {
                return Err(MultisigError::DuplicateSignatureIndex(pair[0].0));
            }
        }

        let mut witness =
            Vec::with_capacity(witness_size(self.threshold as usize, self.keys.len()));
        for key in &self.keys[1..] {
            witness.extend_from_slice(key);
        }
        for (index, signature) in entries {
            witness.push(index);
            witness.extend_from_slice(&signature);
        }
        Ok(witness)
    }

    fn script(&self) -> crate::Hash {
        let mut script = [0u8; 32];
        script[0] = OP_SIGHASH_ALL;
        script[1] = OP_CHECKMULTISIGVERIFY;
        script[2] = self.threshold;
        script[3] = self.keys.len() as u8;
        script
    }

    fn commitment(&self) -> crate::Hash {
        let mut hasher = Blake2s256::new();
        for key in &self.keys {
            hasher.update(key);
        }
        hasher.finalize().into()
    }
}

/// Number of witness bytes occupied by keys 2..=n.
pub(crate) fn witness_key_section_size(key_count: usize) -> usize {
    32 * key_count.saturating_sub(1)
}

/// Exact canonical witness length for an m-of-n policy.
pub(crate) fn witness_size(threshold: usize, key_count: usize) -> usize {
    witness_key_section_size(key_count) + 65 * threshold
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> PublicKey {
        [seed; 32]
    }

    fn sig(seed: u8) -> Signature {
        [seed; 64]
    }

    #[test]
    fn rejects_zero_threshold() {
        let err = MultisigPolicy::new(0, vec![key(1)]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidThreshold {
                threshold: 0,
                key_count: 1
            }
        );
    }

    #[test]
    fn rejects_threshold_above_key_count() {
        let err = MultisigPolicy::new(3, vec![key(1), key(2)]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidThreshold {
                threshold: 3,
                key_count: 2
            }
        );
    }

    #[test]
    fn rejects_duplicate_keys() {
        let err = MultisigPolicy::new(2, vec![key(1), key(2), key(1)]).unwrap_err();
        assert_eq!(err, MultisigError::DuplicateKey(key(1)));
    }

    #[test]
    fn sorts_keys_deterministically() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        assert_eq!(policy.keys(), &[key(1), key(2), key(3)]);
        assert_eq!(policy.threshold(), 2);
        assert_eq!(policy.key_count(), 3);
    }

    #[test]
    fn rejects_too_many_keys() {
        let keys = (0..=255u8).map(key).collect();
        let err = MultisigPolicy::new(1, keys).unwrap_err();
        assert_eq!(err, MultisigError::TooManyKeys(256));
    }

    #[test]
    fn rejects_oversized_witness() {
        let keys = (1..=31u8).map(key).collect();
        let err = MultisigPolicy::new(1, keys).unwrap_err();
        assert_eq!(
            err,
            MultisigError::WitnessTooLarge {
                threshold: 1,
                key_count: 31,
                size: 1025,
            }
        );
    }

    #[test]
    fn witness_requires_exact_signature_count() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let err = policy.witness(&[(1, sig(1))]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::InvalidSignatureCount {
                expected: 2,
                actual: 1
            }
        );
    }

    #[test]
    fn witness_rejects_out_of_range_index() {
        let policy = MultisigPolicy::new(1, vec![key(1), key(2)]).unwrap();
        let err = policy.witness(&[(3, sig(1))]).unwrap_err();
        assert_eq!(
            err,
            MultisigError::SignatureIndexOutOfRange {
                index: 3,
                key_count: 2
            }
        );
    }

    #[test]
    fn witness_rejects_duplicate_index() {
        let policy = MultisigPolicy::new(2, vec![key(1), key(2), key(3)]).unwrap();
        let err = policy.witness(&[(1, sig(1)), (1, sig(2))]).unwrap_err();
        assert_eq!(err, MultisigError::DuplicateSignatureIndex(1));
    }

    #[test]
    fn witness_sorts_entries_and_omits_first_key() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        let witness = policy.witness(&[(3, sig(3)), (1, sig(1))]).unwrap();

        let mut expected = Vec::new();
        // Keys 2..n, sorted ascending: keys 2 and 3.
        expected.extend_from_slice(&key(2));
        expected.extend_from_slice(&key(3));
        // Signature entries in ascending index order.
        expected.push(1);
        expected.extend_from_slice(&sig(1));
        expected.push(3);
        expected.extend_from_slice(&sig(3));

        assert_eq!(witness, expected);
    }

    #[test]
    fn output_carries_script_layout_and_key_commitment() {
        let policy = MultisigPolicy::new(2, vec![key(3), key(1), key(2)]).unwrap();
        let output = policy.script_output(42);

        assert_eq!(output.amount(), 42);
        assert_eq!(output.version(), crate::Version::TWO);
        assert_eq!(
            &output.data()[..4],
            &[OP_SIGHASH_ALL, OP_CHECKMULTISIGVERIFY, 2, 3]
        );
        assert!(output.data()[4..].iter().all(|byte| *byte == 0));

        let mut hasher = Blake2s256::new();
        hasher.update(key(1));
        hasher.update(key(2));
        hasher.update(key(3));
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(output.address(), &expected);
    }
}
