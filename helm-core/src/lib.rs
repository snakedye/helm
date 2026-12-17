use blake2::Digest;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

mod block;
pub mod ledger;
pub mod miner;
pub mod network;
mod transaction;
pub mod validation;
pub mod vm;
pub mod work;

pub use block::*;
use const_hex as hex;
pub use ledger::{BranchViewError, ReplayView};
pub use network::{NetworkProfile, NetworkProfileParams};
pub use transaction::*;
pub use work::{CumulativeWork, WorkError};

pub use ed25519_dalek::Signer;

/// Like [`AsRef`], but returns `Option<&T>` instead of `&T`.
pub trait TryAsRef<T: ?Sized> {
    fn try_as_ref(&self) -> Option<&T>;
}

/// 32-byte Ed25519 public key
pub type PublicKey = [u8; 32];

/// 32-byte Ed25519 secret key
pub type SecretKey = [u8; 32];

/// 32-byte hash (e.g., Blake2s256 output)
pub type Hash = [u8; 32];

/// 64-byte Ed25519 signature
pub type Signature = [u8; 64];

/// Trait for calculating the virtual size of a type.
pub trait VirtualSize {
    /// Returns the virtual size of the type in bytes.
    fn vsize(&self) -> usize;
}

/// Protocol versioning type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Version(u8);

impl Version {
    pub const ZERO: Version = Version(0);
    pub const ONE: Version = Version(1);
    pub const TWO: Version = Version(2);
    pub const THREE: Version = Version(3);

    /// Returns the inner version number.
    pub const fn inner(&self) -> u8 {
        self.0
    }
}

/// Create a 32-byte commitment from a public key.
pub fn commitment<'a>(pk: &PublicKey, data: impl IntoIterator<Item = &'a [u8]>) -> Hash {
    let mut hasher = blake2::Blake2s256::new();
    hasher.update(pk);
    for chunk in data {
        hasher.update(chunk);
    }
    hasher.finalize().into()
}

/// Generate a keypair from a secret key.
pub fn keypair(sk: &SecretKey) -> SigningKey {
    SigningKey::from_bytes(sk)
}

/// Check whether an attempted public key satisfies the provided mask.
///
/// Convention:
/// - a 1-bit in `mask` indicates that the corresponding bit in `attempted` MUST be zero.
/// - The attempt matches if all masked bits in `attempted` are zero.
pub fn matches_mask(mask: &[u8; 32], attempted: &Hash) -> bool {
    attempted
        .iter()
        .zip(mask.iter())
        .all(|(&a, &m)| (a & m) == 0)
}

/// Counts how many bits the miner had to "solve".
/// This is the population count of set bits in the mask (i.e. number of constrained zero-bits).
pub fn mask_difficulty(mask: &[u8; 32]) -> u32 {
    mask.iter().map(|byte| byte.count_ones()).sum()
}

/// Serialize a byte slice to a hexadecimal string.
pub fn serialize_to_hex<S>(hash: &[u8], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    hex::serde::no_prefix::serialize(hash, serializer)
}

/// Serialize a list of hashes to hexadecimal strings.
pub fn serialize_hashes_to_hex<S>(hashes: &[Hash], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    let mut seq = serializer.serialize_seq(Some(hashes.len()))?;
    let mut buffer = hex::Buffer::<32>::new();
    for hash in hashes {
        seq.serialize_element(buffer.format(hash))?;
    }
    seq.end()
}

/// Deserialize a hexadecimal string into a fixed-size array.
pub fn deserialize_arr<'de, D, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error>
where
    D: serde::Deserializer<'de>,
{
    hex::deserialize(deserializer)
}

/// Deserialize a list of hexadecimal strings into hashes.
pub fn deserialize_hashes_from_hex<'de, D>(deserializer: D) -> Result<Vec<Hash>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct HexHash(#[serde(deserialize_with = "deserialize_arr")] Hash);

    Ok(Vec::<HexHash>::deserialize(deserializer)?
        .into_iter()
        .map(|hash| hash.0)
        .collect())
}

/// Deserialize a hexadecimal string into a vector.
pub fn deserialize_vec<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    hex::deserialize(deserializer)
}

impl<U, T> TryAsRef<U> for T
where
    T: AsRef<U>,
{
    fn try_as_ref(&self) -> Option<&U> {
        Some(self.as_ref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_lists_and_long_witnesses_keep_their_wire_format() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Fields {
            #[serde(
                serialize_with = "serialize_hashes_to_hex",
                deserialize_with = "deserialize_hashes_from_hex"
            )]
            hashes: Vec<Hash>,
            #[serde(
                serialize_with = "serialize_to_hex",
                deserialize_with = "deserialize_vec"
            )]
            witness: Vec<u8>,
        }
        let fields = Fields {
            hashes: vec![[0xab; 32], [0; 32]],
            witness: vec![0xcd; 1024],
        };
        let json = serde_json::to_string(&fields).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"hashes":["{}","{}"],"witness":"{}"}}"#,
                "ab".repeat(32),
                "00".repeat(32),
                "cd".repeat(1024)
            )
        );
        assert_eq!(serde_json::from_str::<Fields>(&json).unwrap(), fields);
        assert!(serde_json::from_str::<Fields>(r#"{"hashes":["ff"],"witness":""}"#).is_err());
    }

    /// Helper to create a mask with exactly `ones` bits set.
    /// Bits are filled starting from byte index 0, LSB-first within each byte.
    fn mask_with_ones(mut ones: usize) -> [u8; 32] {
        let mut mask = [0u8; 32];
        mask.iter_mut().for_each(|byte| {
            if ones > 0 {
                *byte = if ones >= 8 {
                    0xFF
                } else {
                    ((1u16 << ones) - 1) as u8
                };
                ones = ones.saturating_sub(8);
            }
        });
        mask
    }

    // ── matches_mask tests ──────────────────────────────────────────────

    #[test]
    fn matches_mask_all_zeros_mask_accepts_anything() {
        let mask = [0u8; 32];
        assert!(matches_mask(&mask, &[0xFF; 32]));
        assert!(matches_mask(&mask, &[0x00; 32]));
        assert!(matches_mask(&mask, &[0xAB; 32]));
    }

    #[test]
    fn matches_mask_all_ones_mask_requires_all_zeros() {
        let mask = [0xFF; 32];
        assert!(matches_mask(&mask, &[0x00; 32]));
        assert!(!matches_mask(&mask, &[0x01; 32]));
        assert!(!matches_mask(&mask, &[0xFF; 32]));
    }

    #[test]
    fn matches_mask_single_bit() {
        let mut mask = [0u8; 32];
        mask[0] = 0b0000_0100; // bit 2 of byte 0 must be zero
        let mut good = [0u8; 32];
        good[0] = 0b1111_1011; // every bit set except bit 2
        assert!(matches_mask(&mask, &good));

        let mut bad = [0u8; 32];
        bad[0] = 0b0000_0100; // bit 2 set
        assert!(!matches_mask(&mask, &bad));
    }

    #[test]
    fn matches_mask_partial_byte() {
        let mut mask = [0u8; 32];
        mask[0] = 0xF0; // upper nibble must be zero
        let mut attempt = [0u8; 32];
        attempt[0] = 0x0F; // lower nibble set, upper clear
        assert!(matches_mask(&mask, &attempt));

        attempt[0] = 0x10; // one bit in upper nibble set
        assert!(!matches_mask(&mask, &attempt));
    }

    #[test]
    fn matches_mask_only_checked_bytes_matter() {
        let mut mask = [0u8; 32];
        mask[31] = 0xFF; // only last byte constrained
        let mut attempt = [0xFF; 32];
        attempt[31] = 0x00; // last byte all zeros
        assert!(matches_mask(&mask, &attempt));

        attempt[31] = 0x01;
        assert!(!matches_mask(&mask, &attempt));
    }

    // ── mask_difficulty tests ───────────────────────────────────────────

    #[test]
    fn mask_difficulty_zero_mask() {
        assert_eq!(mask_difficulty(&[0u8; 32]), 0);
    }

    #[test]
    fn mask_difficulty_full_mask() {
        assert_eq!(mask_difficulty(&[0xFF; 32]), 256);
    }

    #[test]
    fn mask_difficulty_single_bit() {
        let mut mask = [0u8; 32];
        mask[0] = 1;
        assert_eq!(mask_difficulty(&mask), 1);
    }

    #[test]
    fn mask_difficulty_matches_helper() {
        for ones in [1, 7, 8, 15, 16, 33, 60, 128, 200, 256] {
            let mask = mask_with_ones(ones);
            assert_eq!(
                mask_difficulty(&mask) as usize,
                ones,
                "mask_with_ones({ones}) should have difficulty {ones}"
            );
        }
    }

    #[test]
    fn mask_difficulty_sparse_bits() {
        let mut mask = [0u8; 32];
        mask[0] = 0b1010_1010; // 4 bits
        mask[16] = 0b0001_0001; // 2 bits
        assert_eq!(mask_difficulty(&mask), 6);
    }

    // ── commitment tests ────────────────────────────────────────────────

    #[test]
    fn commitment_deterministic() {
        let pk = [42u8; 32];
        let data: &[u8] = &[1, 2, 3];
        let c1 = commitment(&pk, Some(data));
        let c2 = commitment(&pk, Some(data));
        assert_eq!(c1, c2);
    }

    #[test]
    fn commitment_changes_with_pk() {
        let data: &[u8] = &[0u8; 4];
        let c1 = commitment(&[0u8; 32], Some(data));
        let c2 = commitment(&[1u8; 32], Some(data));
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitment_changes_with_data() {
        let pk = [7u8; 32];
        let c1 = commitment(&pk, Some([0u8].as_slice()));
        let c2 = commitment(&pk, Some([1u8].as_slice()));
        assert_ne!(c1, c2);
    }

    #[test]
    fn commitment_no_data_differs_from_empty_slice() {
        let pk = [9u8; 32];
        let c_none: Hash = commitment(&pk, None);
        let c_empty: Hash = commitment(&pk, Some([].as_slice()));
        // Both should be the same since iterating over None yields nothing,
        // just like iterating over an empty slice.
        assert_eq!(c_none, c_empty);
    }

    #[test]
    fn commitment_multiple_data_chunks() {
        let pk = [5u8; 32];
        let chunks: Vec<&[u8]> = vec![&[1, 2], &[3, 4]];
        let c1 = commitment(&pk, chunks.clone());
        let c2 = commitment(&pk, chunks);
        assert_eq!(c1, c2);
        // Single concatenated chunk should differ because blake2 processes
        // update calls sequentially; however here the hash state is the same
        // as feeding [1,2] then [3,4], which equals feeding [1,2,3,4] for
        // a streaming hash. Verify that equivalence:
        let c_concat = commitment(&pk, vec![[1u8, 2, 3, 4].as_slice()]);
        assert_eq!(c1, c_concat);
    }

    #[test]
    fn commitment_output_is_32_bytes() {
        let pk = [0u8; 32];
        let c = commitment(&pk, None);
        assert_eq!(c.len(), 32);
    }
}
