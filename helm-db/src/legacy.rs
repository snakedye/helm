//! Legacy v1 Block Metadata postcard codec and lossless legacy-field conversion.

use ethnum::U256;
use helm_core::{
    Hash, OutputId, Version, WorkError,
    ledger::{BlockMetadata, Cursor},
    work::CumulativeWork,
};
use serde::{Deserialize, Serialize};

/// Exact legacy v1 `block_index` value layout.
///
/// Field order and types match the historical `BlockMetadata` struct so
/// existing postcard-encoded v1 databases remain readable.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LegacyBlockMetadataV1 {
    pub version: Version,
    pub hash: Hash,
    pub prev_block_hash: Hash,
    pub height: u32,
    pub available_supply: u64,
    pub lead_output: OutputId,
    pub cumulative_work: U256,
    pub merkle_root: Hash,
    pub cursor: Option<Cursor>,
}

impl LegacyBlockMetadataV1 {
    /// Convert current metadata into the legacy v1 layout.
    ///
    /// Fails if exact `cumulative_work` does not fit in `U256`; the legacy
    /// codec cannot represent higher work totals.
    pub fn from_metadata(metadata: &BlockMetadata) -> Result<Self, WorkError> {
        Ok(Self {
            version: metadata.version,
            hash: metadata.hash,
            prev_block_hash: metadata.prev_block_hash,
            height: metadata.height,
            available_supply: metadata.available_supply,
            lead_output: metadata.lead_output,
            cumulative_work: metadata.cumulative_work.to_u256()?,
            merkle_root: metadata.merkle_root,
            cursor: metadata.cursor,
        })
    }

    /// Convert legacy metadata into current metadata with deterministic
    /// placeholders for fields that did not exist in v1 storage.
    pub fn into_metadata(self) -> BlockMetadata {
        BlockMetadata {
            version: self.version,
            hash: self.hash,
            prev_block_hash: self.prev_block_hash,
            height: self.height,
            available_supply: self.available_supply,
            cumulative_work: CumulativeWork::from_u256(self.cumulative_work),
            work_credit: CumulativeWork::ZERO,
            solved_difficulty: 0,
            announced_difficulty: 0,
            locked_supply: 0,
            outside_pool: 0,
            historical_available_supply: self.available_supply as u128,
            net_issuance: 0,
            net_replenishment: 0,
            fees: 0,
            ordinary_mining_inputs: 0,
            lead_output: self.lead_output,
            merkle_root: self.merkle_root,
            cursor: self.cursor,
        }
    }
}

impl From<LegacyBlockMetadataV1> for BlockMetadata {
    fn from(value: LegacyBlockMetadataV1) -> Self {
        value.into_metadata()
    }
}

impl TryFrom<&BlockMetadata> for LegacyBlockMetadataV1 {
    type Error = WorkError;

    fn try_from(value: &BlockMetadata) -> Result<Self, Self::Error> {
        Self::from_metadata(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_metadata() -> BlockMetadata {
        BlockMetadata {
            version: Version::ONE,
            hash: [1; 32],
            prev_block_hash: [0; 32],
            height: 3,
            available_supply: 1_000_000,
            cumulative_work: CumulativeWork::from_u256(U256::from(16u64)),
            work_credit: CumulativeWork::from_u256(U256::from(4u64)),
            solved_difficulty: 4,
            announced_difficulty: 5,
            locked_supply: 999_945,
            outside_pool: 55,
            historical_available_supply: 123_456,
            net_issuance: 10,
            net_replenishment: 2,
            fees: 3,
            ordinary_mining_inputs: 4,
            lead_output: OutputId::new([2; 32], 0),
            merkle_root: [3; 32],
            cursor: Some(Cursor { pos: 10, len: 20 }),
        }
    }

    #[test]
    fn legacy_conversion_preserves_all_legacy_fields() {
        let metadata = sample_metadata();
        let legacy = LegacyBlockMetadataV1::from_metadata(&metadata).unwrap();
        assert_eq!(legacy.version, metadata.version);
        assert_eq!(legacy.hash, metadata.hash);
        assert_eq!(legacy.prev_block_hash, metadata.prev_block_hash);
        assert_eq!(legacy.height, metadata.height);
        assert_eq!(legacy.available_supply, metadata.available_supply);
        assert_eq!(legacy.lead_output, metadata.lead_output);
        assert_eq!(legacy.cumulative_work, U256::from(16u64));
        assert_eq!(legacy.merkle_root, metadata.merkle_root);
        assert_eq!(legacy.cursor, metadata.cursor);

        let decoded: BlockMetadata = legacy.into();
        assert_eq!(decoded.available_supply, metadata.available_supply);
        assert_eq!(decoded.cumulative_work, metadata.cumulative_work);
        assert_eq!(decoded.solved_difficulty, 0);
        assert_eq!(decoded.announced_difficulty, 0);
        assert_eq!(decoded.locked_supply, 0);
        assert_eq!(decoded.outside_pool, 0);
        assert_eq!(
            decoded.historical_available_supply,
            metadata.available_supply as u128
        );
        assert_eq!(decoded.net_issuance, 0);
        assert_eq!(decoded.net_replenishment, 0);
        assert_eq!(decoded.fees, 0);
        assert_eq!(decoded.ordinary_mining_inputs, 0);
        assert_eq!(decoded.work_credit, CumulativeWork::ZERO);
        assert_eq!(decoded.cursor, metadata.cursor);
    }

    #[test]
    fn postcard_roundtrip_matches_legacy_layout() {
        let legacy = LegacyBlockMetadataV1::from_metadata(&sample_metadata()).unwrap();
        let encoded = postcard::to_allocvec(&legacy).unwrap();
        let decoded: LegacyBlockMetadataV1 = postcard::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, legacy);
    }

    #[test]
    fn converting_exact_work_above_u256_rejects() {
        let mut metadata = sample_metadata();
        metadata.cumulative_work = CumulativeWork::ZERO;
        metadata.cumulative_work.add_pow2(256).unwrap();
        assert_eq!(
            LegacyBlockMetadataV1::from_metadata(&metadata),
            Err(WorkError::Overflow)
        );
    }
}
