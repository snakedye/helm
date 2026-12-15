//! Experimental network profiles: consensus parameters, Reward Curve, pinned
//! Genesis construction, and derived network identity.

use std::{fmt, sync::OnceLock};

use blake2::{Blake2s256, Digest};
use const_hex as hex;
use serde::{Deserialize, Serialize};

use crate::{Block, Hash, Transaction, Version, mask_difficulty, transaction::Output};

/// Canonical domain separator for profile identity bytes.
pub const PROFILE_DOMAIN: &[u8] = b"helm.revised.network-profile.v1";

/// The script-visible meaning of the supply opcodes on an experimental profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplySemantics {
    /// `OP_PUSH_SUPPLY` and `OP_SELF_SUPPLY` expose the branch-relative value
    /// outside the Mint Pool, not historical cumulative issuance.
    OutsideMintPool,
}

impl SupplySemantics {
    /// Canonical byte encoding used by profile identity.
    pub const fn code(self) -> u8 {
        match self {
            Self::OutsideMintPool => 1,
        }
    }
}

/// Errors from parsing or validating a [`NetworkProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// The JSON document could not be parsed or contained unknown fields.
    InvalidJson(String),
    /// The initial Mask was not exactly 32 hex-encoded bytes.
    InvalidInitialMask(String),
    /// The profile name was empty.
    EmptyName,
    /// The profile name does not fit the canonical `u16` length prefix.
    NameTooLong,
    /// `initial_supply` must be greater than zero.
    ZeroInitialSupply,
    /// `max_difficulty` must not exceed 256.
    MaxDifficultyTooLarge(u16),
    /// The initial Mask has more set bits than `max_difficulty`.
    InitialMaskTooDifficult {
        difficulty: u32,
        max_difficulty: u16,
    },
    /// `max_increase` must not exceed `max_difficulty` (and 256).
    MaxIncreaseTooLarge {
        max_increase: u16,
        max_difficulty: u16,
    },
    /// `reward_cap` must be greater than zero.
    ZeroRewardCap,
    /// The Reward Curve ratio must satisfy `0 < reward_num < reward_den`.
    InvalidRewardRatio { reward_num: u16, reward_den: u16 },
    /// Experimental descendants must use Block Version 1.
    UnsupportedDescendantBlockVersion(u8),
    /// The stored Genesis hash does not match the canonical Genesis parameters.
    GenesisHashMismatch { expected: Hash, actual: Hash },
    /// The stored `network_id` does not match the canonical profile identity.
    NetworkIdMismatch { expected: Hash, actual: Hash },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(err) => write!(f, "invalid profile JSON: {err}"),
            Self::InvalidInitialMask(err) => write!(f, "invalid initial_mask: {err}"),
            Self::EmptyName => write!(f, "profile name must not be empty"),
            Self::NameTooLong => write!(f, "profile name exceeds 65535 UTF-8 bytes"),
            Self::ZeroInitialSupply => write!(f, "initial_supply must be greater than zero"),
            Self::MaxDifficultyTooLarge(max) => {
                write!(f, "max_difficulty must not exceed 256 (got {max})")
            }
            Self::InitialMaskTooDifficult {
                difficulty,
                max_difficulty,
            } => write!(
                f,
                "initial_mask difficulty {difficulty} exceeds max_difficulty {max_difficulty}"
            ),
            Self::MaxIncreaseTooLarge {
                max_increase,
                max_difficulty,
            } => write!(
                f,
                "max_increase {max_increase} exceeds max_difficulty {max_difficulty}"
            ),
            Self::ZeroRewardCap => write!(f, "reward_cap must be greater than zero"),
            Self::InvalidRewardRatio {
                reward_num,
                reward_den,
            } => write!(
                f,
                "reward ratio must satisfy 0 < reward_num < reward_den (got {reward_num}/{reward_den})"
            ),
            Self::UnsupportedDescendantBlockVersion(version) => {
                write!(f, "descendant_block_version must be 1 (got {version})")
            }
            Self::GenesisHashMismatch { expected, actual } => write!(
                f,
                "genesis_hash mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual)
            ),
            Self::NetworkIdMismatch { expected, actual } => write!(
                f,
                "network_id mismatch: expected {}, got {}",
                hex::encode(expected),
                hex::encode(actual)
            ),
        }
    }
}

impl std::error::Error for ProfileError {}

/// Consensus parameters for an experimental HELM network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkProfile {
    /// Human-readable profile name, bound into the network identity.
    pub name: String,
    /// Amount placed in the Genesis LUTXO.
    pub initial_supply: u64,
    /// Initial Mask placed in the Genesis LUTXO.
    pub initial_mask: Hash,
    /// Maximum allowed successor Mask Difficulty.
    pub max_difficulty: u16,
    /// Maximum allowed Difficulty increase from one Block to the next.
    pub max_increase: u16,
    /// Reward Curve asymptotic cap `R(infinity)`.
    pub reward_cap: u64,
    /// Reward Curve recurrence numerator (per-Difficulty gap multiplier).
    pub reward_num: u16,
    /// Reward Curve recurrence denominator.
    pub reward_den: u16,
    /// Required Block Version for non-Genesis Blocks.
    pub descendant_block_version: Version,
    /// Script-visible supply semantics.
    pub supply_semantics: SupplySemantics,
    /// Derived hash of the pinned Genesis Block Header.
    pub genesis_hash: Hash,
    /// Derived identity of the complete profile.
    pub network_id: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileInput {
    name: String,
    initial_supply: u64,
    initial_mask: String,
    max_difficulty: u16,
    max_increase: u16,
    reward_cap: u64,
    reward_num: u16,
    reward_den: u16,
    descendant_block_version: u8,
    supply_semantics: SupplySemantics,
}

#[derive(Serialize)]
struct ProfileOutput<'a> {
    name: &'a str,
    initial_supply: u64,
    initial_mask: String,
    max_difficulty: u16,
    max_increase: u16,
    reward_cap: u64,
    reward_num: u16,
    reward_den: u16,
    descendant_block_version: u8,
    supply_semantics: SupplySemantics,
}

/// Canonical JSON for the published `helm-revised-pilot-v1` profile.
pub const PILOT_PROFILE_JSON: &str = r#"{
  "name": "helm-revised-pilot-v1",
  "initial_supply": 1000000,
  "initial_mask": "0f00000000000000000000000000000000000000000000000000000000000000",
  "max_difficulty": 16,
  "max_increase": 2,
  "reward_cap": 100000,
  "reward_num": 61,
  "reward_den": 64,
  "descendant_block_version": 1,
  "supply_semantics": "outside_mint_pool"
}"#;

impl NetworkProfile {
    /// Returns the published pilot profile.
    pub fn pilot() -> Self {
        let mut profile = Self {
            name: "helm-revised-pilot-v1".to_string(),
            initial_supply: 1_000_000,
            initial_mask: pilot_initial_mask(),
            max_difficulty: 16,
            max_increase: 2,
            reward_cap: 100_000,
            reward_num: 61,
            reward_den: 64,
            descendant_block_version: Version::ONE,
            supply_semantics: SupplySemantics::OutsideMintPool,
            genesis_hash: [0; 32],
            network_id: [0; 32],
        };
        profile.recompute_identity();
        debug_assert!(profile.verify_profile().is_ok());
        profile
    }

    /// Parse and validate a profile from consensus-input JSON.
    pub fn from_json(json: &str) -> Result<Self, ProfileError> {
        let input: ProfileInput =
            serde_json::from_str(json).map_err(|err| ProfileError::InvalidJson(err.to_string()))?;
        let mask_hex = input.initial_mask.trim_start_matches("0x");
        let initial_mask = hex::decode_to_array(mask_hex)
            .map_err(|err| ProfileError::InvalidInitialMask(err.to_string()))?;
        let mut profile = Self {
            name: input.name,
            initial_supply: input.initial_supply,
            initial_mask,
            max_difficulty: input.max_difficulty,
            max_increase: input.max_increase,
            reward_cap: input.reward_cap,
            reward_num: input.reward_num,
            reward_den: input.reward_den,
            descendant_block_version: Version(input.descendant_block_version),
            supply_semantics: input.supply_semantics,
            genesis_hash: [0; 32],
            network_id: [0; 32],
        };
        profile.validate_parameters()?;
        profile.recompute_identity();
        profile.verify_profile()?;
        Ok(profile)
    }

    /// Serialize the consensus-input view accepted by [`Self::from_json`].
    pub fn to_json_pretty(&self) -> Result<String, ProfileError> {
        serde_json::to_string_pretty(&ProfileOutput {
            name: &self.name,
            initial_supply: self.initial_supply,
            initial_mask: hex::encode(self.initial_mask),
            max_difficulty: self.max_difficulty,
            max_increase: self.max_increase,
            reward_cap: self.reward_cap,
            reward_num: self.reward_num,
            reward_den: self.reward_den,
            descendant_block_version: self.descendant_block_version.inner(),
            supply_semantics: self.supply_semantics,
        })
        .map_err(|err| ProfileError::InvalidJson(err.to_string()))
    }

    /// Validate parameter bounds and derived identity fields.
    pub fn verify_profile(&self) -> Result<(), ProfileError> {
        self.validate_parameters()?;
        let expected_genesis = self.derived_genesis_hash();
        if self.genesis_hash != expected_genesis {
            return Err(ProfileError::GenesisHashMismatch {
                expected: expected_genesis,
                actual: self.genesis_hash,
            });
        }
        let expected_network = self.derived_network_id(&expected_genesis);
        if self.network_id != expected_network {
            return Err(ProfileError::NetworkIdMismatch {
                expected: expected_network,
                actual: self.network_id,
            });
        }
        Ok(())
    }

    fn validate_parameters(&self) -> Result<(), ProfileError> {
        if self.name.is_empty() {
            return Err(ProfileError::EmptyName);
        }
        if self.name.len() > u16::MAX as usize {
            return Err(ProfileError::NameTooLong);
        }
        if self.initial_supply == 0 {
            return Err(ProfileError::ZeroInitialSupply);
        }
        if self.max_difficulty > 256 {
            return Err(ProfileError::MaxDifficultyTooLarge(self.max_difficulty));
        }
        let initial_difficulty = mask_difficulty(&self.initial_mask);
        if initial_difficulty > self.max_difficulty as u32 {
            return Err(ProfileError::InitialMaskTooDifficult {
                difficulty: initial_difficulty,
                max_difficulty: self.max_difficulty,
            });
        }
        if self.max_increase > self.max_difficulty || self.max_increase > 256 {
            return Err(ProfileError::MaxIncreaseTooLarge {
                max_increase: self.max_increase,
                max_difficulty: self.max_difficulty,
            });
        }
        if self.reward_cap == 0 {
            return Err(ProfileError::ZeroRewardCap);
        }
        if self.reward_num == 0 || self.reward_num >= self.reward_den {
            return Err(ProfileError::InvalidRewardRatio {
                reward_num: self.reward_num,
                reward_den: self.reward_den,
            });
        }
        if self.descendant_block_version != Version::ONE {
            return Err(ProfileError::UnsupportedDescendantBlockVersion(
                self.descendant_block_version.inner(),
            ));
        }
        Ok(())
    }

    /// Reward Curve `R(d)` with deterministic floor rounding.
    ///
    /// `R(0) = 0`; each additional Difficulty bit multiplies the remaining gap
    /// to `reward_cap` by `reward_num / reward_den`, rounded down.
    pub fn reward(&self, difficulty: u16) -> u64 {
        let mut gap = self.reward_cap as u128;
        for _ in 0..difficulty {
            gap = (gap * self.reward_num as u128) / self.reward_den as u128;
        }
        self.reward_cap - gap as u64
    }

    /// Construct the pinned Genesis Block from the consensus parameters.
    pub fn genesis_block(&self) -> Block {
        let mut block = Block::new(Version::ONE, [0; 32]);
        let tx = Transaction::new(
            vec![],
            vec![Output::new_v0(
                self.initial_supply,
                &self.initial_mask,
                &[0; 32],
            )],
        );
        block.transactions.push(tx);
        block
    }

    /// Hash of the pinned Genesis Block Header.
    pub fn derived_genesis_hash(&self) -> Hash {
        self.genesis_block().header().hash()
    }

    fn canonical_bytes_with_genesis(&self, genesis_hash: &Hash) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(
            PROFILE_DOMAIN.len() + 2 + self.name.len() + 8 + 32 + 2 + 2 + 8 + 2 + 2 + 1 + 1 + 32,
        );
        bytes.extend_from_slice(PROFILE_DOMAIN);
        bytes.extend_from_slice(&(self.name.len() as u16).to_be_bytes());
        bytes.extend_from_slice(self.name.as_bytes());
        bytes.extend_from_slice(&self.initial_supply.to_be_bytes());
        bytes.extend_from_slice(&self.initial_mask);
        bytes.extend_from_slice(&self.max_difficulty.to_be_bytes());
        bytes.extend_from_slice(&self.max_increase.to_be_bytes());
        bytes.extend_from_slice(&self.reward_cap.to_be_bytes());
        bytes.extend_from_slice(&self.reward_num.to_be_bytes());
        bytes.extend_from_slice(&self.reward_den.to_be_bytes());
        bytes.push(self.descendant_block_version.inner());
        bytes.push(self.supply_semantics.code());
        bytes.extend_from_slice(genesis_hash);
        bytes
    }

    /// Canonical profile bytes used to derive `network_id`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.canonical_bytes_with_genesis(&self.genesis_hash)
    }

    fn derived_network_id(&self, genesis_hash: &Hash) -> Hash {
        Blake2s256::digest(self.canonical_bytes_with_genesis(genesis_hash)).into()
    }

    fn recompute_identity(&mut self) {
        let genesis_hash = self.derived_genesis_hash();
        self.genesis_hash = genesis_hash;
        self.network_id = self.derived_network_id(&genesis_hash);
    }
}

fn pilot_initial_mask() -> Hash {
    let mut mask = [0u8; 32];
    mask[0] = 0x0f;
    mask
}

/// Cached pilot profile for convenience callers that do not need mutability.
pub fn pilot_profile() -> &'static NetworkProfile {
    static PILOT: OnceLock<NetworkProfile> = OnceLock::new();
    PILOT.get_or_init(NetworkProfile::pilot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alternate_json(mut update: impl FnMut(&mut serde_json::Value)) -> String {
        let mut value: serde_json::Value = serde_json::from_str(PILOT_PROFILE_JSON).unwrap();
        update(&mut value);
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn pilot_profile_matches_published_json_and_vectors() {
        let profile = NetworkProfile::pilot();
        assert_eq!(profile.verify_profile(), Ok(()));
        assert_eq!(profile.to_json_pretty().unwrap(), PILOT_PROFILE_JSON);

        let parsed = NetworkProfile::from_json(PILOT_PROFILE_JSON).unwrap();
        assert_eq!(parsed, profile);
        assert_eq!(parsed.genesis_hash, profile.genesis_hash);
        assert_eq!(parsed.network_id, profile.network_id);

        let genesis = profile.genesis_block();
        assert_eq!(genesis.version, Version::ONE);
        assert_eq!(genesis.prev_block_hash, [0; 32]);
        assert_eq!(genesis.transactions.len(), 1);
        let tx = &genesis.transactions[0];
        assert!(tx.inputs.is_empty());
        assert_eq!(tx.outputs.len(), 1);
        let lead = &tx.outputs[0];
        assert_eq!(lead.version, Version::ZERO);
        assert_eq!(lead.amount, 1_000_000);
        assert_eq!(lead.data, profile.initial_mask);
        assert_eq!(lead.commitment, [0; 32]);
        assert_eq!(
            hex::encode(tx.hash()),
            "ec641ac1d33c6e76a9fbaa21954ef0760531e46db93cc116e80f5d4e79efeaf6"
        );
        assert_eq!(
            hex::encode(genesis.header().hash()),
            "a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc"
        );
        assert_eq!(profile.genesis_hash, genesis.header().hash());
        assert_eq!(
            hex::encode(profile.network_id),
            "1dc7e959721e15baab59554736bcb39341512a958c1256af31647210ee0c0296"
        );
        assert_eq!(pilot_profile(), &profile);
    }

    #[test]
    fn pilot_reward_curve_matches_published_vectors() {
        let profile = NetworkProfile::pilot();
        let vectors = [
            (0, 0),
            (1, 4688),
            (2, 9156),
            (4, 17474),
            (8, 31896),
            (12, 43798),
            (16, 53620),
            (24, 68415),
            (32, 78490),
            (48, 90027),
            (64, 95380),
            (128, 99797),
            (188, 100000),
            (256, 100000),
        ];
        for (difficulty, reward) in vectors {
            assert_eq!(
                profile.reward(difficulty),
                reward,
                "reward at difficulty {difficulty}"
            );
        }
        for difficulty in 1..=256u16 {
            let reward = profile.reward(difficulty);
            if difficulty < 188 {
                assert!(reward > profile.reward(difficulty - 1));
            } else {
                assert_eq!(reward, 100_000);
            }
        }
    }

    #[test]
    fn profile_json_rejects_unknown_fields_and_invalid_json() {
        let unknown = alternate_json(|value| {
            value["extra"] = serde_json::json!(true);
        });
        assert!(matches!(
            NetworkProfile::from_json(&unknown),
            Err(ProfileError::InvalidJson(_))
        ));
        assert!(matches!(
            NetworkProfile::from_json("{"),
            Err(ProfileError::InvalidJson(_))
        ));
        let derived_field = alternate_json(|value| {
            value["network_id"] = serde_json::json!(hex::encode([1u8; 32]));
        });
        assert!(matches!(
            NetworkProfile::from_json(&derived_field),
            Err(ProfileError::InvalidJson(_))
        ));
    }

    #[test]
    fn profile_validation_rejects_each_invalid_bound() {
        let cases: Vec<(String, ProfileError)> = vec![
            (
                alternate_json(|v| v["name"] = serde_json::json!("")),
                ProfileError::EmptyName,
            ),
            (
                alternate_json(|v| v["initial_supply"] = serde_json::json!(0)),
                ProfileError::ZeroInitialSupply,
            ),
            (
                alternate_json(|v| v["initial_mask"] = serde_json::json!("zz")),
                ProfileError::InvalidInitialMask("Invalid string length".to_string()),
            ),
            (
                alternate_json(|v| v["initial_mask"] = serde_json::json!(format!("ffffff{}", "00".repeat(29)))),
                ProfileError::InitialMaskTooDifficult {
                    difficulty: 24,
                    max_difficulty: 16,
                },
            ),
            (
                alternate_json(|v| v["max_difficulty"] = serde_json::json!(257)),
                ProfileError::MaxDifficultyTooLarge(257),
            ),
            (
                alternate_json(|v| v["max_increase"] = serde_json::json!(17)),
                ProfileError::MaxIncreaseTooLarge {
                    max_increase: 17,
                    max_difficulty: 16,
                },
            ),
            (
                alternate_json(|v| v["reward_cap"] = serde_json::json!(0)),
                ProfileError::ZeroRewardCap,
            ),
            (
                alternate_json(|v| {
                    v["reward_num"] = serde_json::json!(0);
                }),
                ProfileError::InvalidRewardRatio {
                    reward_num: 0,
                    reward_den: 64,
                },
            ),
            (
                alternate_json(|v| {
                    v["reward_num"] = serde_json::json!(64);
                }),
                ProfileError::InvalidRewardRatio {
                    reward_num: 64,
                    reward_den: 64,
                },
            ),
            (
                alternate_json(|v| v["descendant_block_version"] = serde_json::json!(2)),
                ProfileError::UnsupportedDescendantBlockVersion(2),
            ),
            (
                alternate_json(|v| v["supply_semantics"] = serde_json::json!("historical")),
                ProfileError::InvalidJson(
                    "unknown variant `historical`, expected `outside_mint_pool` at line 11 column 29"
                        .to_string(),
                ),
            ),
        ];

        for (json, expected) in cases {
            let err = NetworkProfile::from_json(&json).unwrap_err();
            if let ProfileError::InvalidJson(_) = expected {
                assert!(matches!(err, ProfileError::InvalidJson(_)), "{err:?}");
            } else if let ProfileError::InvalidInitialMask(_) = expected {
                assert!(
                    matches!(err, ProfileError::InvalidInitialMask(_)),
                    "{err:?}"
                );
            } else {
                assert_eq!(err, expected, "for {json}");
            }
        }
    }

    #[test]
    fn verify_profile_rejects_mismatched_derived_fields() {
        let mut profile = NetworkProfile::pilot();
        profile.genesis_hash = [1; 32];
        assert!(matches!(
            profile.verify_profile(),
            Err(ProfileError::GenesisHashMismatch { .. })
        ));

        let mut profile = NetworkProfile::pilot();
        profile.network_id = [2; 32];
        assert!(matches!(
            profile.verify_profile(),
            Err(ProfileError::NetworkIdMismatch { .. })
        ));
    }

    #[test]
    fn alternate_profiles_get_distinct_identity_and_curve() {
        let pilot = NetworkProfile::pilot();
        let alternate = NetworkProfile::from_json(&alternate_json(|value| {
            value["name"] = serde_json::json!("helm-revised-alt-v1");
            value["reward_cap"] = serde_json::json!(50_000);
        }))
        .unwrap();
        assert_ne!(alternate.network_id, pilot.network_id);
        assert_ne!(alternate.reward(16), pilot.reward(16));

        // Same Genesis, different non-Genesis parameter still changes identity.
        let same_genesis = NetworkProfile::from_json(&alternate_json(|value| {
            value["max_increase"] = serde_json::json!(1);
        }))
        .unwrap();
        assert_eq!(same_genesis.genesis_hash, pilot.genesis_hash);
        assert_ne!(same_genesis.network_id, pilot.network_id);

        let initial_mask_case = alternate_json(|value| {
            value["initial_mask"] = serde_json::json!(
                "ffffff0000000000000000000000000000000000000000000000000000000000"
            );
        });
        assert!(matches!(
            NetworkProfile::from_json(&initial_mask_case),
            Err(ProfileError::InitialMaskTooDifficult {
                difficulty: 24,
                max_difficulty: 16
            })
        ));
    }

    #[test]
    fn canonical_bytes_encode_fields_in_documented_order() {
        let profile = NetworkProfile::pilot();
        let bytes = profile.canonical_bytes();
        assert!(bytes.starts_with(PROFILE_DOMAIN));
        let offset = PROFILE_DOMAIN.len();
        assert_eq!(
            &bytes[offset..offset + 2],
            &(profile.name.len() as u16).to_be_bytes()
        );
        let name_start = offset + 2;
        assert_eq!(
            &bytes[name_start..name_start + profile.name.len()],
            profile.name.as_bytes()
        );
        assert_eq!(
            Blake2s256::digest(&bytes).as_slice(),
            profile.network_id.as_slice()
        );
    }
}
