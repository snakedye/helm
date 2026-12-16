//! Network profiles: consensus parameters, Reward Curve, pinned
//! Genesis construction, and derived network identity.

use std::fmt;

use blake2::{Blake2s256, Digest};
use const_hex as hex;
use serde::{Deserialize, Serialize};

use crate::{Block, Hash, Transaction, Version, mask_difficulty, transaction::Output};

/// Canonical domain separator for profile identity bytes.
pub const PROFILE_DOMAIN: &[u8] = b"helm.revised.network-profile.v2";

// Fixed profile encodings for the supply opcodes.
const SUPPLY_MARKER: &str = "outside_mint_pool";
const SUPPLY_MARKER_BYTE: u8 = 1;

/// Errors from parsing or validating a [`NetworkProfile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileError {
    /// The JSON document could not be parsed or contained unknown fields.
    InvalidJson(String),
    /// The initial Mask was not exactly 32 hex-encoded bytes.
    InvalidInitialMask(String),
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
    /// Descendants must use Block Version 1.
    UnsupportedDescendantBlockVersion(u8),
    /// The stored Genesis hash does not match the canonical Genesis parameters.
    GenesisHashMismatch { expected: Hash, actual: Hash },
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(err) => write!(f, "invalid profile JSON: {err}"),
            Self::InvalidInitialMask(err) => write!(f, "invalid initial_mask: {err}"),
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
        }
    }
}

impl std::error::Error for ProfileError {}

/// Consensus inputs for constructing a [`NetworkProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkProfileParams {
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
}

/// A validated HELM network profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkProfile {
    parameters: NetworkProfileParams,
    genesis_hash: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileInput {
    initial_supply: u64,
    initial_mask: String,
    max_difficulty: u16,
    max_increase: u16,
    reward_cap: u64,
    reward_num: u16,
    reward_den: u16,
    descendant_block_version: u8,
    #[serde(
        rename = "supply_semantics",
        deserialize_with = "deserialize_supply_marker"
    )]
    _supply_marker: (),
}

fn deserialize_supply_marker<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<(), D::Error> {
    let marker = String::deserialize(deserializer)?;
    if marker == SUPPLY_MARKER {
        Ok(())
    } else {
        Err(serde::de::Error::unknown_variant(&marker, &[SUPPLY_MARKER]))
    }
}

#[derive(Serialize)]
struct ProfileOutput {
    initial_supply: u64,
    initial_mask: String,
    max_difficulty: u16,
    max_increase: u16,
    reward_cap: u64,
    reward_num: u16,
    reward_den: u16,
    descendant_block_version: u8,
    supply_semantics: &'static str,
}

impl Default for NetworkProfile {
    /// The HELM network compiled into the node.
    fn default() -> Self {
        Self::from_json(include_str!("../network.json")).expect("valid built-in HELM profile")
    }
}

impl NetworkProfile {
    /// Validate consensus parameters and pin their Genesis Block Header hash.
    pub fn new(parameters: NetworkProfileParams) -> Result<Self, ProfileError> {
        parameters.validate()?;
        let genesis_hash = parameters.genesis_block().header().hash();
        Ok(Self {
            parameters,
            genesis_hash,
        })
    }

    /// Small, distinct network used for bounded-difficulty and isolation tests.
    pub fn pilot() -> Self {
        Self::new(NetworkProfileParams {
            initial_supply: 1_000_000,
            initial_mask: pilot_initial_mask(),
            max_difficulty: 16,
            max_increase: 2,
            reward_cap: 100_000,
            reward_num: 61,
            reward_den: 64,
            descendant_block_version: Version::ONE,
        })
        .expect("valid built-in pilot profile")
    }

    /// Parse and validate a profile from consensus-input JSON.
    pub fn from_json(json: &str) -> Result<Self, ProfileError> {
        let input: ProfileInput =
            serde_json::from_str(json).map_err(|err| ProfileError::InvalidJson(err.to_string()))?;
        let mask_hex = input.initial_mask.trim_start_matches("0x");
        let initial_mask = hex::decode_to_array(mask_hex)
            .map_err(|err| ProfileError::InvalidInitialMask(err.to_string()))?;
        Self::new(NetworkProfileParams {
            initial_supply: input.initial_supply,
            initial_mask,
            max_difficulty: input.max_difficulty,
            max_increase: input.max_increase,
            reward_cap: input.reward_cap,
            reward_num: input.reward_num,
            reward_den: input.reward_den,
            descendant_block_version: Version(input.descendant_block_version),
        })
    }

    /// Read the validated consensus parameters.
    pub fn parameters(&self) -> &NetworkProfileParams {
        &self.parameters
    }

    /// Return the pinned Genesis Block Header hash.
    pub fn genesis_hash(&self) -> Hash {
        self.genesis_hash
    }

    /// Serialize the consensus-input view accepted by [`Self::from_json`].
    pub fn to_json_pretty(&self) -> Result<String, ProfileError> {
        let parameters = self.parameters();
        serde_json::to_string_pretty(&ProfileOutput {
            initial_supply: parameters.initial_supply,
            initial_mask: hex::encode(parameters.initial_mask),
            max_difficulty: parameters.max_difficulty,
            max_increase: parameters.max_increase,
            reward_cap: parameters.reward_cap,
            reward_num: parameters.reward_num,
            reward_den: parameters.reward_den,
            descendant_block_version: parameters.descendant_block_version.inner(),
            supply_semantics: SUPPLY_MARKER,
        })
        .map_err(|err| ProfileError::InvalidJson(err.to_string()))
    }

    /// Validate parameter bounds and the pinned Genesis hash.
    pub fn verify_profile(&self) -> Result<(), ProfileError> {
        self.parameters.validate()?;
        let expected_genesis = self.derived_genesis_hash();
        if self.genesis_hash != expected_genesis {
            return Err(ProfileError::GenesisHashMismatch {
                expected: expected_genesis,
                actual: self.genesis_hash,
            });
        }
        Ok(())
    }

    /// Reward Curve `R(d)` with deterministic floor rounding.
    ///
    /// `R(0) = 0`; each additional Difficulty bit multiplies the remaining gap
    /// to `reward_cap` by `reward_num / reward_den`, rounded down.
    pub fn reward(&self, difficulty: u16) -> u64 {
        let parameters = self.parameters();
        let mut gap = parameters.reward_cap as u128;
        for _ in 0..difficulty {
            gap = (gap * parameters.reward_num as u128) / parameters.reward_den as u128;
        }
        parameters.reward_cap - gap as u64
    }

    /// Construct the pinned Genesis Block from the consensus parameters.
    pub fn genesis_block(&self) -> Block {
        self.parameters.genesis_block()
    }

    /// Recompute the pinned Genesis Block Header hash from the parameters.
    pub fn derived_genesis_hash(&self) -> Hash {
        self.genesis_block().header().hash()
    }

    /// Canonical profile bytes, including the pinned Genesis hash.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let parameters = self.parameters();
        let mut bytes =
            Vec::with_capacity(PROFILE_DOMAIN.len() + 8 + 32 + 2 + 2 + 8 + 2 + 2 + 1 + 1 + 32);
        bytes.extend_from_slice(PROFILE_DOMAIN);
        bytes.extend_from_slice(&parameters.initial_supply.to_be_bytes());
        bytes.extend_from_slice(&parameters.initial_mask);
        bytes.extend_from_slice(&parameters.max_difficulty.to_be_bytes());
        bytes.extend_from_slice(&parameters.max_increase.to_be_bytes());
        bytes.extend_from_slice(&parameters.reward_cap.to_be_bytes());
        bytes.extend_from_slice(&parameters.reward_num.to_be_bytes());
        bytes.extend_from_slice(&parameters.reward_den.to_be_bytes());
        bytes.push(parameters.descendant_block_version.inner());
        bytes.push(SUPPLY_MARKER_BYTE);
        bytes.extend_from_slice(&self.genesis_hash);
        bytes
    }

    /// Compute the Network Identity from the consensus parameters.
    pub fn network_id(&self) -> Hash {
        Blake2s256::digest(self.canonical_bytes()).into()
    }
}

impl NetworkProfileParams {
    fn validate(&self) -> Result<(), ProfileError> {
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
        if self.max_increase > self.max_difficulty {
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

    fn genesis_block(&self) -> Block {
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
}

fn pilot_initial_mask() -> Hash {
    let mut mask = [0u8; 32];
    mask[0] = 0x0f;
    mask
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alternate_json(mut update: impl FnMut(&mut serde_json::Value)) -> String {
        let json = NetworkProfile::pilot().to_json_pretty().unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        update(&mut value);
        serde_json::to_string(&value).unwrap()
    }

    #[test]
    fn default_network_matches_consensus_vectors() {
        let profile = NetworkProfile::default();
        assert_eq!(profile.verify_profile(), Ok(()));
        assert_eq!(profile.parameters().initial_supply, u64::MAX);
        assert_eq!(profile.parameters().max_difficulty, 256);
        assert_eq!(
            hex::encode(profile.genesis_hash()),
            "77a082128134c5cdd35059ff6a17b3f60199d0f6e7a9c3485d0dc68d4c77d05f"
        );
        assert_eq!(
            hex::encode(profile.network_id()),
            "5fb5ddf274aac2ed9502a96d6ecf33d758ad015f267f2755c4e052bf16184253"
        );
        for (difficulty, reward) in [(0, 0), (4, 1_747_237), (16, 5_361_289), (256, 9_999_964)] {
            assert_eq!(profile.reward(difficulty), reward);
        }
    }

    #[test]
    fn pilot_profile_round_trips_and_matches_vectors() {
        let profile = NetworkProfile::pilot();
        assert_eq!(profile.verify_profile(), Ok(()));
        let json = profile.to_json_pretty().unwrap();
        let parsed = NetworkProfile::from_json(&json).unwrap();
        assert_eq!(parsed, profile);
        assert_eq!(parsed.genesis_hash(), profile.genesis_hash());
        assert_eq!(parsed.network_id(), profile.network_id());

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
        assert_eq!(lead.data, profile.parameters().initial_mask);
        assert_eq!(lead.commitment, [0; 32]);
        assert_eq!(
            hex::encode(tx.hash()),
            "ec641ac1d33c6e76a9fbaa21954ef0760531e46db93cc116e80f5d4e79efeaf6"
        );
        assert_eq!(
            hex::encode(genesis.header().hash()),
            "a8d58ddd62444c14a036b3a1d33d97b4f7e82f6abb808835905ccbf51aa36afc"
        );
        assert_eq!(profile.genesis_hash(), genesis.header().hash());
        assert_eq!(
            hex::encode(profile.network_id()),
            "c3658bd0684dac6d3d837d8bca0ad2f4143d0b7348a1bce30b0cec59644d2a47"
        );
    }

    #[test]
    fn pilot_reward_curve_matches_vectors() {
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
            value["name"] = serde_json::json!("test-network");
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
    fn verify_profile_rejects_mismatched_genesis_hash() {
        let profile = NetworkProfile {
            genesis_hash: [1; 32],
            ..NetworkProfile::pilot()
        };
        assert!(matches!(
            profile.verify_profile(),
            Err(ProfileError::GenesisHashMismatch { .. })
        ));
    }

    #[test]
    fn alternate_profiles_get_distinct_identity_and_curve() {
        let pilot = NetworkProfile::pilot();
        let alternate = NetworkProfile::from_json(&alternate_json(|value| {
            value["reward_cap"] = serde_json::json!(50_000);
        }))
        .unwrap();
        assert_ne!(alternate.network_id(), pilot.network_id());
        assert_ne!(alternate.reward(16), pilot.reward(16));

        // Same Genesis, different non-Genesis parameter still changes identity.
        let same_genesis = NetworkProfile::new(NetworkProfileParams {
            max_increase: 1,
            ..*pilot.parameters()
        })
        .unwrap();
        assert_eq!(same_genesis.genesis_hash(), pilot.genesis_hash());
        assert_ne!(same_genesis.network_id(), pilot.network_id());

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
            &bytes[offset..offset + 8],
            &profile.parameters().initial_supply.to_be_bytes()
        );
        assert_eq!(
            &bytes[offset + 8..offset + 40],
            &profile.parameters().initial_mask
        );
        assert_eq!(
            Blake2s256::digest(&bytes).as_slice(),
            profile.network_id().as_slice()
        );
    }
}
