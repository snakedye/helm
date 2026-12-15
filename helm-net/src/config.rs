/*!
Configuration loader for the network node.

Use `Config::from_env()` to construct a configuration from environment variables or a `.env` file.
*/

use std::env;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use const_hex as hex;
use helm_core::{Hash, NetworkProfile, Output, OutputId, PublicKey};
use libp2p::identity::ed25519::{Keypair, SecretKey};

/// Policy for how much of the solved-Difficulty Reward Curve allowance a miner
/// draws from the Mint Pool in each Block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PoolDrawPolicy {
    /// Draw the full permitted reward (capped by the live Mint Pool).
    #[default]
    Max,
    /// Draw nothing; return any Fees or ordinary inputs to the pool.
    None,
    /// Draw this percentage of the permitted reward.
    Percent(u64),
    /// Draw this literal amount, capped by the permitted reward and pool.
    Literal(u64),
}

/// Default number of blocks to fetch in a single synchronization chunk when not provided.
const DEFAULT_BLOCK_CHUNK_SIZE: usize = 16;

/// Error type for config parsing issues.
#[derive(Debug)]
pub struct ConfigError {
    /// The environment variable that caused the error.
    pub var: &'static str,
    /// A description of what went wrong.
    pub message: String,
}

impl ConfigError {
    fn new(var: &'static str, message: impl Into<String>) -> Self {
        Self {
            var,
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "var ({}) {}", self.var, self.message)
    }
}

impl Error for ConfigError {}

/// Read an environment variable, returning `None` when unset or empty.
/// The returned value is always trimmed.
fn env_var(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse an environment variable as `T`, naming the expected type in errors.
fn parse_env<T>(name: &'static str, kind: &str) -> Result<Option<T>, ConfigError>
where
    T: std::str::FromStr,
    T::Err: fmt::Display,
{
    env_var(name)
        .map(|value| {
            value
                .parse::<T>()
                .map_err(|err| ConfigError::new(name, format!("invalid {kind}: {err}")))
        })
        .transpose()
}

/// The configuration consumed by the HTTP API layer.
#[derive(Clone)]
pub struct ApiConfig {
    /// Address the HTTP API binds to. Loopback by default.
    pub bind: IpAddr,
    /// TCP port for the HTTP API.
    pub port: u16,
    /// Allowed CORS origins. Empty disables CORS.
    pub cors_origins: Vec<String>,
    /// Fixed-window requests per minute per client IP. `0` disables.
    pub rate_limit_per_min: u32,
    /// Maximum request body size in bytes.
    pub max_body_bytes: usize,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
}

impl fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiConfig")
            .field("bind", &self.bind)
            .field("port", &self.port)
            .field("cors_origins", &self.cors_origins)
            .field("rate_limit_per_min", &self.rate_limit_per_min)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// The configuration of an [`crate::EuppNode`].
#[derive(Clone)]
pub struct Config {
    /// Optional TCP port for the HTTP API.
    ///
    /// Environment variable: `HELM_API_PORT`
    pub api_port: Option<u16>,

    /// Optional TCP port for libp2p peer-to-peer communication.
    /// When not set, the OS assigns a random available port.
    ///
    /// Environment variable: `HELM_P2P_PORT`
    pub p2p_port: Option<u16>,

    /// Raw 32 bytes of the ed25519 secret key.
    ///
    /// The environment value should be a hex-encoded 32-byte secret (64 hex chars).
    pub secret_key: [u8; 32],

    /// Optional switch that enables the revised node mining loop when set.
    /// Successor Difficulty is selected by `HELM_MINING_NEXT_MASK` or inherited
    /// from the parent Mask; this number is not used as a Mask.
    ///
    /// Environment variable: `HELM_MINING_DIFFICULTY`
    pub difficulty: Option<usize>,

    /// When `true`, only mine while the mempool is non-empty; when `false`,
    /// mine continuously. Defaults to `true`.
    ///
    /// Environment variable: `HELM_MINING_LAZY`
    pub lazy: bool,

    /// The number of blocks to fetch in a single synchronization chunk.
    pub block_chunk_size: usize,

    /// Optional path to the indexing database (used by `helm-db`).
    ///
    /// Environment variable: `HELM_INDEX_DB_PATH`
    pub index_db_path: Option<String>,

    /// Path to the block file where all blocks are stored on disk. Startup
    /// requires this full block store on every node.
    ///
    /// Environment variable: `HELM_BLOCK_FILE`
    pub block_file_path: Option<String>,

    /// The gossipsub topic / network name used for peer communication (required).
    ///
    /// Environment variable: `HELM_NETWORK_NAME`
    pub network_name: String,

    /// Optional bootstrap node multiaddr used for initial dialing.
    ///
    /// Environment variable: `HELM_BOOTSTRAP_MULTIADDR`
    pub bootstrap_multiaddr: Option<String>,

    /// Address the HTTP API binds to. Defaults to loopback.
    ///
    /// Environment variable: `HELM_API_BIND`
    pub api_bind: IpAddr,

    /// Allowed CORS origins. Empty disables CORS.
    ///
    /// Environment variable: `HELM_API_CORS_ORIGINS`
    pub api_cors_origins: Vec<String>,

    /// Fixed-window requests per minute per client IP. `0` disables.
    ///
    /// Environment variable: `HELM_API_RATE_LIMIT_PER_MIN`
    pub api_rate_limit_per_min: u32,

    /// Maximum request body size in bytes.
    ///
    /// Environment variable: `HELM_API_MAX_BODY_BYTES`
    pub api_max_body_bytes: usize,

    /// Request timeout in seconds.
    ///
    /// Environment variable: `HELM_API_TIMEOUT_SECS`
    pub api_timeout_secs: u64,

    /// Minimum relay fee rate in units per virtual byte.
    ///
    /// Environment variable: `HELM_MIN_RELAY_FEE_RATE`
    pub min_relay_fee_rate: f64,

    /// Revised network profile selected for this node. Unset selects the
    /// published pilot profile; there is no legacy profile.
    ///
    /// Environment variable: `HELM_NETWORK_PROFILE`
    pub network_profile: NetworkProfile,

    /// Local outbound gossip delay for accepted/mined blocks in milliseconds.
    ///
    /// Environment variable: `HELM_BLOCK_PROPAGATION_DELAY_MS`
    pub block_propagation_delay_ms: u64,

    /// Whether mDNS peer discovery is enabled.
    ///
    /// Environment variable: `HELM_MDNS`
    pub mdns_enabled: bool,

    /// When true, only explicitly configured/dialled peers are used.
    ///
    /// Environment variable: `HELM_PEER_DISCOVERY`
    pub peer_discovery_explicit: bool,

    /// Optional exact successor Mask; omitted inherits the parent Mask.
    ///
    /// Environment variable: `HELM_MINING_NEXT_MASK`
    pub mining_next_mask: Option<Hash>,

    /// Mint Pool draw policy for revised mining templates.
    ///
    /// Environment variable: `HELM_MINING_POOL_DRAW`
    pub mining_pool_draw: PoolDrawPolicy,

    /// Optional Version 2 sponsor Outputs offered as ordinary Inputs.
    ///
    /// Environment variable: `HELM_MINING_SPONSOR_OUTPUTS`
    pub mining_sponsor_outputs: Vec<OutputId>,

    /// Optional explicit ordinary payout Outputs.
    ///
    /// Environment variable: `HELM_MINING_PAYOUTS`
    pub mining_payouts: Option<Vec<Output>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            api_port: None,
            p2p_port: None,
            secret_key: Default::default(),
            difficulty: None,
            lazy: true,
            block_chunk_size: DEFAULT_BLOCK_CHUNK_SIZE,
            index_db_path: None,
            block_file_path: None,
            network_name: String::new(),
            bootstrap_multiaddr: None,
            api_bind: IpAddr::from([127, 0, 0, 1]),
            api_cors_origins: Vec::new(),
            api_rate_limit_per_min: 120,
            api_max_body_bytes: 1_048_576,
            api_timeout_secs: 30,
            min_relay_fee_rate: 1.0,
            network_profile: NetworkProfile::pilot(),
            block_propagation_delay_ms: 0,
            mdns_enabled: true,
            peer_discovery_explicit: false,
            mining_next_mask: None,
            mining_pool_draw: PoolDrawPolicy::Max,
            mining_sponsor_outputs: Vec::new(),
            mining_payouts: None,
        }
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("api_port", &self.api_port)
            .field("p2p_port", &self.p2p_port)
            .field("secret_key", &"<redacted>")
            .field("difficulty", &self.difficulty)
            .field("lazy", &self.lazy)
            .field("block_chunk_size", &self.block_chunk_size)
            .field("index_db_path", &self.index_db_path)
            .field("block_file_path", &self.block_file_path)
            .field("network_name", &self.network_name)
            .field("bootstrap_multiaddr", &self.bootstrap_multiaddr)
            .field("api_bind", &self.api_bind)
            .field("api_cors_origins", &self.api_cors_origins)
            .field("api_rate_limit_per_min", &self.api_rate_limit_per_min)
            .field("api_max_body_bytes", &self.api_max_body_bytes)
            .field("api_timeout_secs", &self.api_timeout_secs)
            .field("min_relay_fee_rate", &self.min_relay_fee_rate)
            .field("network_profile", &self.network_profile.name)
            .field(
                "block_propagation_delay_ms",
                &self.block_propagation_delay_ms,
            )
            .field("mdns_enabled", &self.mdns_enabled)
            .field("peer_discovery_explicit", &self.peer_discovery_explicit)
            .field("mining_next_mask", &self.mining_next_mask)
            .field("mining_pool_draw", &self.mining_pool_draw)
            .field("mining_sponsor_outputs", &self.mining_sponsor_outputs)
            .field("mining_payouts", &self.mining_payouts)
            .finish()
    }
}

impl Config {
    /// Load configuration from environment variables or a `.env` file.
    ///
    /// Recognized environment variables:
    /// - `HELM_API_PORT` - optional HTTP API port (u16)
    /// - `HELM_API_BIND` - HTTP API bind address (defaults to `127.0.0.1`)
    /// - `HELM_API_CORS_ORIGINS` - comma-separated CORS origins (empty disables)
    /// - `HELM_API_RATE_LIMIT_PER_MIN` - per-IP fixed-window rate limit (`0` disables)
    /// - `HELM_API_MAX_BODY_BYTES` - request body limit in bytes
    /// - `HELM_API_TIMEOUT_SECS` - request timeout in seconds
    /// - `HELM_MIN_RELAY_FEE_RATE` - mempool relay floor in units per vbyte
    /// - `HELM_P2P_PORT` - optional libp2p port (u16), OS-assigned if omitted
    /// - `HELM_SECRET_KEY` - required hex-encoded 32-byte ed25519 secret key
    /// - `HELM_MINING_DIFFICULTY` - optional switch that enables the revised mining loop; successor Difficulty comes from `HELM_MINING_NEXT_MASK` or the parent Mask
    /// - `HELM_MINING_LAZY` - optional bool, defaults to `true`; `false` mines even with an empty mempool
    /// - `HELM_BLOCK_CHUNK_SIZE` - optional usize, defaults to 16
    /// - `HELM_INDEX_DB_PATH` - optional path to the indexing database used by `helm-db`
    /// - `HELM_BLOCK_FILE` - required path to the full block store
    /// - `HELM_NETWORK_NAME` - required network name / gossipsub topic
    /// - `HELM_NETWORK_PROFILE` - optional `helm-revised-pilot-v1` (default when unset) or `file:<path>`; `legacy` is rejected
    /// - `HELM_BLOCK_PROPAGATION_DELAY_MS` - optional outbound block gossip delay (default 0)
    /// - `HELM_MDNS` - optional bool (default `true`; harness sets `false`)
    /// - `HELM_PEER_DISCOVERY` - `explicit` limits peers to configured/dialled peers
    /// - `HELM_BOOTSTRAP_MULTIADDR` - optional bootstrap node multiaddr used for initial dialing
    pub fn from_env() -> Result<Self, ConfigError> {
        // Load .env if present, ignore errors
        let _ = dotenv::dotenv();

        let api_port = env_var("HELM_API_PORT")
            .map(|s| {
                s.parse::<u16>()
                    .map_err(|e| ConfigError::new("HELM_API_PORT", format!("invalid u16: {e}")))
            })
            .transpose()?;

        let p2p_port = env_var("HELM_P2P_PORT")
            .map(|s| {
                s.parse::<u16>()
                    .map_err(|e| ConfigError::new("HELM_P2P_PORT", format!("invalid u16: {e}")))
            })
            .transpose()?;

        let mining_difficulty = env_var("HELM_MINING_DIFFICULTY")
            .map(|s| {
                s.parse::<usize>().map_err(|e| {
                    ConfigError::new("HELM_MINING_DIFFICULTY", format!("invalid usize: {e}"))
                })
            })
            .transpose()?;

        let lazy = env_var("HELM_MINING_LAZY")
            .map(|s| match s.to_ascii_lowercase().as_str() {
                "true" | "1" => Ok(true),
                "false" | "0" => Ok(false),
                _ => Err(ConfigError::new(
                    "HELM_MINING_LAZY",
                    format!("invalid bool `{s}` (expected `true` or `false`)"),
                )),
            })
            .transpose()?
            .unwrap_or(true);

        let block_chunk_size = env_var("HELM_BLOCK_CHUNK_SIZE")
            .map(|s| {
                s.parse::<usize>().map_err(|e| {
                    ConfigError::new("HELM_BLOCK_CHUNK_SIZE", format!("invalid usize: {e}"))
                })
            })
            .transpose()?
            .unwrap_or(DEFAULT_BLOCK_CHUNK_SIZE);

        let index_db_path = env_var("HELM_INDEX_DB_PATH");
        let block_file_path = Some(require_block_file_path(env_var("HELM_BLOCK_FILE"))?);

        let network_profile = resolve_network_profile(env_var("HELM_NETWORK_PROFILE").as_deref())?;

        let mdns_requested = env_var("HELM_MDNS")
            .map(|value| parse_bool("HELM_MDNS", &value))
            .transpose()?
            .unwrap_or(true);
        let peer_discovery_explicit = match env_var("HELM_PEER_DISCOVERY").as_deref() {
            None => false,
            Some("explicit") => true,
            Some("mdns" | "auto" | "default") => false,
            Some(other) => {
                return Err(ConfigError::new(
                    "HELM_PEER_DISCOVERY",
                    format!("invalid value `{other}` (expected `explicit`, `mdns`, or `auto`)"),
                ));
            }
        };
        let mdns_enabled = mdns_requested && !peer_discovery_explicit;
        let block_propagation_delay_ms =
            parse_env::<u64>("HELM_BLOCK_PROPAGATION_DELAY_MS", "u64")?.unwrap_or(0);

        let network_name = env_var("HELM_NETWORK_NAME")
            .ok_or_else(|| ConfigError::new("HELM_NETWORK_NAME", "not set"))?;

        let bootstrap_multiaddr = env_var("HELM_BOOTSTRAP_MULTIADDR");

        let api_bind =
            parse_env::<IpAddr>("HELM_API_BIND", "IP")?.unwrap_or(IpAddr::from([127, 0, 0, 1]));

        let api_cors_origins = env_var("HELM_API_CORS_ORIGINS")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|origin| !origin.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let api_rate_limit_per_min =
            parse_env::<u32>("HELM_API_RATE_LIMIT_PER_MIN", "u32")?.unwrap_or(120);

        let api_max_body_bytes =
            parse_env::<usize>("HELM_API_MAX_BODY_BYTES", "usize")?.unwrap_or(1_048_576);
        if !(1024..=16_777_216).contains(&api_max_body_bytes) {
            return Err(ConfigError::new(
                "HELM_API_MAX_BODY_BYTES",
                "must be between 1024 and 16777216",
            ));
        }

        let api_timeout_secs = parse_env::<u64>("HELM_API_TIMEOUT_SECS", "u64")?.unwrap_or(30);
        if !(1..=300).contains(&api_timeout_secs) {
            return Err(ConfigError::new(
                "HELM_API_TIMEOUT_SECS",
                "must be between 1 and 300",
            ));
        }

        let min_relay_fee_rate = parse_env::<f64>("HELM_MIN_RELAY_FEE_RATE", "f64")?.unwrap_or(1.0);
        if !min_relay_fee_rate.is_finite() || min_relay_fee_rate < 0.0 {
            return Err(ConfigError::new(
                "HELM_MIN_RELAY_FEE_RATE",
                "must be a finite value >= 0.0",
            ));
        }

        let mining_next_mask = env_var("HELM_MINING_NEXT_MASK")
            .map(|value| {
                hex::decode_to_array::<_, 32>(value.trim_start_matches("0x")).map_err(|err| {
                    ConfigError::new(
                        "HELM_MINING_NEXT_MASK",
                        format!("invalid 32-byte hex Mask: {err}"),
                    )
                })
            })
            .transpose()?;
        let mining_pool_draw = parse_pool_draw(env_var("HELM_MINING_POOL_DRAW").as_deref())?;
        let mining_sponsor_outputs =
            parse_sponsor_outputs(env_var("HELM_MINING_SPONSOR_OUTPUTS").as_deref())?;
        let mining_payouts = env_var("HELM_MINING_PAYOUTS")
            .map(|value| {
                serde_json::from_str::<Vec<Output>>(&value).map_err(|err| {
                    ConfigError::new(
                        "HELM_MINING_PAYOUTS",
                        format!("invalid JSON Output list: {err}"),
                    )
                })
            })
            .transpose()?;

        let sk_hex = env_var("HELM_SECRET_KEY")
            .or_else(|| env_var("SECRET_KEY"))
            .ok_or_else(|| {
                ConfigError::new("HELM_SECRET_KEY", "hex-encoded 32-byte key not set")
            })?;

        let sk_hex_trimmed = sk_hex.trim_start_matches("0x");

        let secret_key = hex::decode_to_array(sk_hex_trimmed).map_err(|e| {
            ConfigError::new(
                "HELM_SECRET_KEY",
                format!("invalid hex (expected 64 hex chars): {e}"),
            )
        })?;

        Ok(Config {
            api_port,
            p2p_port,
            secret_key,
            difficulty: mining_difficulty,
            lazy,
            block_chunk_size,
            index_db_path,
            block_file_path,
            network_name,
            bootstrap_multiaddr,
            api_bind,
            api_cors_origins,
            api_rate_limit_per_min,
            api_max_body_bytes,
            api_timeout_secs,
            min_relay_fee_rate,
            network_profile,
            block_propagation_delay_ms,
            mdns_enabled,
            peer_discovery_explicit,
            mining_next_mask,
            mining_pool_draw,
            mining_sponsor_outputs,
            mining_payouts,
        })
    }

    /// Retrieve the secret key.
    pub fn secret_key(&self) -> [u8; 32] {
        self.secret_key
    }

    /// Retrieve the public key.
    pub fn public_key(&self) -> PublicKey {
        let sk = SecretKey::try_from_bytes(self.secret_key.clone().as_mut()).unwrap();
        let kp = Keypair::from(sk);
        kp.public().to_bytes()
    }

    /// Convenience: return the effective block chunk size (already present on the struct,
    /// but this method exists for symmetry/clarity).
    pub fn block_chunk_size(&self) -> usize {
        self.block_chunk_size
    }

    /// Optional path to the indexing database (if configured).
    pub fn index_db_path(&self) -> Option<&str> {
        self.index_db_path.as_deref()
    }

    /// Optional path to the block file where blocks are stored (if configured).
    pub fn block_file_path(&self) -> Option<&str> {
        self.block_file_path.as_deref()
    }

    /// The gossipsub topic / network name.
    pub fn network_name(&self) -> &str {
        &self.network_name
    }

    /// Selected revised network profile.
    pub fn network_profile(&self) -> &NetworkProfile {
        &self.network_profile
    }

    /// Network identity used by peer messages.
    pub fn network_id(&self) -> [u8; 32] {
        self.network_profile.network_id
    }

    /// Gossipsub topic, always bound to the selected Network Identity:
    /// `{name}/{network_id_hex}`.
    pub fn gossipsub_topic(&self) -> String {
        format!(
            "{}/{}",
            self.network_name,
            hex::encode(self.network_profile.network_id)
        )
    }
}

fn parse_pool_draw(value: Option<&str>) -> Result<PoolDrawPolicy, ConfigError> {
    let Some(value) = value else {
        return Ok(PoolDrawPolicy::Max);
    };
    match value.to_ascii_lowercase().as_str() {
        "max" => Ok(PoolDrawPolicy::Max),
        "none" => Ok(PoolDrawPolicy::None),
        "75pct" => Ok(PoolDrawPolicy::Percent(75)),
        "50pct" => Ok(PoolDrawPolicy::Percent(50)),
        _ => value
            .parse::<u64>()
            .map(PoolDrawPolicy::Literal)
            .map_err(|err| {
                ConfigError::new(
                    "HELM_MINING_POOL_DRAW",
                    format!(
                        "invalid draw policy `{value}` (expected max, none, 75pct, 50pct, or u64): {err}"
                    ),
                )
            }),
    }
}

fn parse_sponsor_outputs(value: Option<&str>) -> Result<Vec<OutputId>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let (hash, index) = entry.split_once(':').ok_or_else(|| {
                ConfigError::new(
                    "HELM_MINING_SPONSOR_OUTPUTS",
                    format!("invalid `txhash:index` entry `{entry}`"),
                )
            })?;
            let tx_hash =
                hex::decode_to_array::<_, 32>(hash.trim_start_matches("0x")).map_err(|err| {
                    ConfigError::new(
                        "HELM_MINING_SPONSOR_OUTPUTS",
                        format!("invalid transaction hash `{hash}`: {err}"),
                    )
                })?;
            let index = index.parse::<u8>().map_err(|err| {
                ConfigError::new(
                    "HELM_MINING_SPONSOR_OUTPUTS",
                    format!("invalid output index `{index}`: {err}"),
                )
            })?;
            Ok(OutputId::new(tx_hash, index))
        })
        .collect()
}

fn parse_bool(var: &'static str, value: &str) -> Result<bool, ConfigError> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(ConfigError::new(
            var,
            format!("invalid bool `{value}` (expected `true` or `false`)"),
        )),
    }
}

fn require_block_file_path(path: Option<String>) -> Result<String, ConfigError> {
    path.ok_or_else(|| {
        ConfigError::new(
            "HELM_BLOCK_FILE",
            "experimental_network_requires_block_store: HELM_BLOCK_FILE is required",
        )
    })
}

fn resolve_network_profile(selection: Option<&str>) -> Result<NetworkProfile, ConfigError> {
    match selection {
        None => Ok(NetworkProfile::pilot()),
        Some(value) => parse_profile_selection(value),
    }
}

fn parse_profile_selection(value: &str) -> Result<NetworkProfile, ConfigError> {
    match value {
        "helm-revised-pilot-v1" => Ok(NetworkProfile::pilot()),
        "legacy" => Err(ConfigError::new(
            "HELM_NETWORK_PROFILE",
            "legacy profile is not supported; use `helm-revised-pilot-v1` or `file:<path>`",
        )),
        other if other.starts_with("file:") => {
            let path = &other["file:".len()..];
            let contents = std::fs::read_to_string(path).map_err(|err| {
                ConfigError::new(
                    "HELM_NETWORK_PROFILE",
                    format!("cannot read profile file `{path}`: {err}"),
                )
            })?;
            NetworkProfile::from_json(&contents).map_err(|err| {
                ConfigError::new(
                    "HELM_NETWORK_PROFILE",
                    format!("invalid profile file `{path}`: {err}"),
                )
            })
        }
        other => Err(ConfigError::new(
            "HELM_NETWORK_PROFILE",
            format!(
                "unknown profile `{other}` (expected `helm-revised-pilot-v1` or `file:<path>`)"
            ),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn from_env_parses_explicit_discovery_and_disables_mdns() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let values = [
            ("HELM_NETWORK_NAME", "helm-mdns-test".to_string()),
            ("HELM_BLOCK_FILE", "/tmp/helm-mdns-blocks.dat".to_string()),
            ("HELM_SECRET_KEY", hex::encode([9u8; 32])),
            ("HELM_MDNS", "false".to_string()),
            ("HELM_PEER_DISCOVERY", "explicit".to_string()),
        ];
        // SAFETY: serialized by ENV_LOCK.
        unsafe {
            env::remove_var("HELM_NETWORK_PROFILE");
            for (key, value) in &values {
                env::set_var(key, value);
            }
        }
        let config = Config::from_env().unwrap();
        // SAFETY: serialized by ENV_LOCK.
        unsafe {
            for (key, _) in &values {
                env::remove_var(key);
            }
        }
        assert!(!config.mdns_enabled);
        assert!(config.peer_discovery_explicit);
        assert_eq!(config.network_profile(), &NetworkProfile::pilot());
    }

    #[test]
    fn from_env_parses_revised_mining_configuration() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let secret = [7u8; 32];
        let public = helm_core::keypair(&secret).verifying_key().to_bytes();
        let payout = Output::new_v1(500, &public, &[0; 32]);
        let payout_json = serde_json::to_string(&vec![payout]).unwrap();
        let mask = "3f".repeat(1) + &"00".repeat(31);
        let sponsor_hash = "ab".repeat(32);
        let values = [
            ("HELM_NETWORK_NAME", "helm-env-test".to_string()),
            ("HELM_NETWORK_PROFILE", "helm-revised-pilot-v1".to_string()),
            (
                "HELM_BLOCK_FILE",
                "/tmp/helm-env-test-blocks.dat".to_string(),
            ),
            ("HELM_SECRET_KEY", hex::encode(secret)),
            ("HELM_MINING_NEXT_MASK", mask.clone()),
            ("HELM_MINING_POOL_DRAW", "75pct".to_string()),
            ("HELM_MINING_SPONSOR_OUTPUTS", format!("{sponsor_hash}:1")),
            ("HELM_MINING_PAYOUTS", payout_json),
        ];
        // SAFETY: this unit test serializes environment mutation with ENV_LOCK
        // and no other test reads these variables.
        unsafe {
            for (key, value) in &values {
                env::set_var(key, value);
            }
        }
        let config = Config::from_env().unwrap();
        // SAFETY: serialized by ENV_LOCK.
        unsafe {
            for (key, _) in &values {
                env::remove_var(key);
            }
        }
        let mut expected_mask = [0u8; 32];
        expected_mask[0] = 0x3f;
        assert_eq!(config.mining_next_mask, Some(expected_mask));
        assert_eq!(config.mining_pool_draw, PoolDrawPolicy::Percent(75));
        assert_eq!(
            config.mining_sponsor_outputs,
            vec![OutputId::new([0xab; 32], 1)]
        );
        assert_eq!(config.mining_payouts, Some(vec![payout]));
    }

    #[test]
    fn mining_pool_draw_policy_parses_supported_forms() {
        assert_eq!(parse_pool_draw(None).unwrap(), PoolDrawPolicy::Max);
        assert_eq!(parse_pool_draw(Some("max")).unwrap(), PoolDrawPolicy::Max);
        assert_eq!(parse_pool_draw(Some("none")).unwrap(), PoolDrawPolicy::None);
        assert_eq!(
            parse_pool_draw(Some("75pct")).unwrap(),
            PoolDrawPolicy::Percent(75)
        );
        assert_eq!(
            parse_pool_draw(Some("50pct")).unwrap(),
            PoolDrawPolicy::Percent(50)
        );
        assert_eq!(
            parse_pool_draw(Some("1234")).unwrap(),
            PoolDrawPolicy::Literal(1234)
        );
        assert!(parse_pool_draw(Some("sometimes")).is_err());
    }

    #[test]
    fn sponsor_output_list_parses_comma_separated_outpoints() {
        let hash = "ab".repeat(32);
        let parsed = parse_sponsor_outputs(Some(&format!("{hash}:0, 0x{hash}:255"))).unwrap();
        assert_eq!(
            parsed,
            vec![OutputId::new([0xab; 32], 0), OutputId::new([0xab; 32], 255),]
        );
        assert!(parse_sponsor_outputs(Some("bad")).is_err());
        assert!(parse_sponsor_outputs(Some("ab:1")).is_err());
        assert!(parse_sponsor_outputs(Some(&format!("{hash}:999"))).is_err());
    }

    #[test]
    fn default_and_explicit_pilot_configuration_match() {
        let default_profile = resolve_network_profile(None).unwrap();
        let explicit = resolve_network_profile(Some("helm-revised-pilot-v1")).unwrap();
        assert_eq!(default_profile, NetworkProfile::pilot());
        assert_eq!(explicit, default_profile);
        assert_eq!(
            default_profile.genesis_block().header().hash(),
            default_profile.genesis_hash
        );
        assert_eq!(explicit.network_id, default_profile.network_id);

        let config = Config::default();
        assert_eq!(config.network_profile(), &NetworkProfile::pilot());
        assert_eq!(config.network_id(), NetworkProfile::pilot().network_id);
    }

    #[test]
    fn profile_selection_rejects_legacy_and_unknown_names() {
        let legacy = parse_profile_selection("legacy").unwrap_err();
        assert!(
            legacy
                .to_string()
                .contains("legacy profile is not supported")
        );
        let unknown = parse_profile_selection("unknown-profile").unwrap_err();
        assert!(unknown.to_string().contains("unknown profile"));
        assert!(resolve_network_profile(Some("legacy")).is_err());
    }

    #[test]
    fn missing_block_file_fails_configuration() {
        let err = require_block_file_path(None).unwrap_err();
        assert_eq!(err.var, "HELM_BLOCK_FILE");
        assert!(err.to_string().contains("HELM_BLOCK_FILE"));
        assert_eq!(
            require_block_file_path(Some("./blocks.dat".into())).unwrap(),
            "./blocks.dat"
        );
    }

    #[test]
    fn file_profile_selection_validates_json() {
        let path = std::env::temp_dir().join(format!(
            "helm-profile-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, helm_core::network::PILOT_PROFILE_JSON).unwrap();
        let selected = parse_profile_selection(&format!("file:{}", path.display())).unwrap();
        assert_eq!(selected, NetworkProfile::pilot());
        let _ = std::fs::remove_file(&path);

        let alternate_path = std::env::temp_dir().join(format!(
            "helm-profile-alt-test-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let alternate_json = helm_core::network::PILOT_PROFILE_JSON
            .replace("\"max_increase\": 2", "\"max_increase\": 1");
        std::fs::write(&alternate_path, alternate_json).unwrap();
        let alternate =
            parse_profile_selection(&format!("file:{}", alternate_path.display())).unwrap();
        assert_ne!(alternate.network_id, NetworkProfile::pilot().network_id);
        let _ = std::fs::remove_file(&alternate_path);

        assert!(parse_profile_selection("file:/definitely/missing.json").is_err());
    }

    #[test]
    fn peer_topic_always_includes_network_identity() {
        let profile = NetworkProfile::pilot();
        let config = Config {
            network_name: "mesh".into(),
            ..Config::default()
        };
        assert_eq!(
            config.gossipsub_topic(),
            format!("mesh/{}", hex::encode(profile.network_id))
        );
        assert_eq!(config.network_id(), profile.network_id);
        assert!(!config.gossipsub_topic().ends_with('/'));
        assert_ne!(config.gossipsub_topic(), "mesh");
    }
}
