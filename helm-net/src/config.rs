/*!
Configuration loader for the network node.

Use `Config::from_env()` to construct a configuration from environment variables or a `.env` file.
*/

use std::env;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use const_hex as hex;
use helm_core::{NetworkProfile, PublicKey};
use libp2p::identity::ed25519::{Keypair, SecretKey};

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

    /// Optional mining difficulty in bits. When set, mining is enabled
    /// with this many leading zero-bytes required in the solution hash.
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

    /// Optional path to the block file where all blocks are stored on disk.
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

    /// Selected experimental network profile; `None` keeps legacy behavior.
    ///
    /// Environment variable: `HELM_NETWORK_PROFILE`
    pub network_profile: Option<NetworkProfile>,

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
            network_profile: None,
            block_propagation_delay_ms: 0,
            mdns_enabled: true,
            peer_discovery_explicit: false,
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
            .field(
                "network_profile",
                &self.network_profile.as_ref().map(|profile| &profile.name),
            )
            .field(
                "block_propagation_delay_ms",
                &self.block_propagation_delay_ms,
            )
            .field("mdns_enabled", &self.mdns_enabled)
            .field("peer_discovery_explicit", &self.peer_discovery_explicit)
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
    /// - `HELM_MINING_DIFFICULTY` - optional mining difficulty in bits (0–256); enables mining when set
    /// - `HELM_MINING_LAZY` - optional bool, defaults to `true`; `false` mines even with an empty mempool
    /// - `HELM_BLOCK_CHUNK_SIZE` - optional usize, defaults to 16
    /// - `HELM_INDEX_DB_PATH` - optional path to the indexing database used by `helm-db`
    /// - `HELM_BLOCK_FILE` - optional path to the block file where blocks are stored
    /// - `HELM_NETWORK_NAME` - required network name / gossipsub topic
    /// - `HELM_NETWORK_PROFILE` - unset/`legacy`, `helm-revised-pilot-v1`, or `file:<path>`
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
        let block_file_path = env_var("HELM_BLOCK_FILE");

        let network_profile = env_var("HELM_NETWORK_PROFILE")
            .map(|value| parse_profile_selection(&value))
            .transpose()?
            .flatten();
        if network_profile.is_some() && block_file_path.is_none() {
            return Err(ConfigError::new(
                "HELM_BLOCK_FILE",
                "experimental_network_requires_block_store: HELM_BLOCK_FILE is required for experimental profiles",
            ));
        }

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

    /// Selected experimental profile, if any.
    pub fn network_profile(&self) -> Option<&NetworkProfile> {
        self.network_profile.as_ref()
    }

    /// Network identity used by peer messages (zero for legacy profiles).
    pub fn network_id(&self) -> [u8; 32] {
        self.network_profile
            .as_ref()
            .map_or([0u8; 32], |profile| profile.network_id)
    }

    /// Gossipsub topic: legacy name, or profile-bound `{name}/{network_id_hex}`.
    pub fn gossipsub_topic(&self) -> String {
        match &self.network_profile {
            Some(profile) => format!("{}/{}", self.network_name, hex::encode(profile.network_id)),
            None => self.network_name.clone(),
        }
    }

    /// Whether the node runs an experimental profile.
    pub fn is_experimental(&self) -> bool {
        self.network_profile.is_some()
    }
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

fn parse_profile_selection(value: &str) -> Result<Option<NetworkProfile>, ConfigError> {
    match value {
        "legacy" => Ok(None),
        "helm-revised-pilot-v1" => Ok(Some(NetworkProfile::pilot())),
        other if other.starts_with("file:") => {
            let path = &other["file:".len()..];
            let contents = std::fs::read_to_string(path).map_err(|err| {
                ConfigError::new(
                    "HELM_NETWORK_PROFILE",
                    format!("cannot read profile file `{path}`: {err}"),
                )
            })?;
            NetworkProfile::from_json(&contents)
                .map(Some)
                .map_err(|err| {
                    ConfigError::new(
                        "HELM_NETWORK_PROFILE",
                        format!("invalid profile file `{path}`: {err}"),
                    )
                })
        }
        other => Err(ConfigError::new(
            "HELM_NETWORK_PROFILE",
            format!("unknown profile `{other}`"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_selection_builds_identity_and_bound_topic() {
        let profile = parse_profile_selection("helm-revised-pilot-v1")
            .unwrap()
            .unwrap();
        assert_eq!(profile, NetworkProfile::pilot());
        assert!(parse_profile_selection("legacy").unwrap().is_none());
        assert!(parse_profile_selection("unknown-profile").is_err());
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
        let selected = parse_profile_selection(&format!("file:{}", path.display()))
            .unwrap()
            .unwrap();
        assert_eq!(selected, NetworkProfile::pilot());
        let _ = std::fs::remove_file(&path);

        assert!(parse_profile_selection("file:/definitely/missing.json").is_err());
    }

    #[test]
    fn profile_bound_topic_includes_network_id_while_legacy_does_not() {
        let mut config = Config {
            network_name: "mesh".into(),
            ..Config::default()
        };
        assert_eq!(config.gossipsub_topic(), "mesh");
        assert_eq!(config.network_id(), [0; 32]);
        assert!(!config.is_experimental());

        let profile = NetworkProfile::pilot();
        config.network_profile = Some(profile.clone());
        assert_eq!(
            config.gossipsub_topic(),
            format!("mesh/{}", hex::encode(profile.network_id))
        );
        assert_eq!(config.network_id(), profile.network_id);
        assert!(config.is_experimental());
    }
}
