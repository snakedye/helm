/*!
Configuration loader for the network node.

Use `Config::from_env()` to construct a configuration from environment variables or a `.env` file.
*/

use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;

use const_hex as hex;
use helm_core::PublicKey;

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

struct Settings(HashMap<String, String>);

impl Settings {
    fn get(&self, name: &str) -> Option<&str> {
        self.0
            .get(name)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
    }

    fn parse<T>(&self, name: &'static str) -> Result<Option<T>, ConfigError>
    where
        T: std::str::FromStr,
        T::Err: fmt::Display,
    {
        self.get(name)
            .map(|value| {
                value
                    .parse()
                    .map_err(|err| ConfigError::new(name, format!("invalid value: {err}")))
            })
            .transpose()
    }

    fn flag(&self, name: &'static str, default: bool) -> Result<bool, ConfigError> {
        match self.get(name).map(str::to_ascii_lowercase).as_deref() {
            None => Ok(default),
            Some("true" | "1") => Ok(true),
            Some("false" | "0") => Ok(false),
            _ => Err(ConfigError::new(name, "expected true or false")),
        }
    }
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

/// The configuration of a HELM node.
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

    /// Whether to run the node miner. Defaults to `false`.
    /// The miner inherits the successor Mask from the parent Mask.
    ///
    /// Environment variable: `HELM_MINING_ENABLED`
    pub mining_enabled: bool,

    /// When `true`, only mine while the mempool is non-empty; when `false`,
    /// mine continuously. Defaults to `true`.
    ///
    /// Environment variable: `HELM_MINING_LAZY`
    pub lazy: bool,

    /// Optional path to the indexing database (used by `helm-db`).
    ///
    /// Environment variable: `HELM_INDEX_DB_PATH`
    pub index_db_path: Option<String>,

    /// Optional path to the full block store. Omit it to run a pruned node.
    ///
    /// Environment variable: `HELM_BLOCK_FILE`
    pub block_file_path: Option<String>,

    /// Optional prefix for the peer gossip topic. The topic always includes the Network Identity.
    ///
    /// Environment variable: `HELM_GOSSIP_NAMESPACE`
    pub gossip_namespace: Option<String>,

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
            mining_enabled: false,
            lazy: true,
            index_db_path: None,
            block_file_path: None,
            gossip_namespace: None,
            bootstrap_multiaddr: None,
            api_bind: IpAddr::from([127, 0, 0, 1]),
            api_cors_origins: Vec::new(),
            api_rate_limit_per_min: 120,
            api_max_body_bytes: 1_048_576,
            api_timeout_secs: 30,
            min_relay_fee_rate: 1.0,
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
            .field("mining_enabled", &self.mining_enabled)
            .field("lazy", &self.lazy)
            .field("index_db_path", &self.index_db_path)
            .field("block_file_path", &self.block_file_path)
            .field("gossip_namespace", &self.gossip_namespace)
            .field("bootstrap_multiaddr", &self.bootstrap_multiaddr)
            .field("api_bind", &self.api_bind)
            .field("api_cors_origins", &self.api_cors_origins)
            .field("api_rate_limit_per_min", &self.api_rate_limit_per_min)
            .field("api_max_body_bytes", &self.api_max_body_bytes)
            .field("api_timeout_secs", &self.api_timeout_secs)
            .field("min_relay_fee_rate", &self.min_relay_fee_rate)
            .field("mdns_enabled", &self.mdns_enabled)
            .field("peer_discovery_explicit", &self.peer_discovery_explicit)
            .finish()
    }
}

impl Config {
    /// Process variables override the working directory's optional `.env`.
    /// Never mutate the process environment from the running Tokio runtime.
    pub fn from_env() -> Result<Self, ConfigError> {
        let mut values = HashMap::new();
        match dotenvy::from_path_iter(".env") {
            Ok(entries) => {
                for entry in entries {
                    // Parsing errors can include the entire line, including key material.
                    let (name, value) =
                        entry.map_err(|_| ConfigError::new(".env", "invalid entry"))?;
                    values.entry(name).or_insert(value);
                }
            }
            Err(err) if err.not_found() => {}
            Err(_) => return Err(ConfigError::new(".env", "cannot read configuration")),
        }
        for (name, value) in env::vars_os() {
            let Ok(name) = name.into_string() else {
                continue;
            };
            if name.starts_with("HELM_") || name == "SECRET_KEY" {
                let value = value.into_string().map_err(|_| {
                    ConfigError::new("environment", "invalid UTF-8 in node settings")
                })?;
                values.insert(name, value);
            }
        }
        Self::from_settings(Settings(values))
    }

    fn from_settings(settings: Settings) -> Result<Self, ConfigError> {
        let defaults = Self::default();
        let api_port = settings.parse("HELM_API_PORT")?;
        let p2p_port = settings.parse("HELM_P2P_PORT")?;
        let mining_enabled = settings.flag("HELM_MINING_ENABLED", defaults.mining_enabled)?;
        let lazy = settings.flag("HELM_MINING_LAZY", defaults.lazy)?;
        let index_db_path = settings.get("HELM_INDEX_DB_PATH").map(str::to_owned);
        let block_file_path = settings.get("HELM_BLOCK_FILE").map(str::to_owned);

        let mdns_requested = settings.flag("HELM_MDNS", defaults.mdns_enabled)?;
        let peer_discovery_explicit = match settings.get("HELM_PEER_DISCOVERY") {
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
        let gossip_namespace = settings.get("HELM_GOSSIP_NAMESPACE").map(str::to_owned);
        let bootstrap_multiaddr = settings.get("HELM_BOOTSTRAP_MULTIADDR").map(str::to_owned);

        let api_bind = settings
            .parse("HELM_API_BIND")?
            .unwrap_or(defaults.api_bind);
        let api_cors_origins = settings
            .get("HELM_API_CORS_ORIGINS")
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|origin| !origin.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let api_rate_limit_per_min = settings
            .parse("HELM_API_RATE_LIMIT_PER_MIN")?
            .unwrap_or(defaults.api_rate_limit_per_min);

        let api_max_body_bytes = settings
            .parse("HELM_API_MAX_BODY_BYTES")?
            .unwrap_or(defaults.api_max_body_bytes);
        if !(1024..=16_777_216).contains(&api_max_body_bytes) {
            return Err(ConfigError::new(
                "HELM_API_MAX_BODY_BYTES",
                "must be between 1024 and 16777216",
            ));
        }

        let api_timeout_secs = settings
            .parse("HELM_API_TIMEOUT_SECS")?
            .unwrap_or(defaults.api_timeout_secs);
        if !(1..=300).contains(&api_timeout_secs) {
            return Err(ConfigError::new(
                "HELM_API_TIMEOUT_SECS",
                "must be between 1 and 300",
            ));
        }

        let min_relay_fee_rate = settings
            .parse("HELM_MIN_RELAY_FEE_RATE")?
            .unwrap_or(defaults.min_relay_fee_rate);
        if !min_relay_fee_rate.is_finite() || min_relay_fee_rate < 0.0 {
            return Err(ConfigError::new(
                "HELM_MIN_RELAY_FEE_RATE",
                "must be a finite value >= 0.0",
            ));
        }

        let sk_hex = settings
            .get("HELM_SECRET_KEY")
            .or_else(|| settings.get("SECRET_KEY"))
            .ok_or_else(|| {
                ConfigError::new("HELM_SECRET_KEY", "hex-encoded 32-byte key not set")
            })?;

        let sk_hex_trimmed = sk_hex.trim_start_matches("0x");

        let secret_key = hex::decode_to_array(sk_hex_trimmed).map_err(|_| {
            ConfigError::new("HELM_SECRET_KEY", "invalid hex (expected 64 hex chars)")
        })?;

        Ok(Config {
            api_port,
            p2p_port,
            secret_key,
            mining_enabled,
            lazy,
            index_db_path,
            block_file_path,
            gossip_namespace,
            bootstrap_multiaddr,
            api_bind,
            api_cors_origins,
            api_rate_limit_per_min,
            api_max_body_bytes,
            api_timeout_secs,
            min_relay_fee_rate,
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
        helm_core::keypair(&self.secret_key)
            .verifying_key()
            .to_bytes()
    }

    /// Whether mDNS discovery should be active for this configuration.
    pub fn mdns_active(&self) -> bool {
        self.mdns_enabled && !self.peer_discovery_explicit
    }

    /// Optional path to the indexing database (if configured).
    pub fn index_db_path(&self) -> Option<&str> {
        self.index_db_path.as_deref()
    }

    /// Optional path to the block file where blocks are stored (if configured).
    pub fn block_file_path(&self) -> Option<&str> {
        self.block_file_path.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_discovery_disables_mdns() {
        let settings = Settings(HashMap::from([
            ("HELM_GOSSIP_NAMESPACE".into(), "helm-mdns-test".into()),
            ("HELM_MINING_ENABLED".into(), "true".into()),
            ("HELM_SECRET_KEY".into(), hex::encode([9u8; 32])),
            ("HELM_MDNS".into(), "true".into()),
            ("HELM_PEER_DISCOVERY".into(), "explicit".into()),
        ]));
        let config = Config::from_settings(settings).unwrap();
        assert!(!config.mdns_enabled);
        assert!(config.peer_discovery_explicit);
        assert_eq!(config.gossip_namespace.as_deref(), Some("helm-mdns-test"));
        assert!(config.mining_enabled);
    }

    #[test]
    fn mining_is_disabled_by_default() {
        let key = hex::encode([9u8; 32]);
        let config = Config::from_settings(Settings(HashMap::from([(
            "HELM_SECRET_KEY".into(),
            key.clone(),
        )])))
        .unwrap();
        assert!(!config.mining_enabled);
        assert!(config.lazy);
        assert!(config.api_bind.is_loopback());
        assert!(!format!("{config:?}").contains(&key));
    }
}
