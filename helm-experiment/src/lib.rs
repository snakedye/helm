//! Repeatable multi-node experiment harness for revised HELM networks.

use clap::{Parser, Subcommand, ValueEnum};
use helm_core::NetworkProfile;
use std::{
    fmt,
    path::{Path, PathBuf},
};

pub mod dispute;
pub mod harness;
pub mod manifest;
pub mod pacing;
pub mod sponsorship;

const BUNDLED_NODE_BIN: Option<&str> = option_env!("HELM_EXPERIMENT_NODE_BIN");

/// Harness error with a human-readable context message.
#[derive(Debug)]
pub struct HarnessError(String);

impl HarnessError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for HarnessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HarnessError {}

impl From<std::io::Error> for HarnessError {
    fn from(err: std::io::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<serde_json::Error> for HarnessError {
    fn from(err: serde_json::Error) -> Self {
        Self(err.to_string())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ScenarioArg {
    Smoke,
    MinerMonetary,
    ForkRecovery,
    DisputeWindow,
    Sponsorship,
}

impl ScenarioArg {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::MinerMonetary => "miner-monetary",
            Self::ForkRecovery => "fork-recovery",
            Self::DisputeWindow => "dispute-window",
            Self::Sponsorship => "sponsorship",
        }
    }
}

#[derive(Clone, Debug, Parser)]
#[command(name = "helm-experiment", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Debug, Subcommand)]
enum Command {
    /// Run an isolated multi-node experiment.
    Run(RunArgs),
}

#[derive(Clone, Debug, Parser)]
struct RunArgs {
    /// Scenario to run.
    #[arg(long, value_enum)]
    scenario: ScenarioArg,

    /// Network profile: helm-revised-pilot-v1 or file:<path>.
    #[arg(long, default_value = "helm-revised-pilot-v1")]
    profile: String,

    /// Path to the helm node binary (defaults to the bundled binary in Docker).
    #[arg(long, required = BUNDLED_NODE_BIN.is_none(), default_value = BUNDLED_NODE_BIN)]
    node_bin: String,

    /// Number of local nodes (2..=8).
    #[arg(long, default_value_t = 2)]
    nodes: usize,

    /// Logical run duration in seconds.
    #[arg(long, default_value_t = 60)]
    duration_secs: u64,

    /// Base random seed.
    #[arg(long, default_value_t = 1)]
    seed: u64,

    /// Number of seeded repetitions.
    #[arg(long, default_value_t = 3)]
    repetitions: u64,

    /// Aggregate logical hash attempts per second.
    #[arg(long, default_value_t = 4096)]
    attempts_per_sec: u64,

    /// Miner spec: id:weight_bps:cost_rate:start_mask_hex:draw_policy[:fee_threshold].
    #[arg(long = "miner")]
    miners: Vec<String>,

    /// Per-node outbound propagation delay: <node-index>=<ms> (e.g. 1=250)
    /// or node<index>=<ms> / node=<index>=<ms>.
    #[arg(long = "delay-ms")]
    delay_ms: Vec<String>,

    /// Logical time of the fork-recovery 90% hash-rate drop.
    #[arg(long)]
    drop_at_ms: Option<u64>,

    /// Fee amount for a workload Transaction created after each payout Block.
    #[arg(long, default_value_t = 0)]
    fee_demand: u64,

    /// Amount reserved from each payout and contributed as an ordinary Input
    /// to the next Block's Mint Pool.
    #[arg(long, default_value_t = 0)]
    contribution: u64,

    /// Dispute-window scenario: do not publish the newer channel state, so the
    /// old state expires and settles (watchtower miss).
    #[arg(long, default_value_t = false)]
    dispute_miss: bool,

    /// Sponsorship scenario plan: all|baseline|exact|pool|alternative|coordinated|bounds.
    #[arg(long, default_value = "all")]
    sponsor_mode: String,

    /// Output directory for manifests, observations, summaries, logs, and blocks.
    #[arg(long)]
    out: PathBuf,
}

/// Validated run configuration.
#[derive(Clone, Debug)]
pub struct RunConfig {
    pub scenario: ScenarioArg,
    pub profile_selection: String,
    pub profile: NetworkProfile,
    pub profile_json: serde_json::Value,
    pub node_bin: String,
    pub nodes: usize,
    pub duration_secs: u64,
    pub seed: u64,
    pub repetitions: u64,
    pub attempts_per_sec: u64,
    pub miners: Vec<manifest::MinerConfig>,
    pub delays_ms: Vec<u64>,
    pub drop_at_ms: Option<u64>,
    pub fee_demand: u64,
    pub contribution: u64,
    pub dispute_miss: bool,
    pub sponsor_mode: String,
    pub out: PathBuf,
}

/// Parse CLI arguments and execute the requested command.
///
/// `args` includes argv[0], matching `clap::Parser::parse_from`.
pub fn run_cli(args: &[String]) -> Result<(), HarnessError> {
    let cli = Cli::try_parse_from(args).map_err(|err| HarnessError::msg(err.to_string()))?;
    match cli.command {
        Command::Run(run_args) => {
            let config = build_config(run_args)?;
            harness::execute(config)
        }
    }
}

fn resolve_profile(selection: &str) -> Result<NetworkProfile, HarnessError> {
    match selection {
        "helm-revised-pilot-v1" => Ok(NetworkProfile::pilot()),
        "legacy" => Err(HarnessError::msg(
            "legacy profile is not supported; use helm-revised-pilot-v1 or file:<path>",
        )),
        other if other.starts_with("file:") => {
            let path = &other["file:".len()..];
            let contents = std::fs::read_to_string(path).map_err(|err| {
                HarnessError::msg(format!("cannot read profile file `{path}`: {err}"))
            })?;
            NetworkProfile::from_json(&contents)
                .map_err(|err| HarnessError::msg(format!("invalid profile file `{path}`: {err}")))
        }
        other => Err(HarnessError::msg(format!(
            "unknown profile `{other}` (expected helm-revised-pilot-v1 or file:<path>)"
        ))),
    }
}

fn parse_miner_spec(spec: &str) -> Result<manifest::MinerConfig, HarnessError> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return Err(HarnessError::msg(format!(
            "invalid --miner `{spec}` (expected id:weight_bps:cost_rate:start_mask_hex:draw_policy[:fee_threshold])"
        )));
    }
    let id = parts[0].trim();
    if id.is_empty() {
        return Err(HarnessError::msg("miner id must not be empty"));
    }
    let weight_bps = parts[1]
        .parse::<u16>()
        .map_err(|err| HarnessError::msg(format!("invalid miner weight_bps in `{spec}`: {err}")))?;
    if weight_bps == 0 || weight_bps > 10_000 {
        return Err(HarnessError::msg(format!(
            "miner weight_bps must be in 1..=10000 in `{spec}`"
        )));
    }
    let cost_rate = parts[2]
        .parse::<f64>()
        .map_err(|err| HarnessError::msg(format!("invalid miner cost_rate in `{spec}`: {err}")))?;
    if !cost_rate.is_finite() || cost_rate < 0.0 {
        return Err(HarnessError::msg(format!(
            "miner cost_rate must be finite and >= 0 in `{spec}`"
        )));
    }
    let mask_raw = parts[3].trim_start_matches("0x");
    let mask = const_hex_decode_32(mask_raw)
        .map_err(|err| HarnessError::msg(format!("invalid miner start_mask in `{spec}`: {err}")))?;
    let draw_policy = parts[4].trim();
    validate_draw_policy(draw_policy).map_err(|err| {
        HarnessError::msg(format!("invalid miner draw_policy in `{spec}`: {err}"))
    })?;
    let fee_threshold = match parts.get(5) {
        Some(value) => Some(value.parse::<u64>().map_err(|err| {
            HarnessError::msg(format!("invalid miner fee_threshold in `{spec}`: {err}"))
        })?),
        None => None,
    };
    Ok(manifest::MinerConfig {
        id: id.to_string(),
        weight_bps,
        cost_rate,
        start_mask: const_hex_encode(&mask),
        draw_policy: draw_policy.to_ascii_lowercase(),
        fee_threshold,
        strategy_version: "v1".into(),
    })
}

fn const_hex_decode_32(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", value.len()));
    }
    let mut out = [0u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let text = std::str::from_utf8(chunk).map_err(|err| err.to_string())?;
        out[index] = u8::from_str_radix(text, 16).map_err(|err| err.to_string())?;
    }
    Ok(out)
}

fn const_hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn validate_draw_policy(value: &str) -> Result<(), String> {
    match value.to_ascii_lowercase().as_str() {
        "max" | "none" | "75pct" | "50pct" => Ok(()),
        other => other
            .parse::<u64>()
            .map(|_| ())
            .map_err(|err| format!("expected max, none, 75pct, 50pct, or u64: {err}")),
    }
}

fn parse_delays(specs: &[String], nodes: usize) -> Result<Vec<u64>, HarnessError> {
    let mut delays = vec![0u64; nodes];
    for spec in specs {
        let spec = spec.trim();
        let (node, delay) = if let Some(rest) = spec.strip_prefix("node=") {
            rest.split_once('=').ok_or_else(|| {
                HarnessError::msg(format!(
                    "invalid --delay-ms `{spec}` (expected <node-index>=<ms> or node=<node-index>=<ms>)"
                ))
            })?
        } else {
            spec.split_once('=').ok_or_else(|| {
                HarnessError::msg(format!(
                    "invalid --delay-ms `{spec}` (expected <node-index>=<ms> or node<node-index>=<ms>)"
                ))
            })?
        };
        let node = node.trim().strip_prefix("node").unwrap_or(node.trim());
        let node_index = node
            .parse::<usize>()
            .map_err(|err| HarnessError::msg(format!("invalid node index in `{spec}`: {err}")))?;
        if node_index >= nodes {
            return Err(HarnessError::msg(format!(
                "delay-ms node index {node_index} out of range for {nodes} nodes"
            )));
        }
        let delay = delay.trim().parse::<u64>().map_err(|err| {
            HarnessError::msg(format!("invalid delay milliseconds in `{spec}`: {err}"))
        })?;
        delays[node_index] = delay;
    }
    Ok(delays)
}

fn build_config(args: RunArgs) -> Result<RunConfig, HarnessError> {
    if !(2..=8).contains(&args.nodes) {
        return Err(HarnessError::msg(format!(
            "--nodes must be between 2 and 8 (got {})",
            args.nodes
        )));
    }
    if args.repetitions == 0 {
        return Err(HarnessError::msg("--repetitions must be at least 1"));
    }
    if args.attempts_per_sec == 0 {
        return Err(HarnessError::msg("--attempts-per-sec must be at least 1"));
    }
    if args.drop_at_ms.is_some() && args.scenario != ScenarioArg::ForkRecovery {
        return Err(HarnessError::msg(
            "--drop-at-ms is only supported with --scenario fork-recovery",
        ));
    }
    let node_bin = if Path::new(&args.node_bin).exists() {
        let absolute =
            std::fs::canonicalize(&args.node_bin).unwrap_or_else(|_| PathBuf::from(&args.node_bin));
        absolute.to_string_lossy().into_owned()
    } else {
        return Err(HarnessError::msg(format!(
            "node binary `{}` does not exist",
            args.node_bin
        )));
    };
    let profile = resolve_profile(&args.profile)?;
    let profile_json: serde_json::Value = serde_json::from_str(
        &profile
            .to_json_pretty()
            .map_err(|err| HarnessError::msg(format!("serialize profile: {err}")))?,
    )?;
    let default_mask = const_hex_encode(&profile.initial_mask);
    let miners = if args.miners.is_empty() {
        (0..args.nodes)
            .map(|index| {
                let base = 10_000 / args.nodes as u16;
                let remainder = if index == 0 {
                    10_000 - base * args.nodes as u16
                } else {
                    0
                };
                manifest::MinerConfig {
                    id: format!("miner-{index}"),
                    weight_bps: base + remainder,
                    cost_rate: 0.0,
                    start_mask: default_mask.clone(),
                    draw_policy: "max".into(),
                    fee_threshold: None,
                    strategy_version: "v1".into(),
                }
            })
            .collect()
    } else {
        args.miners
            .iter()
            .map(|spec| parse_miner_spec(spec))
            .collect::<Result<Vec<_>, _>>()?
    };
    let total_weight: u32 = miners.iter().map(|miner| miner.weight_bps as u32).sum();
    if total_weight != 10_000 {
        return Err(HarnessError::msg(format!(
            "miner weights must sum to 10000 basis points (got {total_weight})"
        )));
    }
    let delays_ms = parse_delays(&args.delay_ms, args.nodes)?;
    Ok(RunConfig {
        scenario: args.scenario,
        profile_selection: args.profile,
        profile,
        profile_json,
        node_bin,
        nodes: args.nodes,
        duration_secs: args.duration_secs,
        seed: args.seed,
        repetitions: args.repetitions,
        attempts_per_sec: args.attempts_per_sec,
        miners,
        delays_ms,
        drop_at_ms: args.drop_at_ms,
        fee_demand: args.fee_demand,
        contribution: args.contribution,
        dispute_miss: args.dispute_miss,
        sponsor_mode: match args.sponsor_mode.as_str() {
            "all" | "baseline" | "exact" | "pool" | "alternative" | "coordinated" | "bounds" => {
                args.sponsor_mode.clone()
            }
            other => {
                return Err(HarnessError::msg(format!(
                    "invalid --sponsor-mode `{other}` (expected all, baseline, exact, pool, alternative, coordinated, or bounds)"
                )));
            }
        },
        out: args.out,
    })
}

/// Parse and validate a run configuration directly (for tests/tooling).
pub fn parse_run_args(args: &[String]) -> Result<RunConfig, HarnessError> {
    let cli = Cli::try_parse_from(args).map_err(|err| HarnessError::msg(err.to_string()))?;
    match cli.command {
        Command::Run(run_args) => build_config(run_args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> Vec<String> {
        vec![
            "helm-experiment".into(),
            "run".into(),
            "--scenario".into(),
            "smoke".into(),
            "--profile".into(),
            "helm-revised-pilot-v1".into(),
            "--node-bin".into(),
            "/bin/true".into(),
            "--nodes".into(),
            "2".into(),
            "--duration-secs".into(),
            "2".into(),
            "--seed".into(),
            "9".into(),
            "--repetitions".into(),
            "1".into(),
            "--out".into(),
            "/tmp/helm-experiment-config-test".into(),
        ]
    }

    #[test]
    fn node_binary_is_required_unless_bundled() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "--node-bin").unwrap();
        args.drain(index..index + 2);

        match BUNDLED_NODE_BIN {
            Some(path) => {
                let Command::Run(run) = Cli::try_parse_from(args).unwrap().command;
                assert_eq!(run.node_bin, path);
            }
            None => {
                let error = Cli::try_parse_from(args).unwrap_err();
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::MissingRequiredArgument
                );
                assert!(error.to_string().contains("--node-bin <NODE_BIN>"));
            }
        }
    }

    #[test]
    fn parses_defaults_and_miner_specs() {
        let mut args = base_args();
        let mask = "0f".to_string() + &"00".repeat(31);
        args.extend([
            "--miner".into(),
            format!("alice:10000:0.25:{mask}:max:1000"),
            "--delay-ms".into(),
            "node=1=250".into(),
        ]);
        let config = parse_run_args(&args).unwrap();
        assert_eq!(config.delays_ms, vec![0, 250]);
        let mut index_form = base_args();
        index_form.extend(["--delay-ms".into(), "1=250".into()]);
        assert_eq!(parse_run_args(&index_form).unwrap().delays_ms, vec![0, 250]);
        let mut prefixed_form = base_args();
        prefixed_form.extend(["--delay-ms".into(), "node1=250".into()]);
        assert_eq!(
            parse_run_args(&prefixed_form).unwrap().delays_ms,
            vec![0, 250]
        );
        assert_eq!(config.nodes, 2);
        assert_eq!(config.delays_ms, vec![0, 250]);
        assert_eq!(config.miners.len(), 1);
        assert_eq!(config.miners[0].id, "alice");
        assert_eq!(config.miners[0].weight_bps, 10_000);
        assert_eq!(config.miners[0].fee_threshold, Some(1000));
        assert!((config.miners[0].cost_rate - 0.25).abs() < 1e-12);
        assert_eq!(config.fee_demand, 0);
        assert_eq!(config.contribution, 0);
        let mut workload = base_args();
        workload.extend([
            "--fee-demand".into(),
            "1000".into(),
            "--contribution".into(),
            "500".into(),
        ]);
        let workload = parse_run_args(&workload).unwrap();
        assert_eq!(workload.fee_demand, 1000);
        assert_eq!(workload.contribution, 500);
        assert!(!workload.dispute_miss);
        assert_eq!(workload.sponsor_mode, "all");
        let mut invalid_mode = base_args();
        invalid_mode.extend(["--sponsor-mode".into(), "unknown".into()]);
        assert!(parse_run_args(&invalid_mode).is_err());
        let mut partial_weights = base_args();
        partial_weights.extend(["--miner".into(), format!("alice:6000:0.25:{mask}:max")]);
        assert!(
            parse_run_args(&partial_weights)
                .unwrap_err()
                .to_string()
                .contains("sum to 10000")
        );
        let mut drop_without_fork = base_args();
        drop_without_fork.extend(["--drop-at-ms".into(), "1000".into()]);
        assert!(
            parse_run_args(&drop_without_fork)
                .unwrap_err()
                .to_string()
                .contains("fork-recovery")
        );
        assert_eq!(
            config.profile.network_id,
            NetworkProfile::pilot().network_id
        );
    }

    #[test]
    fn default_miners_split_weight_and_cover_nodes() {
        let config = parse_run_args(&base_args()).unwrap();
        assert_eq!(config.miners.len(), 2);
        assert_eq!(
            config
                .miners
                .iter()
                .map(|miner| miner.weight_bps)
                .sum::<u16>(),
            10_000
        );
        assert_eq!(config.miners[0].id, "miner-0");
        assert_eq!(config.miners[1].id, "miner-1");
    }

    #[test]
    fn rejects_invalid_scenarios_and_bounds() {
        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "2").unwrap();
        args[index] = "1".into();
        assert!(parse_run_args(&args).is_err());

        let mut args = base_args();
        let index = args.iter().position(|arg| arg == "smoke").unwrap();
        args[index] = "unknown".into();
        assert!(parse_run_args(&args).is_err());

        let config = parse_run_args(&base_args()).unwrap();
        assert_eq!(config.scenario, ScenarioArg::Smoke);
        assert_eq!(
            config.out,
            PathBuf::from("/tmp/helm-experiment-config-test")
        );
    }
}
