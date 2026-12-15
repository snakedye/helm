//! Harness manifest, observations, and derived summary structures.

use crate::HarnessError;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
    path::Path,
};

/// Schema version for manifest, summary, and comparison documents.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Completed,
    Failed,
    Aborted,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeRecord {
    pub index: usize,
    pub api_url: String,
    pub api_port: u16,
    pub p2p_port: u16,
    pub multiaddr: String,
    pub delay_ms: u64,
    pub storage_path: String,
    pub block_path: String,
    pub log_path: String,
    pub pid: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MinerConfig {
    pub id: String,
    pub weight_bps: u16,
    pub cost_rate: f64,
    pub start_mask: String,
    pub draw_policy: String,
    pub fee_threshold: Option<u64>,
    pub strategy_version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct WorkloadRecord {
    pub kind: String,
    pub duration_secs: u64,
    pub attempts_per_sec: u64,
    pub tx_count: u64,
    pub block_target: u64,
    pub drop_at_ms: Option<u64>,
    pub details: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub schema_version: u32,
    pub run_id: String,
    pub scenario: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub git_revision: String,
    pub node_binary: String,
    pub node_binary_revision: String,
    pub profile_selection: String,
    pub profile: serde_json::Value,
    pub network_id: String,
    pub genesis_hash: String,
    pub network_namespace: String,
    pub duration_secs: u64,
    pub seed: u64,
    pub repetition_index: u64,
    pub repetition_count: u64,
    pub attempts_per_sec: u64,
    pub drop_at_ms: Option<u64>,
    pub nodes: Vec<NodeRecord>,
    pub miners: Vec<MinerConfig>,
    pub workload: WorkloadRecord,
    pub block_dir: String,
    pub status: RunStatus,
    pub error: Option<String>,
}

impl Manifest {
    pub fn write(&self, run_dir: &Path) -> Result<(), HarnessError> {
        let path = run_dir.join("manifest.json");
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| HarnessError::msg(format!("serialize manifest: {err}")))?;
        std::fs::write(&path, json)
            .map_err(|err| HarnessError::msg(format!("write {}: {err}", path.display())))
    }
}

/// Append-only JSONL observation writer.
pub struct ObservationLog {
    writer: BufWriter<File>,
}

impl ObservationLog {
    pub fn create(run_dir: &Path) -> Result<Self, HarnessError> {
        let path = run_dir.join("observations.jsonl");
        let file = File::create(&path)
            .map_err(|err| HarnessError::msg(format!("create {}: {err}", path.display())))?;
        Ok(Self {
            writer: BufWriter::new(file),
        })
    }

    pub fn emit(
        &mut self,
        ts_utc: &str,
        elapsed_ms: u64,
        node: &str,
        event: &str,
        payload: serde_json::Value,
    ) -> Result<(), HarnessError> {
        let record = serde_json::json!({
            "ts_utc": ts_utc,
            "elapsed_ms": elapsed_ms,
            "node": node,
            "event": event,
            "payload": payload,
        });
        serde_json::to_writer(&mut self.writer, &record)
            .map_err(|err| HarnessError::msg(format!("write observation: {err}")))?;
        self.writer
            .write_all(b"\n")
            .and_then(|_| self.writer.flush())
            .map_err(|err| HarnessError::msg(format!("flush observation: {err}")))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Stats {
    pub count: usize,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub median: f64,
    pub p95: f64,
}

pub fn stats(mut values: Vec<f64>) -> Option<Stats> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let count = values.len();
    let sum: f64 = values.iter().sum();
    let median = if count % 2 == 1 {
        values[count / 2]
    } else {
        (values[count / 2 - 1] + values[count / 2]) / 2.0
    };
    let p95_index = ((count - 1) as f64 * 0.95).round() as usize;
    Some(Stats {
        count,
        min: values[0],
        max: values[count - 1],
        mean: sum / count as f64,
        median,
        p95: values[p95_index.min(count - 1)],
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Summary {
    pub schema_version: u32,
    pub run_id: String,
    pub scenario: String,
    pub seed: u64,
    pub repetition_index: u64,
    pub repetition_count: u64,
    pub status: RunStatus,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub network_id: String,
    pub genesis_hash: String,
    pub git_revision: String,
    pub event_counts: BTreeMap<String, u64>,
    pub blocks_submitted: u64,
    pub blocks_accepted: u64,
    pub blocks_retained: u64,
    pub blocks_rejected: u64,
    pub tip_changes: u64,
    pub tx_submitted: u64,
    pub tx_confirmed: u64,
    pub max_height: u64,
    pub final_tip_hash: Option<String>,
    pub final_cumulative_work: Option<String>,
    pub final_locked_supply: Option<String>,
    pub final_outside_pool: Option<String>,
    pub final_historical_available_supply: Option<String>,
    pub latency_ms: Option<Stats>,
    pub qualitative: Vec<String>,
}

impl Summary {
    pub fn write(&self, run_dir: &Path, manifest: &Manifest) -> Result<(), HarnessError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| HarnessError::msg(format!("serialize summary: {err}")))?;
        std::fs::write(run_dir.join("summary.json"), json)
            .map_err(|err| HarnessError::msg(format!("write summary.json: {err}")))?;
        let markdown = render_summary_markdown(self, manifest);
        std::fs::write(run_dir.join("summary.md"), markdown)
            .map_err(|err| HarnessError::msg(format!("write summary.md: {err}")))
    }
}

fn string_field(value: &serde_json::Value, key: &str) -> Option<String> {
    value.get(key).and_then(|slot| match slot {
        serde_json::Value::String(text) => Some(text.clone()),
        serde_json::Value::Number(number) => Some(number.to_string()),
        _ => None,
    })
}

fn number_field(value: &serde_json::Value, key: &str) -> Option<f64> {
    value.get(key).and_then(|slot| match slot {
        serde_json::Value::Number(number) => number.as_f64(),
        serde_json::Value::String(text) => text.parse::<f64>().ok(),
        _ => None,
    })
}

/// Derive summary metrics from the raw `observations.jsonl` file.
pub fn summarize(run_dir: &Path, manifest: &Manifest) -> Result<Summary, HarnessError> {
    let path = run_dir.join("observations.jsonl");
    let file = File::open(&path)
        .map_err(|err| HarnessError::msg(format!("open {}: {err}", path.display())))?;
    let reader = BufReader::new(file);
    let mut summary = Summary {
        schema_version: SCHEMA_VERSION,
        run_id: manifest.run_id.clone(),
        scenario: manifest.scenario.clone(),
        seed: manifest.seed,
        repetition_index: manifest.repetition_index,
        repetition_count: manifest.repetition_count,
        status: manifest.status,
        started_at: manifest.started_at.clone(),
        finished_at: manifest.finished_at.clone(),
        network_id: manifest.network_id.clone(),
        genesis_hash: manifest.genesis_hash.clone(),
        git_revision: manifest.git_revision.clone(),
        event_counts: BTreeMap::new(),
        blocks_submitted: 0,
        blocks_accepted: 0,
        blocks_retained: 0,
        blocks_rejected: 0,
        tip_changes: 0,
        tx_submitted: 0,
        tx_confirmed: 0,
        max_height: 0,
        final_tip_hash: None,
        final_cumulative_work: None,
        final_locked_supply: None,
        final_outside_pool: None,
        final_historical_available_supply: None,
        latency_ms: None,
        qualitative: Vec::new(),
    };
    let mut latencies = Vec::new();
    for (line_no, line) in reader.lines().enumerate() {
        let line =
            line.map_err(|err| HarnessError::msg(format!("read observations line: {err}")))?;
        if line.trim().is_empty() {
            continue;
        }
        let record: serde_json::Value = serde_json::from_str(&line).map_err(|err| {
            HarnessError::msg(format!(
                "invalid observations.jsonl line {}: {err}",
                line_no + 1
            ))
        })?;
        let event = record
            .get("event")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
            .to_string();
        *summary.event_counts.entry(event.clone()).or_insert(0) += 1;
        let payload = record
            .get("payload")
            .cloned()
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(duration) = number_field(&payload, "duration_ms") {
            latencies.push(duration);
        }
        match event.as_str() {
            "block_submitted" => summary.blocks_submitted += 1,
            "block_accepted" => {
                summary.blocks_accepted += 1;
                if payload.get("canonical") == Some(&serde_json::Value::Bool(false)) {
                    summary.blocks_retained += 1;
                }
            }
            "block_rejected" => summary.blocks_rejected += 1,
            "tip_changed" => {
                summary.tip_changes += 1;
                if let Some(height) = number_field(&payload, "height") {
                    summary.max_height = summary.max_height.max(height as u64);
                }
                if let Some(hash) = string_field(&payload, "block_hash") {
                    summary.final_tip_hash = Some(hash);
                }
                if let Some(work) = string_field(&payload, "cumulative_work") {
                    summary.final_cumulative_work = Some(work);
                }
            }
            "supply_snapshot" => {
                if let Some(height) = number_field(&payload, "height") {
                    summary.max_height = summary.max_height.max(height as u64);
                }
                if let Some(hash) = string_field(&payload, "tip_hash") {
                    summary.final_tip_hash = Some(hash);
                }
                if let Some(work) = string_field(&payload, "cumulative_work") {
                    summary.final_cumulative_work = Some(work);
                }
                if let Some(locked) = string_field(&payload, "locked_supply") {
                    summary.final_locked_supply = Some(locked);
                }
                if let Some(outside) = string_field(&payload, "outside_pool") {
                    summary.final_outside_pool = Some(outside);
                }
                if let Some(historical) = string_field(&payload, "historical_available_supply") {
                    summary.final_historical_available_supply = Some(historical);
                }
            }
            "tx_submitted" => summary.tx_submitted += 1,
            "tx_confirmed" => summary.tx_confirmed += 1,
            _ => {}
        }
    }
    summary.latency_ms = stats(latencies);
    summary.qualitative.push(format!(
        "{}: {} block(s) submitted, {} retained, {} rejected, {} Tip change(s), {} confirmed tx(s)",
        manifest.status.as_str(),
        summary.blocks_submitted,
        summary.blocks_retained,
        summary.blocks_rejected,
        summary.tip_changes,
        summary.tx_confirmed
    ));
    if manifest.status != RunStatus::Completed
        && let Some(error) = &manifest.error
    {
        summary.qualitative.push(format!("outcome error: {error}"));
    }
    Ok(summary)
}

fn render_summary_markdown(summary: &Summary, manifest: &Manifest) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Experiment run `{}` ({})\n\n",
        summary.run_id, summary.scenario
    ));
    out.push_str(&format!(
        "- Status: `{}`\n- Seed: `{}` (repetition {}/{})\n- Network ID: `{}`\n- Genesis hash: `{}`\n- Git revision: `{}`\n- Duration (logical seconds): `{}`\n- Nodes: `{}`; miners: `{}`\n\n",
        summary.status.as_str(),
        summary.seed,
        summary.repetition_index + 1,
        summary.repetition_count,
        summary.network_id,
        summary.genesis_hash,
        summary.git_revision,
        manifest.duration_secs,
        manifest.nodes.len(),
        manifest.miners.len(),
    ));
    out.push_str("## Observed counts\n\n");
    out.push_str(&format!(
        "- Blocks submitted: {}\n- Blocks accepted: {} (retained non-canonical: {})\n- Blocks rejected: {}\n- Tip changes: {}\n- Transactions submitted/confirmed: {}/{}\n- Max height: {}\n\n",
        summary.blocks_submitted,
        summary.blocks_accepted,
        summary.blocks_retained,
        summary.blocks_rejected,
        summary.tip_changes,
        summary.tx_submitted,
        summary.tx_confirmed,
        summary.max_height
    ));
    out.push_str("## Final canonical snapshot\n\n");
    out.push_str(&format!(
        "- Tip hash: `{}`\n- Cumulative Work: `{}`\n- Locked Supply: `{}`\n- Outside pool: `{}`\n- Historical Available Supply: `{}`\n\n",
        summary.final_tip_hash.as_deref().unwrap_or("unknown"),
        summary.final_cumulative_work.as_deref().unwrap_or("unknown"),
        summary.final_locked_supply.as_deref().unwrap_or("unknown"),
        summary.final_outside_pool.as_deref().unwrap_or("unknown"),
        summary.final_historical_available_supply
            .as_deref()
            .unwrap_or("unknown"),
    ));
    if let Some(stats) = &summary.latency_ms {
        out.push_str("## HTTP latency (ms)\n\n");
        out.push_str(&format!(
            "count {}, min {:.2}, median {:.2}, mean {:.2}, p95 {:.2}, max {:.2}\n\n",
            stats.count, stats.min, stats.median, stats.mean, stats.p95, stats.max
        ));
    }
    out.push_str("## Event counts\n\n| Event | Count |\n|---|---:|\n");
    for (event, count) in &summary.event_counts {
        out.push_str(&format!("| `{event}` | {count} |\n"));
    }
    out.push_str("\n## Qualitative outcomes\n\n");
    for line in &summary.qualitative {
        out.push_str(&format!("- {line}\n"));
    }
    out.push_str("\n## Repetition comparison\n\nEach repetition uses a distinct recorded seed and fresh isolated storage/ports/network namespace. Compare `summary.json` fields across repetitions; deterministic protocol outcomes should match (network_id, genesis_hash, status, accepted/rejected counts for a saturated workload) while wall-clock latencies and `ts_utc` timestamps vary.\n");
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Comparison {
    pub schema_version: u32,
    pub scenario: String,
    pub repetitions: Vec<Summary>,
    pub matching_network_identity: bool,
    pub notes: Vec<String>,
}

impl Comparison {
    pub fn write(&self, out_dir: &Path) -> Result<(), HarnessError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|err| HarnessError::msg(format!("serialize comparison: {err}")))?;
        std::fs::write(out_dir.join("comparison.json"), json)
            .map_err(|err| HarnessError::msg(format!("write comparison.json: {err}")))?;
        let mut md = format!(
            "# Comparison: `{}`\n\n- Repetitions: {}\n- Matching network identity/genesis: {}\n\n",
            self.scenario,
            self.repetitions.len(),
            self.matching_network_identity
        );
        md.push_str("| Rep | Seed | Status | Tip changes | Blocks submitted/accepted/rejected | Confirmed tx | Final work |\n|---:|---:|---|---:|---|---:|---|\n");
        for rep in &self.repetitions {
            md.push_str(&format!(
                "| {} | {} | `{}` | {} | {}/{}/{} | {} | {} |\n",
                rep.repetition_index,
                rep.seed,
                rep.status.as_str(),
                rep.tip_changes,
                rep.blocks_submitted,
                rep.blocks_accepted,
                rep.blocks_rejected,
                rep.tx_confirmed,
                rep.final_cumulative_work.as_deref().unwrap_or("unknown"),
            ));
        }
        md.push_str("\n## Notes\n\n");
        for note in &self.notes {
            md.push_str(&format!("- {note}\n"));
        }
        std::fs::write(out_dir.join("comparison.md"), md)
            .map_err(|err| HarnessError::msg(format!("write comparison.md: {err}")))
    }
}
