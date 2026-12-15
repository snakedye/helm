//! Process lifecycle, HTTP controller, smoke workload, and run execution.

use crate::{HarnessError, RunConfig, ScenarioArg, manifest, pacing};
use helm_core::{
    Block, Hash, Input, NetworkProfile, Output, OutputId, SecretKey, Transaction, VirtualSize,
    keypair,
    ledger::{Indexer, Ledger, OutputEntry, Query},
    mask_difficulty, miner, sighash,
};
use reqwest::blocking::Client;
use serde::Serialize;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);
static SIGNAL_INSTALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_signal: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    if SIGNAL_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    // SAFETY: installs a signal-safe atomic flag handler for SIGINT/SIGTERM.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

fn check_interrupted() -> Result<(), HarnessError> {
    if interrupted() {
        Err(HarnessError::msg("interrupted by signal"))
    } else {
        Ok(())
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

fn git_revision() -> String {
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".into());
    let dirty = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=no"])
        .output()
        .ok()
        .is_some_and(|output| {
            output.status.success() && !String::from_utf8_lossy(&output.stdout).trim().is_empty()
        });
    if dirty && head != "unknown" {
        format!("{head}-dirty")
    } else {
        head
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn decode_hash(value: &str) -> Result<Hash, HarnessError> {
    let value = value.trim_start_matches("0x");
    if value.len() != 64 {
        return Err(HarnessError::msg(format!(
            "expected 32-byte hex hash, got `{value}`"
        )));
    }
    let mut out = [0u8; 32];
    for (index, chunk) in value.as_bytes().chunks_exact(2).enumerate() {
        let text = std::str::from_utf8(chunk)
            .map_err(|err| HarnessError::msg(format!("invalid hash hex: {err}")))?;
        out[index] = u8::from_str_radix(text, 16)
            .map_err(|err| HarnessError::msg(format!("invalid hash hex: {err}")))?;
    }
    Ok(out)
}

fn derive_secret(seed: u64, index: usize) -> SecretKey {
    let mut state = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add((index as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9))
        ^ 0x94d0_49bb_1331_11eb;
    let mut key = [0u8; 32];
    for chunk in key.chunks_mut(8) {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        chunk.copy_from_slice(&state.to_le_bytes());
    }
    if key.iter().all(|&byte| byte == 0) {
        key[0] = 1;
    }
    key
}

fn miner_secret(seed: u64, index: usize) -> SecretKey {
    derive_secret(seed ^ 0x004d_494e_4552, index)
}

fn reserve_port() -> Result<u16, HarnessError> {
    static RESERVED_PORTS: std::sync::OnceLock<std::sync::Mutex<HashSet<u16>>> =
        std::sync::OnceLock::new();
    let reserved = RESERVED_PORTS.get_or_init(|| std::sync::Mutex::new(HashSet::new()));
    for _ in 0..128 {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .map_err(|err| HarnessError::msg(format!("reserve port: {err}")))?;
        let port = listener
            .local_addr()
            .map_err(|err| HarnessError::msg(format!("reserve port addr: {err}")))?
            .port();
        drop(listener);
        let mut guard = reserved
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.insert(port) {
            return Ok(port);
        }
    }
    Err(HarnessError::msg("unable to reserve a unique local port"))
}

fn port_available(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn absolute_path(path: &Path) -> Result<PathBuf, HarnessError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir()
            .map_err(|err| HarnessError::msg(format!("current directory: {err}")))?;
        Ok(cwd.join(path))
    }
}

fn http_client() -> Result<Client, HarnessError> {
    Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|err| HarnessError::msg(format!("build HTTP client: {err}")))
}

fn http_get(client: &Client, url: &str) -> Result<(serde_json::Value, f64), HarnessError> {
    let started = Instant::now();
    let response = client
        .get(url)
        .send()
        .map_err(|err| HarnessError::msg(format!("GET {url}: {err}")))?;
    let status = response.status();
    let text = response
        .text()
        .map_err(|err| HarnessError::msg(format!("GET {url} body: {err}")))?;
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    if !status.is_success() {
        return Err(HarnessError::msg(format!(
            "GET {url} failed with {status}: {text}"
        )));
    }
    let value = serde_json::from_str(&text)
        .map_err(|err| HarnessError::msg(format!("GET {url} invalid JSON: {err}: {text}")))?;
    Ok((value, duration_ms))
}

fn http_post<T: Serialize>(
    client: &Client,
    url: &str,
    body: &T,
) -> Result<(u16, serde_json::Value, f64), HarnessError> {
    let started = Instant::now();
    let response = client
        .post(url)
        .json(body)
        .send()
        .map_err(|err| HarnessError::msg(format!("POST {url}: {err}")))?;
    let status = response.status().as_u16();
    let text = response
        .text()
        .map_err(|err| HarnessError::msg(format!("POST {url} body: {err}")))?;
    let duration_ms = started.elapsed().as_secs_f64() * 1000.0;
    let value = serde_json::from_str(&text).unwrap_or(serde_json::Value::String(text));
    Ok((status, value, duration_ms))
}

fn field_str<'a>(value: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(serde_json::Value::as_str)
}

fn field_u64(value: &serde_json::Value, key: &str) -> Option<u64> {
    value.get(key).and_then(serde_json::Value::as_u64)
}

fn log_tail(path: &Path) -> String {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(_) => return String::new(),
    };
    let mut text = String::new();
    let _ = file.read_to_string(&mut text);
    let lines: Vec<&str> = text.lines().rev().take(30).collect();
    lines.into_iter().rev().collect::<Vec<_>>().join("\n")
}

struct NodeProcess {
    record: manifest::NodeRecord,
    child: Child,
    finished: bool,
}

impl NodeProcess {
    fn kill_and_wait(&mut self) {
        if self.finished {
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.finished = true;
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn shutdown_processes(processes: &mut [NodeProcess]) -> Result<(), HarnessError> {
    for process in processes.iter_mut() {
        process.kill_and_wait();
    }
    let mut ports = Vec::new();
    for process in processes.iter() {
        ports.push((process.record.index, process.record.api_port));
        ports.push((process.record.index, process.record.p2p_port));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let busy: Vec<(usize, u16)> = ports
            .iter()
            .copied()
            .filter(|(_, port)| !port_available(*port))
            .collect();
        if busy.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::msg(format!(
                "ports still in use after shutdown: {busy:?}"
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

struct BodyStore {
    blocks: HashMap<Hash, Block>,
}

impl BodyStore {
    fn new(profile: &NetworkProfile) -> Self {
        let mut blocks = HashMap::new();
        let genesis = profile.genesis_block();
        blocks.insert(genesis.header().hash(), genesis);
        Self { blocks }
    }

    fn contains(&self, hash: &Hash) -> bool {
        self.blocks.contains_key(hash)
    }

    fn insert(&mut self, block: Block) -> Hash {
        let hash = block.header().hash();
        self.blocks.insert(hash, block);
        hash
    }
}

impl Ledger for BodyStore {
    fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
        self.blocks.get(hash).map(Cow::Borrowed)
    }
}

impl Indexer for BodyStore {
    fn add_block(&mut self, _block: &Block) -> Result<(), helm_core::BlockError> {
        Err(helm_core::BlockError::Other(Box::new(
            std::io::Error::other("experiment BodyStore is read-only"),
        )))
    }

    fn get_block_metadata(
        &'_ self,
        _hash: &Hash,
    ) -> Option<Cow<'_, helm_core::ledger::BlockMetadata>> {
        None
    }

    fn get_tip(&'_ self) -> Option<Hash> {
        None
    }

    fn get_output(&self, _output_id: &OutputId) -> Option<Output> {
        None
    }

    fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
        Vec::new()
    }

    fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
        None
    }
}

struct EventSink<'a> {
    log: &'a mut manifest::ObservationLog,
    started: Instant,
}

impl EventSink<'_> {
    fn emit(
        &mut self,
        node: &str,
        event: &str,
        payload: serde_json::Value,
    ) -> Result<(), HarnessError> {
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        self.log
            .emit(&now_rfc3339(), elapsed_ms, node, event, payload)
    }
}

fn wait_node_ready(
    client: &Client,
    record: &manifest::NodeRecord,
    profile: &NetworkProfile,
    run_dir: &Path,
    processes: &mut [NodeProcess],
) -> Result<(serde_json::Value, f64), HarnessError> {
    let deadline = Instant::now() + Duration::from_secs(25);
    let started = Instant::now();
    loop {
        check_interrupted()?;
        if let Some(process) = processes.get_mut(record.index)
            && let Ok(Some(status)) = process.child.try_wait()
        {
            process.finished = true;
            let log_path = run_dir.join(&record.log_path);
            return Err(HarnessError::msg(format!(
                "node {} exited early with {status} before becoming ready\n--- log ---\n{}",
                record.index,
                log_tail(&log_path)
            )));
        }
        if let Ok((info, _)) = http_get(client, &format!("{}/info", record.api_url)) {
            let network_id = field_str(&info, "network_id").unwrap_or("");
            let profile_name = field_str(&info, "profile").unwrap_or("");
            if network_id == hex_encode(&profile.network_id) && profile_name == profile.name {
                return Ok((info, started.elapsed().as_secs_f64() * 1000.0));
            }
        }
        if Instant::now() >= deadline {
            let log_path = run_dir.join(&record.log_path);
            return Err(HarnessError::msg(format!(
                "node {} did not become ready at {} within timeout\n--- log ---\n{}",
                record.index,
                record.api_url,
                log_tail(&log_path)
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn connect_explicit(
    client: &Client,
    record: &manifest::NodeRecord,
    boot_multiaddr: &str,
) -> Result<serde_json::Value, HarnessError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut last_dial = Instant::now() - Duration::from_secs(1);
    loop {
        check_interrupted()?;
        let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
        if info
            .get("peers")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|peers| !peers.is_empty())
        {
            return Ok(info);
        }
        if last_dial.elapsed() >= Duration::from_millis(300) {
            let _ = http_post(
                client,
                &format!("{}/peers/dial", record.api_url),
                &serde_json::json!({ "multiaddr": boot_multiaddr }),
            );
            last_dial = Instant::now();
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::msg(format!(
                "node {} did not connect explicitly to {boot_multiaddr}",
                record.index
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_tip(
    client: &Client,
    api_url: &str,
    expected_tip: &str,
    timeout: Duration,
) -> Result<serde_json::Value, HarnessError> {
    let deadline = Instant::now() + timeout;
    loop {
        check_interrupted()?;
        let (info, _) = http_get(client, &format!("{api_url}/info"))?;
        if field_str(&info, "tip_hash") == Some(expected_tip) {
            return Ok(info);
        }
        if Instant::now() >= deadline {
            return Err(HarnessError::msg(format!(
                "node at {api_url} did not converge to tip {expected_tip} (stuck at {:?})",
                field_str(&info, "tip_hash")
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn ensure_chain(
    client: &Client,
    api_url: &str,
    store: &mut BodyStore,
    profile: &NetworkProfile,
    tip_hash: Hash,
) -> Result<(), HarnessError> {
    let mut cursor = tip_hash;
    let mut seen = HashSet::new();
    loop {
        check_interrupted()?;
        if !seen.insert(cursor) {
            return Err(HarnessError::msg("cycle while fetching block bodies"));
        }
        if store.contains(&cursor) {
            break;
        }
        let (body, _) = http_get(
            client,
            &format!("{api_url}/blocks/{}/body", hex_encode(&cursor)),
        )?;
        let block: Block = serde_json::from_value(body)
            .map_err(|err| HarnessError::msg(format!("decode block body: {err}")))?;
        let hash = store.insert(block.clone());
        if hash != cursor {
            return Err(HarnessError::msg("fetched block body hash mismatch"));
        }
        if block.prev_block_hash == [0u8; 32] {
            if hash != profile.genesis_hash {
                return Err(HarnessError::msg("fetched substitute genesis"));
            }
            break;
        }
        cursor = block.prev_block_hash;
    }
    Ok(())
}

fn save_block(run_dir: &Path, block: &Block) -> Result<(Hash, String), HarnessError> {
    let hash = block.header().hash();
    let hash_hex = hex_encode(&hash);
    let relative = format!("blocks/{hash_hex}.json");
    let path = run_dir.join(&relative);
    let json = serde_json::to_string_pretty(block)
        .map_err(|err| HarnessError::msg(format!("serialize block: {err}")))?;
    fs::write(&path, json)
        .map_err(|err| HarnessError::msg(format!("write {}: {err}", path.display())))?;
    Ok((hash, relative))
}

fn draw_amount(policy: &str, permitted: u64) -> Result<u64, HarnessError> {
    match policy.to_ascii_lowercase().as_str() {
        "max" => Ok(permitted),
        "none" => Ok(0),
        "75pct" => Ok(permitted.saturating_mul(75) / 100),
        "50pct" => Ok(permitted / 2),
        other => other
            .parse::<u64>()
            .map(|literal| literal.min(permitted))
            .map_err(|err| HarnessError::msg(format!("invalid draw_policy `{policy}`: {err}"))),
    }
}

struct MineEnv<'a> {
    profile: &'a NetworkProfile,
    run_dir: &'a Path,
    client: &'a Client,
    seed: u64,
    node_name: &'a str,
}

fn mine_block(
    env: &MineEnv<'_>,
    api_url: &str,
    store: &mut BodyStore,
    miner_cfg: &manifest::MinerConfig,
    miner_sk: &SecretKey,
    extra_transactions: Vec<Transaction>,
    events: &mut EventSink<'_>,
) -> Result<Block, HarnessError> {
    check_interrupted()?;
    let (tip_info, _) = http_get(env.client, &format!("{api_url}/info"))?;
    let parent_hash_hex = field_str(&tip_info, "tip_hash")
        .ok_or_else(|| HarnessError::msg("node info missing tip_hash"))?;
    let parent_hash = decode_hash(parent_hash_hex)?;
    ensure_chain(env.client, api_url, store, env.profile, parent_hash)?;

    let view = helm_core::ReplayView::from_ledger(&*store, env.profile, &parent_hash)
        .map_err(|err| HarnessError::msg(format!("build parent view: {err}")))?;
    let parent_meta = view.metadata().clone();
    let parent_lutxo = view
        .get_output(&parent_meta.lead_output)
        .ok_or_else(|| HarnessError::msg("parent LUTXO missing from replay view"))?;
    let parent_amount = parent_lutxo.amount();
    let parent_mask = *parent_lutxo
        .mask()
        .ok_or_else(|| HarnessError::msg("parent LUTXO is not Version 0"))?;
    let solved_difficulty = u16::try_from(mask_difficulty(&parent_mask))
        .map_err(|_| HarnessError::msg("solved difficulty does not fit u16"))?;
    let next_mask = if miner_cfg.start_mask.is_empty() {
        parent_mask
    } else {
        decode_hash(&miner_cfg.start_mask)?
    };
    let announced_difficulty = u16::try_from(mask_difficulty(&next_mask))
        .map_err(|_| HarnessError::msg("announced difficulty does not fit u16"))?;
    let permitted = env.profile.reward(solved_difficulty).min(parent_amount);
    let draw = draw_amount(&miner_cfg.draw_policy, permitted)?;
    let next_pool_amount = parent_amount
        .checked_sub(draw)
        .ok_or_else(|| HarnessError::msg("draw exceeds Mint Pool"))?;
    let mut fees = 0u128;
    for tx in &extra_transactions {
        let fee = tx
            .fee(&view)
            .map_err(|err| HarnessError::msg(format!("extra transaction fee: {err}")))?;
        fees = fees
            .checked_add(fee as u128)
            .ok_or_else(|| HarnessError::msg("fee overflow"))?;
    }
    let total = (parent_amount as u128)
        .checked_add(fees)
        .ok_or_else(|| HarnessError::msg("value overflow"))?;
    let payout = total
        .checked_sub(next_pool_amount as u128)
        .ok_or_else(|| HarnessError::msg("conservation underflow"))?;
    let payout = u64::try_from(payout).map_err(|_| HarnessError::msg("payout exceeds u64"))?;
    let miner_pk = keypair(miner_sk).verifying_key().to_bytes();
    let payout_outputs = if payout > 0 {
        vec![Output::new_v1(payout, &miner_pk, &[0; 32])]
    } else {
        Vec::new()
    };
    let request = miner::MiningTemplateRequest {
        parent_hash,
        next_mask,
        next_pool_amount,
        ordinary_inputs: Vec::new(),
        extra_signing_keys: Vec::new(),
        payout_outputs,
        extra_transactions,
    };
    let prepared = miner::prepare_mining_template(&view, env.profile, miner_sk, request)
        .map_err(|err| HarnessError::msg(format!("prepare mining template: {err}")))?;
    let cap = pacing::nonce_attempt_cap(solved_difficulty).max(1);
    let mut nonce_start = env.seed ^ (solved_difficulty as u64);
    let mut nonce = None;
    for _ in 0..8 {
        check_interrupted()?;
        let end = nonce_start.saturating_add(cap);
        if let Some(found) = miner::find_template_nonce(&prepared, nonce_start..end) {
            nonce = Some(found);
            break;
        }
        nonce_start = end;
    }
    let nonce = nonce.ok_or_else(|| {
        HarnessError::msg(format!(
            "attempt_failed: no Nonce found for Difficulty {solved_difficulty}"
        ))
    })?;
    let block = miner::finalize_template_block(prepared, nonce, &parent_hash)
        .map_err(|err| HarnessError::msg(format!("finalize mining template: {err}")))?;
    let (block_hash, block_file) = save_block(env.run_dir, &block)?;
    let height = parent_meta.height + 1;
    let mut cumulative_work = parent_meta.cumulative_work.clone();
    cumulative_work
        .add_pow2(solved_difficulty)
        .map_err(|err| HarnessError::msg(format!("cumulative work: {err}")))?;
    let common_payload = serde_json::json!({
        "block_hash": hex_encode(&block_hash),
        "parent_hash": hex_encode(&parent_hash),
        "block_file": block_file,
        "canonical": false,
        "height": height,
        "cumulative_work": cumulative_work.to_string(),
        "solved_difficulty": solved_difficulty,
        "announced_difficulty": announced_difficulty,
    });
    events.emit(env.node_name, "block_submitted", common_payload)?;

    let (status, response, duration_ms) =
        http_post(env.client, &format!("{api_url}/blocks"), &block)?;
    if status != 200 {
        let reason = response
            .as_str()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| response.to_string());
        events.emit(
            env.node_name,
            "block_rejected",
            serde_json::json!({
                "block_hash": hex_encode(&block_hash),
                "parent_hash": hex_encode(&parent_hash),
                "block_file": block_file,
                "canonical": false,
                "reason": reason,
                "duration_ms": duration_ms,
            }),
        )?;
        return Err(HarnessError::msg(format!(
            "block {} rejected with HTTP {status}: {reason}",
            hex_encode(&block_hash)
        )));
    }
    let canonical = response
        .get("canonical")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let response_tip = field_str(&response, "tip_hash").unwrap_or("").to_string();
    events.emit(
        env.node_name,
        "block_accepted",
        serde_json::json!({
            "block_hash": hex_encode(&block_hash),
            "parent_hash": hex_encode(&parent_hash),
            "block_file": block_file,
            "canonical": canonical,
            "height": height,
            "cumulative_work": cumulative_work.to_string(),
            "solved_difficulty": solved_difficulty,
            "announced_difficulty": announced_difficulty,
            "tip_hash": response_tip,
            "duration_ms": duration_ms,
        }),
    )?;
    if canonical {
        events.emit(
            env.node_name,
            "tip_changed",
            serde_json::json!({
                "block_hash": hex_encode(&block_hash),
                "parent_hash": hex_encode(&parent_hash),
                "block_file": block_file,
                "canonical": true,
                "height": height,
                "cumulative_work": cumulative_work.to_string(),
                "solved_difficulty": solved_difficulty,
                "announced_difficulty": announced_difficulty,
                "previous_tip_hash": hex_encode(&parent_hash),
            }),
        )?;
        let (supply, duration_ms) = http_get(env.client, &format!("{api_url}/supply"))?;
        events.emit(
            env.node_name,
            "supply_snapshot",
            serde_json::json!({
                "height": height,
                "tip_hash": field_str(&supply, "tip_hash"),
                "cumulative_work": field_str(&supply, "cumulative_work"),
                "solved_difficulty": field_u64(&supply, "tip_solved_difficulty"),
                "announced_difficulty": field_u64(&supply, "tip_announced_difficulty"),
                "initial_supply": field_str(&supply, "initial_supply"),
                "locked_supply": field_str(&supply, "locked_supply"),
                "outside_pool": field_str(&supply, "outside_pool"),
                "historical_available_supply": field_str(&supply, "historical_available_supply"),
                "duration_ms": duration_ms,
            }),
        )?;
    }
    Ok(block)
}

fn run_smoke(
    config: &RunConfig,
    run_dir: &Path,
    seed: u64,
    client: &Client,
    events: &mut EventSink<'_>,
    manifest: &manifest::Manifest,
) -> Result<(), HarnessError> {
    if manifest.nodes.is_empty() {
        return Err(HarnessError::msg("smoke requires at least one node"));
    }
    let miner0 = config
        .miners
        .first()
        .ok_or_else(|| HarnessError::msg("smoke requires at least one miner"))?;
    let miner0_sk = miner_secret(seed, 0);
    let mut store = BodyStore::new(&config.profile);
    let api0 = manifest.nodes[0].api_url.clone();
    let mine_env = MineEnv {
        profile: &config.profile,
        run_dir,
        client,
        seed,
        node_name: "node-0",
    };

    let block1 = mine_block(
        &mine_env,
        &api0,
        &mut store,
        miner0,
        &miner0_sk,
        Vec::new(),
        events,
    )?;
    store.insert(block1.clone());
    let lead_tx = &block1.transactions[0];
    let payout_output = lead_tx
        .outputs
        .get(1)
        .ok_or_else(|| HarnessError::msg("smoke block 1 did not produce a miner payout"))?;
    let payout_amount = payout_output.amount();
    if payout_amount <= 1_000 {
        return Err(HarnessError::msg(format!(
            "smoke needs a payout above 1000 units, got {payout_amount}"
        )));
    }
    let payout_id = OutputId::new(lead_tx.hash(), 1);
    events.emit(
        "node-0",
        "miner_funded",
        serde_json::json!({
            "miner": miner0.id,
            "tx_hash": hex_encode(&lead_tx.hash()),
            "output_id": payout_id.to_string(),
            "amount": payout_amount.to_string(),
        }),
    )?;

    let recipient_sk = miner_secret(seed, 1);
    let recipient_pk = keypair(&recipient_sk).verifying_key().to_bytes();
    let fee = 1_000_u64;
    let spend_amount = payout_amount - fee;
    let output = Output::new_v1(spend_amount, &recipient_pk, &[0x55; 32]);
    let digest = sighash([&payout_id], [&output]);
    let input = Input::builder()
        .with_output_id(payout_id)
        .sign(&miner0_sk, digest)
        .build()
        .ok_or_else(|| HarnessError::msg("sign smoke transaction"))?;
    let tx = Transaction::new(vec![input], vec![output]);
    let tx_hash_hex = hex_encode(&tx.hash());
    let (status, response, duration_ms) = http_post(client, &format!("{api0}/transactions"), &tx)?;
    if status != 201 {
        return Err(HarnessError::msg(format!(
            "smoke transaction rejected with HTTP {status}: {response}"
        )));
    }
    events.emit(
        "node-0",
        "tx_submitted",
        serde_json::json!({
            "tx_hash": tx_hash_hex,
            "fee": fee.to_string(),
            "vsize": tx.vsize() as u64,
            "spending_output": payout_id.to_string(),
            "recipient_output_amount": spend_amount.to_string(),
            "duration_ms": duration_ms,
        }),
    )?;

    let miner1 = config.miners.get(1).unwrap_or(miner0);
    let miner1_sk = if config.miners.len() > 1 {
        miner_secret(seed, 1)
    } else {
        miner0_sk
    };
    let block2 = mine_block(
        &mine_env,
        &api0,
        &mut store,
        miner1,
        &miner1_sk,
        vec![tx.clone()],
        events,
    )?;
    store.insert(block2.clone());

    let (settlement, duration_ms) = http_get(
        client,
        &format!("{api0}/transactions/{tx_hash_hex}/settlement"),
    )?;
    if settlement
        .get("canonical")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return Err(HarnessError::msg(format!(
            "smoke transaction was not canonically settled: {settlement}"
        )));
    }
    events.emit(
        "node-0",
        "tx_confirmed",
        serde_json::json!({
            "tx_hash": tx_hash_hex,
            "block_hash": field_str(&settlement, "block_hash"),
            "confirmations": field_u64(&settlement, "confirmations"),
            "credited_work": field_str(&settlement, "credited_work"),
            "included_height": field_u64(&settlement, "included_height"),
            "canonical": true,
            "duration_ms": duration_ms,
        }),
    )?;

    let block3 = mine_block(
        &mine_env,
        &api0,
        &mut store,
        miner0,
        &miner0_sk,
        Vec::new(),
        events,
    )?;
    let final_hash = hex_encode(&block3.header().hash());
    let (_, final_block_file) = save_block(run_dir, &block3)?;

    for node in &manifest.nodes {
        let info = wait_tip(client, &node.api_url, &final_hash, Duration::from_secs(20))?;
        let node_name = format!("node-{}", node.index);
        if node.index != 0 {
            events.emit(
                &node_name,
                "tip_changed",
                serde_json::json!({
                    "block_hash": final_hash,
                    "parent_hash": hex_encode(&block3.prev_block_hash),
                    "block_file": final_block_file,
                    "canonical": true,
                    "height": field_u64(&info, "tip_height"),
                    "cumulative_work": field_str(&info, "cumulative_work"),
                    "solved_difficulty": field_u64(&info, "tip_solved_difficulty"),
                    "announced_difficulty": field_u64(&info, "tip_announced_difficulty"),
                }),
            )?;
        }
        let (supply, duration_ms) = http_get(client, &format!("{}/supply", node.api_url))?;
        events.emit(
            &node_name,
            "supply_snapshot",
            serde_json::json!({
                "height": field_u64(&info, "tip_height"),
                "tip_hash": field_str(&supply, "tip_hash"),
                "cumulative_work": field_str(&supply, "cumulative_work"),
                "solved_difficulty": field_u64(&supply, "tip_solved_difficulty"),
                "announced_difficulty": field_u64(&supply, "tip_announced_difficulty"),
                "initial_supply": field_str(&supply, "initial_supply"),
                "locked_supply": field_str(&supply, "locked_supply"),
                "outside_pool": field_str(&supply, "outside_pool"),
                "historical_available_supply": field_str(&supply, "historical_available_supply"),
                "duration_ms": duration_ms,
            }),
        )?;
    }
    Ok(())
}

fn run_skeleton(
    config: &RunConfig,
    client: &Client,
    events: &mut EventSink<'_>,
    manifest: &manifest::Manifest,
) -> Result<(), HarnessError> {
    events.emit(
        "controller",
        "scenario_skeleton",
        serde_json::json!({
            "scenario": config.scenario.as_str(),
            "note": "controller skeleton ready; comparison implementation follows in #96-#99",
        }),
    )?;
    for node in &manifest.nodes {
        let node_name = format!("node-{}", node.index);
        let (info, _) = http_get(client, &format!("{}/info", node.api_url))?;
        let (supply, duration_ms) = http_get(client, &format!("{}/supply", node.api_url))?;
        events.emit(
            &node_name,
            "supply_snapshot",
            serde_json::json!({
                "height": field_u64(&info, "tip_height"),
                "tip_hash": field_str(&supply, "tip_hash"),
                "cumulative_work": field_str(&supply, "cumulative_work"),
                "solved_difficulty": field_u64(&supply, "tip_solved_difficulty"),
                "announced_difficulty": field_u64(&supply, "tip_announced_difficulty"),
                "initial_supply": field_str(&supply, "initial_supply"),
                "locked_supply": field_str(&supply, "locked_supply"),
                "outside_pool": field_str(&supply, "outside_pool"),
                "historical_available_supply": field_str(&supply, "historical_available_supply"),
                "duration_ms": duration_ms,
            }),
        )?;
    }
    Ok(())
}

/// Execute all configured repetitions.
pub fn execute(config: RunConfig) -> Result<(), HarnessError> {
    install_signal_handlers();
    check_interrupted()?;
    if config.repetitions == 1 {
        run_one(&config.out, &config, 0, 1, config.seed)?;
        return Ok(());
    }
    if config.out.exists()
        && fs::read_dir(&config.out)
            .map_err(|err| HarnessError::msg(format!("read {}: {err}", config.out.display())))?
            .next()
            .is_some()
    {
        return Err(HarnessError::msg(format!(
            "output directory {} must be fresh or empty",
            config.out.display()
        )));
    }
    fs::create_dir_all(&config.out)?;
    let mut summaries = Vec::new();
    for index in 0..config.repetitions {
        let repetition_dir = config.out.join(format!("repetition-{index}"));
        let seed = config.seed.wrapping_add(index);
        let summary = run_one(&repetition_dir, &config, index, config.repetitions, seed)?;
        summaries.push(summary);
    }
    let network_id = summaries
        .first()
        .map(|summary| summary.network_id.clone())
        .unwrap_or_default();
    let genesis_hash = summaries
        .first()
        .map(|summary| summary.genesis_hash.clone())
        .unwrap_or_default();
    let matching = summaries
        .iter()
        .all(|summary| summary.network_id == network_id && summary.genesis_hash == genesis_hash);
    let comparison = manifest::Comparison {
        schema_version: manifest::SCHEMA_VERSION,
        scenario: config.scenario.as_str().into(),
        repetitions: summaries,
        matching_network_identity: matching,
        notes: vec![
            "Each repetition used a distinct recorded seed, fresh storage paths, fresh ports, and a run-unique network namespace.".into(),
            "Compare deterministic protocol fields across repetitions; wall-clock latency and ts_utc timestamps vary.".into(),
        ],
    };
    comparison.write(&config.out)?;
    Ok(())
}

fn run_one(
    base_dir: &Path,
    config: &RunConfig,
    repetition_index: u64,
    repetition_count: u64,
    seed: u64,
) -> Result<manifest::Summary, HarnessError> {
    let base_dir_buf = absolute_path(base_dir)?;
    let base_dir = base_dir_buf.as_path();
    if base_dir.exists()
        && fs::read_dir(base_dir)
            .map_err(|err| HarnessError::msg(format!("read {}: {err}", base_dir.display())))?
            .next()
            .is_some()
    {
        return Err(HarnessError::msg(format!(
            "output directory {} must be fresh or empty",
            base_dir.display()
        )));
    }
    fs::create_dir_all(base_dir)?;
    fs::create_dir_all(base_dir.join("nodes"))?;
    fs::create_dir_all(base_dir.join("logs"))?;
    fs::create_dir_all(base_dir.join("blocks"))?;

    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0);
    let counter = RUN_COUNTER.fetch_add(1, Ordering::SeqCst);
    let run_id = format!(
        "{}-{}-{}-{}",
        config.scenario.as_str(),
        unix_ms,
        std::process::id(),
        counter
    );
    let network_namespace = format!("helm-exp-{run_id}");
    let revision = git_revision();
    let started_at = now_rfc3339();

    let profile_env = if config.profile_selection == "helm-revised-pilot-v1" {
        "helm-revised-pilot-v1".to_string()
    } else {
        let profile_json = config
            .profile
            .to_json_pretty()
            .map_err(|err| HarnessError::msg(format!("serialize canonical profile: {err}")))?;
        let profile_path = base_dir.join("profile.json");
        fs::write(&profile_path, profile_json)?;
        let absolute = fs::canonicalize(&profile_path).unwrap_or(profile_path);
        format!("file:{}", absolute.display())
    };

    let (block_target, tx_count) = match config.scenario {
        ScenarioArg::Smoke => (3, 1),
        _ => (0, 0),
    };
    let mut manifest = manifest::Manifest {
        schema_version: manifest::SCHEMA_VERSION,
        run_id: run_id.clone(),
        scenario: config.scenario.as_str().into(),
        started_at,
        finished_at: None,
        git_revision: revision.clone(),
        node_binary: config.node_bin.clone(),
        node_binary_revision: revision,
        profile_selection: config.profile_selection.clone(),
        profile: config.profile_json.clone(),
        network_id: hex_encode(&config.profile.network_id),
        genesis_hash: hex_encode(&config.profile.genesis_hash),
        network_namespace,
        duration_secs: config.duration_secs,
        seed,
        repetition_index,
        repetition_count,
        attempts_per_sec: config.attempts_per_sec,
        drop_at_ms: config.drop_at_ms,
        nodes: Vec::new(),
        miners: config.miners.clone(),
        workload: manifest::WorkloadRecord {
            kind: config.scenario.as_str().into(),
            duration_secs: config.duration_secs,
            attempts_per_sec: config.attempts_per_sec,
            tx_count,
            block_target,
            drop_at_ms: config.drop_at_ms,
            details: serde_json::json!({
                "smoke": config.scenario == ScenarioArg::Smoke,
                "nodes": config.nodes,
                "delays_ms": config.delays_ms,
            }),
        },
        block_dir: "blocks".into(),
        status: manifest::RunStatus::Failed,
        error: None,
    };

    let client = http_client()?;
    let run_started = Instant::now();
    let mut observations = manifest::ObservationLog::create(base_dir)?;
    let mut events = EventSink {
        log: &mut observations,
        started: run_started,
    };
    let mut processes: Vec<NodeProcess> = Vec::new();

    let run_result: Result<(), HarnessError> = (|| {
        for index in 0..config.nodes {
            check_interrupted()?;
            let api_port = reserve_port()?;
            let p2p_port = reserve_port()?;
            let node_dir = base_dir.join("nodes").join(format!("node-{index}"));
            fs::create_dir_all(&node_dir)?;
            let db_path = node_dir.join("index.db");
            let block_path = node_dir.join("blocks.dat");
            let log_rel = format!("logs/node-{index}.log");
            let log_path = base_dir.join(&log_rel);
            let log_file = File::create(&log_path)?;
            let log_clone = log_file.try_clone()?;

            let mut command = Command::new(&config.node_bin);
            command
                .current_dir(&node_dir)
                .env_clear()
                .env("HELM_INDEX_DB_PATH", &db_path)
                .env("HELM_BLOCK_FILE", &block_path)
                .env("HELM_NETWORK_NAME", &manifest.network_namespace)
                .env("HELM_NETWORK_PROFILE", &profile_env)
                .env("HELM_API_PORT", api_port.to_string())
                .env("HELM_P2P_PORT", p2p_port.to_string())
                .env("HELM_SECRET_KEY", hex_encode(&derive_secret(seed, index)))
                .env("HELM_MDNS", "false")
                .env("HELM_PEER_DISCOVERY", "explicit")
                .env(
                    "HELM_BLOCK_PROPAGATION_DELAY_MS",
                    config.delays_ms[index].to_string(),
                )
                .env("HELM_API_BIND", "127.0.0.1")
                .env("HELM_API_CORS_ORIGINS", "")
                .env("HELM_API_RATE_LIMIT_PER_MIN", "0")
                .env("HELM_API_MAX_BODY_BYTES", "1048576")
                .env("HELM_API_TIMEOUT_SECS", "30")
                .env("HELM_MIN_RELAY_FEE_RATE", "0")
                .env("HELM_BLOCK_CHUNK_SIZE", "")
                // Mask any ancestor `.env` mining/bootstrap/discovery settings.
                .env("HELM_MINING_DIFFICULTY", "")
                .env("HELM_MINING_NEXT_MASK", "")
                .env("HELM_MINING_POOL_DRAW", "")
                .env("HELM_MINING_SPONSOR_OUTPUTS", "")
                .env("HELM_MINING_PAYOUTS", "")
                .env("HELM_MINING_LAZY", "true")
                .env("HELM_TEST_SLOW_HANDLER_MS", "")
                .env("RUST_LOG", "info")
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_clone));
            if index > 0 {
                let boot_multiaddr = manifest.nodes[0].multiaddr.clone();
                command.env("HELM_BOOTSTRAP_MULTIADDR", boot_multiaddr);
            } else {
                command.env("HELM_BOOTSTRAP_MULTIADDR", "");
            }
            let child = command.spawn().map_err(|err| {
                HarnessError::msg(format!(
                    "spawn node binary `{}` for node-{index}: {err}",
                    config.node_bin
                ))
            })?;
            let multiaddr = format!("/ip4/127.0.0.1/tcp/{p2p_port}");
            let record = manifest::NodeRecord {
                index,
                api_url: format!("http://127.0.0.1:{api_port}"),
                api_port,
                p2p_port,
                multiaddr,
                delay_ms: config.delays_ms[index],
                storage_path: format!("nodes/node-{index}/index.db"),
                block_path: format!("nodes/node-{index}/blocks.dat"),
                log_path: log_rel,
                pid: child.id(),
            };
            manifest.nodes.push(record.clone());
            processes.push(NodeProcess {
                record: record.clone(),
                child,
                finished: false,
            });
            let (info, ready_ms) =
                wait_node_ready(&client, &record, &config.profile, base_dir, &mut processes)?;
            events.emit(
                &format!("node-{index}"),
                "node_ready",
                serde_json::json!({
                    "node_index": index,
                    "api_url": record.api_url,
                    "p2p_port": record.p2p_port,
                    "profile": config.profile.name,
                    "network_id": manifest.network_id,
                    "genesis_hash": manifest.genesis_hash,
                    "tip_hash": field_str(&info, "tip_hash"),
                    "tip_height": field_u64(&info, "tip_height"),
                    "duration_ms": ready_ms,
                }),
            )?;
        }

        // Connect every non-bootstrap node explicitly to node-0.
        if let Some(boot) = manifest.nodes.first().cloned() {
            for record in manifest.nodes.iter().skip(1) {
                connect_explicit(&client, record, &boot.multiaddr)?;
            }
        }
        for record in &manifest.nodes {
            let (info, duration_ms) = http_get(&client, &format!("{}/info", record.api_url))?;
            let peers = info
                .get("peers")
                .cloned()
                .unwrap_or_else(|| serde_json::json!([]));
            let peer_count = peers.as_array().map_or(0, Vec::len);
            events.emit(
                &format!("node-{}", record.index),
                "node_connected",
                serde_json::json!({
                    "node_index": record.index,
                    "peers": peers,
                    "peer_count": peer_count,
                    "duration_ms": duration_ms,
                }),
            )?;
        }

        match config.scenario {
            ScenarioArg::Smoke => {
                run_smoke(config, base_dir, seed, &client, &mut events, &manifest)?
            }
            _ => run_skeleton(config, &client, &mut events, &manifest)?,
        }
        Ok(())
    })();

    let shutdown_result = shutdown_processes(&mut processes);
    let final_result = match (run_result, shutdown_result) {
        (Err(err), _) => Err(err),
        (Ok(()), Err(err)) => Err(err),
        (Ok(()), Ok(())) => Ok(()),
    };
    match &final_result {
        Ok(()) => {
            manifest.status = manifest::RunStatus::Completed;
            manifest.error = None;
        }
        Err(err) => {
            manifest.status = if interrupted() {
                manifest::RunStatus::Aborted
            } else {
                manifest::RunStatus::Failed
            };
            manifest.error = Some(err.to_string());
            let _ = observations.emit(
                &now_rfc3339(),
                run_started.elapsed().as_millis() as u64,
                "controller",
                "error",
                serde_json::json!({
                    "status": manifest.status.as_str(),
                    "message": err.to_string(),
                }),
            );
        }
    }
    manifest.finished_at = Some(now_rfc3339());
    manifest.write(base_dir)?;
    let summary = manifest::summarize(base_dir, &manifest)?;
    summary.write(base_dir, &manifest)?;
    final_result?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_record(index: usize, pid: u32) -> manifest::NodeRecord {
        manifest::NodeRecord {
            index,
            api_url: format!("http://127.0.0.1:{}", 40000 + index as u16),
            api_port: 0,
            p2p_port: 0,
            multiaddr: "/ip4/127.0.0.1/tcp/0".into(),
            delay_ms: 0,
            storage_path: "nodes/node-0/index.db".into(),
            block_path: "nodes/node-0/blocks.dat".into(),
            log_path: "logs/node-0.log".into(),
            pid,
        }
    }

    fn sleep_child() -> Child {
        Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep child")
    }

    #[test]
    fn shutdown_processes_reaps_children() {
        let child = sleep_child();
        let pid = child.id();
        let mut processes = vec![NodeProcess {
            record: test_record(0, pid),
            child,
            finished: false,
        }];
        assert!(Path::new(&format!("/proc/{pid}")).exists());
        shutdown_processes(&mut processes).unwrap();
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }

    #[test]
    fn drop_reaps_child() {
        let child = sleep_child();
        let pid = child.id();
        {
            let _process = NodeProcess {
                record: test_record(1, pid),
                child,
                finished: false,
            };
            assert!(Path::new(&format!("/proc/{pid}")).exists());
        }
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}
