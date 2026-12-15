//! Process lifecycle, HTTP controller, smoke workload, and run execution.

use crate::{
    BUNDLED_NODE_BIN, HarnessError, RunConfig, ScenarioArg, dispute, manifest, pacing, sponsorship,
};
use helm_core::{
    Block, Hash, Input, MAX_BLOCK_SIZE, NetworkProfile, Output, OutputId, SecretKey, Transaction,
    VirtualSize, keypair,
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
    if let Some(revision) = option_env!("HELM_EXPERIMENT_BUILD_REVISION") {
        return revision.into();
    }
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

#[derive(serde::Deserialize)]
struct PacedMempoolEntry {
    fee: u64,
    transaction: Transaction,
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
        self.emit_at(elapsed_ms, node, event, payload)
    }

    fn emit_at(
        &mut self,
        elapsed_ms: u64,
        node: &str,
        event: &str,
        payload: serde_json::Value,
    ) -> Result<(), HarnessError> {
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
    let final_block_file = format!("blocks/{final_hash}.json");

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

struct PacedBlock {
    block: Block,
    canonical: bool,
    response: serde_json::Value,
}

fn descends_from(store: &BodyStore, block_hash: Hash, ancestor: Hash) -> bool {
    let mut cursor = block_hash;
    let mut guard = 0usize;
    loop {
        if cursor == ancestor {
            return true;
        }
        if cursor == [0u8; 32] || guard > 100_000 {
            return false;
        }
        let Some(block) = store.blocks.get(&cursor) else {
            return false;
        };
        cursor = block.prev_block_hash;
        guard += 1;
    }
}

#[allow(clippy::too_many_arguments)]
fn note_propagation(
    node_index: usize,
    tip_hash: &str,
    logical_ms: u64,
    accepted_blocks: &HashMap<Hash, (Instant, u64, usize)>,
    propagated: &mut HashSet<(usize, Hash)>,
    events: &mut EventSink<'_>,
) -> Result<(), HarnessError> {
    let Ok(hash) = decode_hash(tip_hash) else {
        return Ok(());
    };
    let Some((accepted_at, accepted_logical, origin)) = accepted_blocks.get(&hash) else {
        return Ok(());
    };
    if *origin == node_index || !propagated.insert((node_index, hash)) {
        return Ok(());
    }
    events.emit_at(
        logical_ms,
        &format!("node-{node_index}"),
        "block_propagated",
        serde_json::json!({
            "block_hash": hex_encode(&hash),
            "origin_node": origin,
            "node_index": node_index,
            "delay_ms": accepted_at.elapsed().as_secs_f64() * 1000.0,
            "delay_logical_ms": logical_ms.saturating_sub(*accepted_logical),
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn mine_paced_block(
    config: &RunConfig,
    run_dir: &Path,
    client: &Client,
    store: &mut BodyStore,
    origin_url: &str,
    parent_hash: Hash,
    miner_cfg: &manifest::MinerConfig,
    miner_sk: &SecretKey,
    next_mask: Hash,
    next_pool_amount: u64,
    ordinary_inputs: Vec<Input>,
    extra_signing_keys: Vec<SecretKey>,
    payout_outputs: Vec<Output>,
    extra_transactions: Vec<Transaction>,
    logical_ms: u64,
    events: &mut EventSink<'_>,
) -> Result<Option<PacedBlock>, HarnessError> {
    if interrupted() {
        return Err(HarnessError::msg("interrupted by signal"));
    }
    ensure_chain(client, origin_url, store, &config.profile, parent_hash)?;
    let view = helm_core::ReplayView::from_ledger(&*store, &config.profile, &parent_hash)
        .map_err(|err| HarnessError::msg(format!("build parent view: {err}")))?;
    let parent_meta = view.metadata().clone();
    let parent_lutxo = view
        .get_output(&parent_meta.lead_output)
        .ok_or_else(|| HarnessError::msg("parent LUTXO missing from replay view"))?;
    let parent_mask = *parent_lutxo
        .mask()
        .ok_or_else(|| HarnessError::msg("parent LUTXO is not Version 0"))?;
    let solved_difficulty = u16::try_from(mask_difficulty(&parent_mask))
        .map_err(|_| HarnessError::msg("solved difficulty does not fit u16"))?;
    let announced_difficulty = u16::try_from(mask_difficulty(&next_mask))
        .map_err(|_| HarnessError::msg("announced difficulty does not fit u16"))?;
    let prepared = match miner::prepare_mining_template(
        &view,
        &config.profile,
        miner_sk,
        miner::MiningTemplateRequest {
            parent_hash,
            next_mask,
            next_pool_amount,
            ordinary_inputs,
            extra_signing_keys,
            payout_outputs,
            extra_transactions,
        },
    ) {
        Ok(prepared) => prepared,
        Err(err) => {
            events.emit_at(
                logical_ms,
                "controller",
                "attempt_failed",
                serde_json::json!({
                    "miner": miner_cfg.id,
                    "reason": err.to_string(),
                    "parent_hash": hex_encode(&parent_hash),
                }),
            )?;
            return Ok(None);
        }
    };
    let cap = pacing::nonce_attempt_cap(solved_difficulty).max(1);
    let Some(nonce) = miner::find_template_nonce(&prepared, 0..cap) else {
        events.emit_at(
            logical_ms,
            "controller",
            "attempt_failed",
            serde_json::json!({
                "miner": miner_cfg.id,
                "reason": "nonce_search_exhausted",
                "parent_hash": hex_encode(&parent_hash),
            }),
        )?;
        return Ok(None);
    };
    let block = match miner::finalize_template_block(prepared, nonce, &parent_hash) {
        Ok(block) => block,
        Err(err) => {
            events.emit_at(
                logical_ms,
                "controller",
                "attempt_failed",
                serde_json::json!({
                    "miner": miner_cfg.id,
                    "reason": err.to_string(),
                    "parent_hash": hex_encode(&parent_hash),
                }),
            )?;
            return Ok(None);
        }
    };
    let (block_hash, block_file) = save_block(run_dir, &block)?;
    let height = parent_meta.height + 1;
    let mut cumulative_work = parent_meta.cumulative_work.clone();
    cumulative_work
        .add_pow2(solved_difficulty)
        .map_err(|err| HarnessError::msg(format!("cumulative work: {err}")))?;
    events.emit_at(
        logical_ms,
        &miner_cfg.id,
        "block_submitted",
        serde_json::json!({
            "miner": miner_cfg.id,
            "block_hash": hex_encode(&block_hash),
            "parent_hash": hex_encode(&parent_hash),
            "block_file": block_file,
            "canonical": false,
            "height": height,
            "cumulative_work": cumulative_work.to_string(),
            "solved_difficulty": solved_difficulty,
            "announced_difficulty": announced_difficulty,
            "next_mask": hex_encode(&next_mask),
        }),
    )?;
    let (status, response, duration_ms) =
        http_post(client, &format!("{origin_url}/blocks"), &block)?;
    if status != 200 {
        let reason = response
            .as_str()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| response.to_string());
        events.emit_at(
            logical_ms,
            &miner_cfg.id,
            "block_rejected",
            serde_json::json!({
                "miner": miner_cfg.id,
                "block_hash": hex_encode(&block_hash),
                "parent_hash": hex_encode(&parent_hash),
                "block_file": block_file,
                "canonical": false,
                "reason": reason,
                "duration_ms": duration_ms,
            }),
        )?;
        return Ok(None);
    }
    let canonical = response
        .get("canonical")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let response_tip = field_str(&response, "tip_hash").unwrap_or("").to_string();
    events.emit_at(
        logical_ms,
        &miner_cfg.id,
        "block_accepted",
        serde_json::json!({
            "miner": miner_cfg.id,
            "block_hash": hex_encode(&block_hash),
            "parent_hash": hex_encode(&parent_hash),
            "block_file": block_file,
            "canonical": canonical,
            "height": height,
            "cumulative_work": cumulative_work.to_string(),
            "solved_difficulty": solved_difficulty,
            "announced_difficulty": announced_difficulty,
            "next_mask": hex_encode(&next_mask),
            "tip_hash": response_tip,
            "duration_ms": duration_ms,
        }),
    )?;
    if canonical {
        events.emit_at(
            logical_ms,
            &miner_cfg.id,
            "tip_changed",
            serde_json::json!({
                "miner": miner_cfg.id,
                "block_hash": hex_encode(&block_hash),
                "parent_hash": hex_encode(&parent_hash),
                "block_file": block_file,
                "canonical": true,
                "height": height,
                "cumulative_work": cumulative_work.to_string(),
                "solved_difficulty": solved_difficulty,
                "announced_difficulty": announced_difficulty,
                "next_mask": hex_encode(&next_mask),
                "previous_tip_hash": hex_encode(&parent_hash),
            }),
        )?;
        let (supply, duration_ms) = http_get(client, &format!("{origin_url}/supply"))?;
        events.emit_at(
            logical_ms,
            &miner_cfg.id,
            "supply_snapshot",
            serde_json::json!({
                "miner": miner_cfg.id,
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
    Ok(Some(PacedBlock {
        block,
        canonical,
        response,
    }))
}

fn run_miner_monetary(
    config: &RunConfig,
    run_dir: &Path,
    seed: u64,
    client: &Client,
    events: &mut EventSink<'_>,
    manifest: &manifest::Manifest,
) -> Result<(), HarnessError> {
    let duration_ms = config.duration_secs.saturating_mul(1000);
    let mut store = BodyStore::new(&config.profile);
    let initial_difficulty = mask_difficulty(&config.profile.initial_mask) as u16;
    let mut current_difficulty = initial_difficulty;
    let mut clocks: Vec<pacing::MinerClock> = config
        .miners
        .iter()
        .enumerate()
        .map(|(index, miner)| {
            let mut clock = pacing::MinerClock::new(
                seed,
                index,
                miner.id.clone(),
                pacing::miner_rate(config.attempts_per_sec, miner.weight_bps),
            );
            clock.reset_from(0, initial_difficulty);
            clock
        })
        .collect();
    let contributor_sk = derive_secret(seed ^ 0x0043_4f4e_5452_4942, 0);
    let contributor_pk = keypair(&contributor_sk).verifying_key().to_bytes();
    let mut contributor_outputs: HashMap<Hash, OutputId> = HashMap::new();
    let mut dropped = false;
    let mut inherited_drop_difficulty: Option<u16> = None;
    let mut first_post_drop_recorded = false;
    let mut recovered_lower = false;
    let mut post_drop_blocks = 0u64;
    let mut node_chain_tips = vec![config.profile.genesis_hash; manifest.nodes.len()];
    let mut accepted_blocks: HashMap<Hash, (Instant, u64, usize)> = HashMap::new();
    let mut propagated: HashSet<(usize, Hash)> = HashSet::new();

    events.emit_at(
        0,
        "controller",
        "scenario_start",
        serde_json::json!({
            "scenario": config.scenario.as_str(),
            "attempts_per_sec": config.attempts_per_sec,
            "fee_demand": config.fee_demand,
            "contribution": config.contribution,
            "miners": config.miners,
        }),
    )?;

    loop {
        check_interrupted()?;
        let Some((next_at, miner_index)) = clocks
            .iter()
            .enumerate()
            .min_by_key(|(index, clock)| (clock.next_at_ms(), *index))
            .map(|(index, clock)| (clock.next_at_ms(), index))
        else {
            break;
        };
        if let Some(drop_at_ms) = config.drop_at_ms
            && !dropped
            && next_at >= drop_at_ms
            && drop_at_ms <= duration_ms
        {
            dropped = true;
            inherited_drop_difficulty = Some(current_difficulty);
            for clock in &mut clocks {
                clock.set_dropped(true);
                clock.reset_from(drop_at_ms, current_difficulty);
            }
            events.emit_at(
                drop_at_ms,
                "controller",
                "hash_rate_drop",
                serde_json::json!({
                    "drop_at_ms": drop_at_ms,
                    "factor": pacing::HASH_RATE_DROP_FACTOR,
                    "attempts_per_sec_after": config.attempts_per_sec as f64
                        * pacing::HASH_RATE_DROP_FACTOR,
                    "inherited_difficulty": current_difficulty,
                }),
            )?;
            continue;
        }
        if next_at > duration_ms {
            break;
        }
        let now_ms = next_at;
        let miner_cfg = &config.miners[miner_index];
        let miner_sk = miner_secret(seed, miner_index);
        let miner_pk = keypair(&miner_sk).verifying_key().to_bytes();
        let node_index = miner_index % manifest.nodes.len();
        let node = &manifest.nodes[node_index];
        let (info, _) = http_get(client, &format!("{}/info", node.api_url))?;
        let parent_hex = field_str(&info, "tip_hash")
            .ok_or_else(|| HarnessError::msg("node info missing tip_hash"))?;
        note_propagation(
            node_index,
            parent_hex,
            now_ms,
            &accepted_blocks,
            &mut propagated,
            events,
        )?;
        let parent_hash = decode_hash(parent_hex)?;
        ensure_chain(
            client,
            &node.api_url,
            &mut store,
            &config.profile,
            parent_hash,
        )?;
        let view = helm_core::ReplayView::from_ledger(&store, &config.profile, &parent_hash)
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

        let mut next_difficulty =
            pacing::choose_next_difficulty(&config.profile, solved_difficulty, miner_cfg.cost_rate);
        if config.scenario == ScenarioArg::ForkRecovery && dropped && post_drop_blocks == 0 {
            // The first Block after the drop reveals a lower successor Mask
            // (-3 Difficulty bits), so the following Block can recover speed.
            next_difficulty = solved_difficulty.saturating_sub(3);
        }
        let base_mask = decode_hash(&miner_cfg.start_mask)?;
        let next_mask = pacing::mask_for_difficulty(&base_mask, next_difficulty);
        let announced_difficulty = u16::try_from(mask_difficulty(&next_mask))
            .map_err(|_| HarnessError::msg("announced difficulty does not fit u16"))?;

        // Select valid, fee-qualified mempool Transactions in deterministic order.
        let (mempool_json, _) = http_get(client, &format!("{}/mempool", node.api_url))?;
        let mut mempool_entries: Vec<PacedMempoolEntry> = serde_json::from_value(mempool_json)
            .map_err(|err| HarnessError::msg(format!("decode mempool: {err}")))?;
        mempool_entries.retain(|entry| {
            miner_cfg
                .fee_threshold
                .is_none_or(|threshold| entry.fee >= threshold)
                && entry.transaction.verify(&view, &config.profile).is_ok()
        });
        mempool_entries.sort_by(|left, right| {
            right
                .fee
                .cmp(&left.fee)
                .then_with(|| left.transaction.hash().cmp(&right.transaction.hash()))
        });

        // Contribute the previous Block's reserved output as an ordinary Input.
        let mut ordinary_inputs = Vec::new();
        let mut extra_signing_keys = Vec::new();
        let mut contribution_amount = 0u64;
        if config.contribution > 0
            && let Some(output_id) = contributor_outputs.get(&parent_hash)
            && let Some(output) = view.get_output(output_id)
            && output.version() == helm_core::Version::ONE
        {
            let input = Input::builder()
                .with_output_id(*output_id)
                .with_public_key(contributor_pk)
                .build()
                .unwrap();
            ordinary_inputs.push(input);
            extra_signing_keys.push(contributor_sk);
            contribution_amount = output.amount();
        }
        let mut reserved_inputs: HashSet<OutputId> =
            ordinary_inputs.iter().map(Input::output_id).collect();
        let mut extra_transactions = Vec::new();
        let mut fees = 0u128;
        let mut extra_vsize = 0usize;
        for entry in mempool_entries {
            if entry
                .transaction
                .inputs
                .iter()
                .any(|input| reserved_inputs.contains(&input.output_id()))
            {
                continue;
            }
            let tx_vsize = entry.transaction.vsize();
            if extra_vsize + tx_vsize + 512 > MAX_BLOCK_SIZE {
                break;
            }
            for input in &entry.transaction.inputs {
                reserved_inputs.insert(input.output_id());
            }
            extra_vsize += tx_vsize;
            fees = fees
                .checked_add(entry.fee as u128)
                .ok_or_else(|| HarnessError::msg("fee overflow"))?;
            extra_transactions.push(entry.transaction);
        }

        let permitted = config.profile.reward(solved_difficulty).min(parent_amount);
        let draw = draw_amount(&miner_cfg.draw_policy, permitted)?;
        let recycle_fees = miner_cfg.draw_policy.eq_ignore_ascii_case("none");
        let base_next = if recycle_fees {
            parent_amount as u128 + fees
        } else {
            (parent_amount - draw) as u128
        };
        let next_pool_u128 = base_next
            .checked_add(contribution_amount as u128)
            .ok_or_else(|| HarnessError::msg("next pool overflow"))?;
        if next_pool_u128 > config.profile.initial_supply as u128 {
            events.emit_at(
                now_ms,
                "controller",
                "attempt_failed",
                serde_json::json!({
                    "miner": miner_cfg.id,
                    "reason": "next_pool_exceeds_initial_supply",
                    "parent_hash": hex_encode(&parent_hash),
                }),
            )?;
            clocks[miner_index].reset_from(now_ms, current_difficulty);
            continue;
        }
        let next_pool_amount = u64::try_from(next_pool_u128)
            .map_err(|_| HarnessError::msg("next pool exceeds u64"))?;
        let total_in = (parent_amount as u128)
            .checked_add(contribution_amount as u128)
            .and_then(|value| value.checked_add(fees))
            .ok_or_else(|| HarnessError::msg("value overflow"))?;
        let payout_u128 = total_in
            .checked_sub(next_pool_amount as u128)
            .ok_or_else(|| HarnessError::msg("conservation underflow"))?;
        let payout =
            u64::try_from(payout_u128).map_err(|_| HarnessError::msg("payout exceeds u64"))?;

        let mut payout_outputs = Vec::new();
        let mut miner_payout = 0u64;
        let mut contribution_reserve = 0u64;
        if payout > 0 {
            if config.contribution > 0 {
                contribution_reserve = config.contribution.min(payout);
                miner_payout = payout - contribution_reserve;
                if miner_payout > 0 {
                    payout_outputs.push(Output::new_v1(miner_payout, &miner_pk, &[0; 32]));
                }
                payout_outputs.push(Output::new_v1(
                    contribution_reserve,
                    &contributor_pk,
                    &[0xC0; 32],
                ));
            } else {
                miner_payout = payout;
                payout_outputs.push(Output::new_v1(miner_payout, &miner_pk, &[0; 32]));
            }
        }
        let contributor_output_index = payout_outputs.len() as u8;

        let result = mine_paced_block(
            config,
            run_dir,
            client,
            &mut store,
            &node.api_url,
            parent_hash,
            miner_cfg,
            &miner_sk,
            next_mask,
            next_pool_amount,
            ordinary_inputs,
            extra_signing_keys,
            payout_outputs,
            extra_transactions,
            now_ms,
            events,
        )?;
        match result {
            Some(PacedBlock {
                block,
                canonical,
                response,
            }) => {
                let block_hash = block.header().hash();
                store.insert(block.clone());
                if canonical {
                    let previous_tip = node_chain_tips[node_index];
                    let is_extension = previous_tip == block_hash
                        || descends_from(&store, block_hash, previous_tip);
                    if !is_extension {
                        events.emit_at(
                            now_ms,
                            &miner_cfg.id,
                            "branch_switch",
                            serde_json::json!({
                                "miner": miner_cfg.id,
                                "node_index": node_index,
                                "block_hash": hex_encode(&block_hash),
                                "parent_hash": hex_encode(&parent_hash),
                                "previous_canonical_tip_hash": hex_encode(&previous_tip),
                                "height": block_height_from_response(&response),
                                "cumulative_work": response
                                    .get("cumulative_work")
                                    .cloned()
                                    .unwrap_or(serde_json::Value::Null),
                            }),
                        )?;
                    }
                    node_chain_tips[node_index] = block_hash;
                    accepted_blocks.insert(block_hash, (Instant::now(), now_ms, node_index));
                    let confirmed_height = block_height_from_response(&response);
                    for transaction in block.transactions.iter().skip(1) {
                        events.emit_at(
                            now_ms,
                            &miner_cfg.id,
                            "tx_confirmed",
                            serde_json::json!({
                                "kind": "fee_demand",
                                "tx_hash": hex_encode(&transaction.hash()),
                                "block_hash": hex_encode(&block_hash),
                                "height": confirmed_height,
                                "canonical": true,
                            }),
                        )?;
                    }
                    // Non-blocking propagation probe: query the other nodes once.
                    for other in &manifest.nodes {
                        if other.index == node_index {
                            continue;
                        }
                        if let Ok((other_info, _)) =
                            http_get(client, &format!("{}/info", other.api_url))
                            && let Some(other_tip) = field_str(&other_info, "tip_hash")
                        {
                            note_propagation(
                                other.index,
                                other_tip,
                                now_ms,
                                &accepted_blocks,
                                &mut propagated,
                                events,
                            )?;
                        }
                    }
                    current_difficulty = announced_difficulty;
                    if dropped {
                        post_drop_blocks += 1;
                        if !first_post_drop_recorded {
                            first_post_drop_recorded = true;
                            let drop_at = config.drop_at_ms.unwrap_or(0);
                            events.emit_at(
                                now_ms,
                                &miner_cfg.id,
                                "post_drop_first_block",
                                serde_json::json!({
                                    "miner": miner_cfg.id,
                                    "block_hash": hex_encode(&block_hash),
                                    "height": block_height_from_response(&response),
                                    "solved_difficulty": solved_difficulty,
                                    "announced_difficulty": announced_difficulty,
                                    "inherited_difficulty": inherited_drop_difficulty,
                                    "wait_ms": now_ms.saturating_sub(drop_at),
                                }),
                            )?;
                        }
                        if inherited_drop_difficulty
                            .is_some_and(|inherited| solved_difficulty < inherited)
                            && !recovered_lower
                        {
                            recovered_lower = true;
                            let drop_at = config.drop_at_ms.unwrap_or(0);
                            events.emit_at(
                                now_ms,
                                &miner_cfg.id,
                                "recovery_lower_difficulty",
                                serde_json::json!({
                                    "miner": miner_cfg.id,
                                    "block_hash": hex_encode(&block_hash),
                                    "height": block_height_from_response(&response),
                                    "solved_difficulty": solved_difficulty,
                                    "inherited_difficulty": inherited_drop_difficulty,
                                    "wait_ms": now_ms.saturating_sub(drop_at),
                                }),
                            )?;
                        }
                    }
                    if config.contribution > 0 && contribution_reserve > 0 {
                        let output_id =
                            OutputId::new(block.transactions[0].hash(), contributor_output_index);
                        contributor_outputs.insert(block_hash, output_id);
                        events.emit_at(
                            now_ms,
                            &miner_cfg.id,
                            "contribution_reserved",
                            serde_json::json!({
                                "miner": miner_cfg.id,
                                "block_hash": hex_encode(&block_hash),
                                "amount": contribution_reserve.to_string(),
                                "output_id": output_id.to_string(),
                                "replenished": contribution_amount.to_string(),
                            }),
                        )?;
                    }
                    if miner_payout > 0 {
                        events.emit_at(
                            now_ms,
                            &miner_cfg.id,
                            "miner_payout",
                            serde_json::json!({
                                "miner": miner_cfg.id,
                                "amount": miner_payout.to_string(),
                                "block_hash": hex_encode(&block_hash),
                                "height": block_height_from_response(&response),
                                "solved_difficulty": solved_difficulty,
                                "announced_difficulty": announced_difficulty,
                                "draw_policy": miner_cfg.draw_policy,
                                "fees": fees.to_string(),
                                "ordinary_mining_inputs": contribution_amount.to_string(),
                            }),
                        )?;
                    }
                    if config.fee_demand > 0 && miner_payout > config.fee_demand {
                        let payout_id = OutputId::new(block.transactions[0].hash(), 1);
                        let height = block_height_from_response(&response);
                        let recipient_sk = derive_secret(
                            seed ^ 0x0046_4545_4445_4d41,
                            1000usize.wrapping_add(height as usize),
                        );
                        let recipient_pk = keypair(&recipient_sk).verifying_key().to_bytes();
                        let output = Output::new_v1(
                            miner_payout - config.fee_demand,
                            &recipient_pk,
                            &[0xFE; 32],
                        );
                        let tx = {
                            let digest = sighash([&payout_id], [&output]);
                            let input = Input::builder()
                                .with_output_id(payout_id)
                                .sign(&miner_sk, digest)
                                .build()
                                .unwrap();
                            Transaction::new(vec![input], vec![output])
                        };
                        let (status, response, duration_ms) =
                            http_post(client, &format!("{}/transactions", node.api_url), &tx)?;
                        if status == 201 {
                            events.emit_at(
                                now_ms,
                                &miner_cfg.id,
                                "tx_submitted",
                                serde_json::json!({
                                    "kind": "fee_demand",
                                    "tx_hash": hex_encode(&tx.hash()),
                                    "fee": config.fee_demand.to_string(),
                                    "height": height,
                                    "block_hash": hex_encode(&block_hash),
                                    "duration_ms": duration_ms,
                                }),
                            )?;
                        } else {
                            events.emit_at(
                                now_ms,
                                &miner_cfg.id,
                                "tx_rejected",
                                serde_json::json!({
                                    "kind": "fee_demand",
                                    "reason": response.to_string(),
                                    "height": height,
                                }),
                            )?;
                        }
                    }
                }
                for clock in &mut clocks {
                    clock.reset_from(now_ms, current_difficulty);
                }
            }
            None => {
                clocks[miner_index].reset_from(now_ms, current_difficulty);
            }
        }
    }

    // Every node must converge to the winning branch Tip before close-out.
    if let Some(primary) = manifest.nodes.first() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected_tip = loop {
            check_interrupted()?;
            let (primary_info, _) = http_get(client, &format!("{}/info", primary.api_url))?;
            let expected_tip = field_str(&primary_info, "tip_hash")
                .unwrap_or("")
                .to_string();
            let mut all_match = true;
            for record in &manifest.nodes {
                let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
                if field_str(&info, "tip_hash") != Some(expected_tip.as_str()) {
                    all_match = false;
                    break;
                }
            }
            if all_match {
                break expected_tip;
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::msg(format!(
                    "nodes did not converge to winning branch tip {expected_tip}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let (primary_info, _) = http_get(client, &format!("{}/info", primary.api_url))?;
        let (primary_supply, _) = http_get(client, &format!("{}/supply", primary.api_url))?;
        let (primary_body, _) = http_get(
            client,
            &format!(
                "{}/blocks/{}/body",
                primary.api_url,
                expected_tip.trim_start_matches("0x")
            ),
        )?;
        let expected_height = field_u64(&primary_info, "tip_height");
        let expected_work = field_str(&primary_info, "cumulative_work").map(ToOwned::to_owned);
        let expected_locked = field_str(&primary_supply, "locked_supply").map(ToOwned::to_owned);
        let expected_outside = field_str(&primary_supply, "outside_pool").map(ToOwned::to_owned);
        let expected_historical =
            field_str(&primary_supply, "historical_available_supply").map(ToOwned::to_owned);
        for record in &manifest.nodes {
            let node_name = format!("node-{}", record.index);
            let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
            if let Some(tip) = field_str(&info, "tip_hash") {
                note_propagation(
                    record.index,
                    tip,
                    duration_ms,
                    &accepted_blocks,
                    &mut propagated,
                    events,
                )?;
            }
            let (supply, _) = http_get(client, &format!("{}/supply", record.api_url))?;
            let (body, _) = http_get(
                client,
                &format!(
                    "{}/blocks/{}/body",
                    record.api_url,
                    expected_tip.trim_start_matches("0x")
                ),
            )?;
            let tip_hash = field_str(&info, "tip_hash").map(ToOwned::to_owned);
            let height = field_u64(&info, "tip_height");
            let work = field_str(&info, "cumulative_work").map(ToOwned::to_owned);
            let locked = field_str(&supply, "locked_supply").map(ToOwned::to_owned);
            let outside = field_str(&supply, "outside_pool").map(ToOwned::to_owned);
            let historical =
                field_str(&supply, "historical_available_supply").map(ToOwned::to_owned);
            let agreed = tip_hash.as_deref() == Some(expected_tip.as_str())
                && height == expected_height
                && work == expected_work
                && locked == expected_locked
                && outside == expected_outside
                && historical == expected_historical
                && body == primary_body;
            events.emit_at(
                duration_ms,
                &node_name,
                "winning_branch_agreement",
                serde_json::json!({
                    "tip_hash": tip_hash,
                    "expected_tip_hash": expected_tip,
                    "agreed": agreed,
                    "height": height,
                    "cumulative_work": work,
                    "locked_supply": locked,
                    "outside_pool": outside,
                    "historical_available_supply": historical,
                    "body_matches": body == primary_body,
                }),
            )?;
        }
    }
    for record in &manifest.nodes {
        let node_name = format!("node-{}", record.index);
        let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
        let (supply, _) = http_get(client, &format!("{}/supply", record.api_url))?;
        events.emit_at(
            duration_ms,
            &node_name,
            "final_snapshot",
            serde_json::json!({
                "height": field_u64(&info, "tip_height"),
                "tip_hash": field_str(&info, "tip_hash"),
                "cumulative_work": field_str(&info, "cumulative_work"),
                "solved_difficulty": field_u64(&info, "tip_solved_difficulty"),
                "announced_difficulty": field_u64(&info, "tip_announced_difficulty"),
                "initial_supply": field_str(&supply, "initial_supply"),
                "locked_supply": field_str(&supply, "locked_supply"),
                "outside_pool": field_str(&supply, "outside_pool"),
                "historical_available_supply": field_str(&supply, "historical_available_supply"),
            }),
        )?;
    }
    if config.scenario == ScenarioArg::ForkRecovery && dropped && !recovered_lower {
        let drop_at = config.drop_at_ms.unwrap_or(0);
        events.emit_at(
            duration_ms,
            "controller",
            "no_recovery",
            serde_json::json!({
                "drop_at_ms": drop_at,
                "inherited_difficulty": inherited_drop_difficulty,
                "run_duration_ms": duration_ms,
                "blocks_since_drop": post_drop_blocks,
                "first_post_drop_recorded": first_post_drop_recorded,
            }),
        )?;
    }
    Ok(())
}

fn block_height_from_response(response: &serde_json::Value) -> u64 {
    response
        .get("height")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

struct SponsorOffer {
    kind: &'static str,
    output: Output,
    requested_mask: Option<Hash>,
    requested_pool: Option<u64>,
    id: Option<OutputId>,
    claimed: bool,
}

fn shifted_mask(mask: &Hash, offset: usize) -> Hash {
    let mut shifted = [0u8; 32];
    for bit in 0..256usize {
        if mask[bit / 8] & (1 << (7 - (bit % 8))) == 0 {
            continue;
        }
        let target = (bit + offset) % 256;
        shifted[target / 8] |= 1 << (7 - (target % 8));
    }
    shifted
}

fn offer_input(id: OutputId) -> Input {
    Input::builder()
        .with_output_id(id)
        .with_public_key([1; 32])
        .build()
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn mine_offer_block(
    config: &RunConfig,
    run_dir: &Path,
    client: &Client,
    store: &mut BodyStore,
    manifest: &manifest::Manifest,
    parent_hash: Hash,
    miner_index: usize,
    next_mask: Hash,
    next_pool_amount: u64,
    ordinary_inputs: Vec<Input>,
    payout_outputs: Vec<Output>,
    logical_ms: u64,
    events: &mut EventSink<'_>,
) -> Result<Block, HarnessError> {
    let node = manifest
        .nodes
        .first()
        .ok_or_else(|| HarnessError::msg("sponsorship requires at least one node"))?;
    let miner_cfg = &config.miners[miner_index % config.miners.len()];
    let miner_sk = miner_secret(config.seed, miner_index);
    let result = mine_paced_block(
        config,
        run_dir,
        client,
        store,
        &node.api_url,
        parent_hash,
        miner_cfg,
        &miner_sk,
        next_mask,
        next_pool_amount,
        ordinary_inputs,
        Vec::new(),
        payout_outputs,
        Vec::new(),
        logical_ms,
        events,
    )?;
    match result {
        Some(PacedBlock {
            block,
            canonical: true,
            ..
        }) => {
            store.insert(block.clone());
            Ok(block)
        }
        Some(_) => Err(HarnessError::msg(
            "sponsorship Block was accepted but not canonical",
        )),
        None => Err(HarnessError::msg(
            "sponsorship Block was rejected or failed to prepare",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn try_sponsor_template(
    profile: &NetworkProfile,
    view: &helm_core::ReplayView,
    parent_hash: Hash,
    miner_sk: &SecretKey,
    ordinary_ids: &[OutputId],
    next_mask: Hash,
    next_pool_amount: u64,
) -> Result<(), miner::TemplateError> {
    let miner_pk = keypair(miner_sk).verifying_key().to_bytes();
    let mut input_total = 0u64;
    for id in ordinary_ids {
        let output = view
            .get_output(id)
            .ok_or(miner::TemplateError::Conservation)?;
        input_total = input_total
            .checked_add(output.amount())
            .ok_or(miner::TemplateError::Conservation)?;
    }
    let parent_amount = view
        .get_output(&view.metadata().lead_output)
        .ok_or(miner::TemplateError::Conservation)?
        .amount();
    let payout = parent_amount as u128 + input_total as u128 - next_pool_amount as u128;
    let payout = u64::try_from(payout).map_err(|_| miner::TemplateError::Conservation)?;
    let payout_outputs = if payout > 0 {
        vec![Output::new_v1(payout, &miner_pk, &[0; 32])]
    } else {
        Vec::new()
    };
    let ordinary_inputs = ordinary_ids
        .iter()
        .copied()
        .map(offer_input)
        .collect::<Vec<_>>();
    miner::prepare_mining_template(
        view,
        profile,
        miner_sk,
        miner::MiningTemplateRequest {
            parent_hash,
            next_mask,
            next_pool_amount,
            ordinary_inputs,
            extra_signing_keys: Vec::new(),
            payout_outputs,
            extra_transactions: Vec::new(),
        },
    )
    .map(|_| ())
}

fn run_sponsorship(
    config: &RunConfig,
    run_dir: &Path,
    seed: u64,
    client: &Client,
    events: &mut EventSink<'_>,
    manifest: &manifest::Manifest,
) -> Result<(), HarnessError> {
    let mode = config.sponsor_mode.as_str();
    let origin = manifest
        .nodes
        .first()
        .ok_or_else(|| HarnessError::msg("sponsorship requires at least one node"))?
        .api_url
        .clone();
    let profile = &config.profile;
    let initial_mask = profile.initial_mask;
    let solved_difficulty = mask_difficulty(&initial_mask) as u16;
    let requested_a = initial_mask;
    let alt_equal = shifted_mask(&initial_mask, 8);
    let alt_equal_check = mask_difficulty(&alt_equal) as u16;
    let default_next_mask = |solved: u16| {
        let next = pacing::choose_next_difficulty(profile, solved, 0.0);
        pacing::mask_for_difficulty(&initial_mask, next)
    };
    let bounds_difficulty = solved_difficulty
        .saturating_add(profile.max_increase)
        .saturating_add(1);
    let bounds_mask = pacing::mask_for_difficulty(&initial_mask, bounds_difficulty);
    let unclaimed_mask = shifted_mask(&initial_mask, 16);
    let funding_draw = 1_000u64;
    let target_pool_b2 = profile.initial_supply - funding_draw - 1_000;
    let target_pool_b3 = target_pool_b2 - 1_000;
    let mut offers: Vec<SponsorOffer> = Vec::new();
    if mode != "baseline" {
        if matches!(mode, "exact" | "coordinated" | "all") {
            offers.push(SponsorOffer {
                kind: "exact",
                output: sponsorship::exact_offer(
                    sponsorship::EXACT_MASK_OFFER_AMOUNT,
                    &requested_a,
                ),
                requested_mask: Some(requested_a),
                requested_pool: None,
                id: None,
                claimed: false,
            });
        }
        if matches!(mode, "pool" | "coordinated" | "all") {
            offers.push(SponsorOffer {
                kind: "pool",
                output: sponsorship::pool_offer(
                    sponsorship::POOL_BALANCE_OFFER_AMOUNT,
                    target_pool_b2,
                ),
                requested_mask: None,
                requested_pool: Some(target_pool_b2),
                id: None,
                claimed: false,
            });
        }
        if matches!(mode, "coordinated" | "all") {
            offers.push(SponsorOffer {
                kind: "pool_conflict",
                output: sponsorship::pool_offer(
                    sponsorship::POOL_BALANCE_OFFER_AMOUNT,
                    target_pool_b2 - 1,
                ),
                requested_mask: None,
                requested_pool: Some(target_pool_b2 - 1),
                id: None,
                claimed: false,
            });
        }
        if matches!(mode, "alternative" | "all") {
            offers.push(SponsorOffer {
                kind: "alternative",
                output: sponsorship::exact_offer(sponsorship::EXACT_MASK_OFFER_AMOUNT, &alt_equal),
                requested_mask: Some(alt_equal),
                requested_pool: None,
                id: None,
                claimed: false,
            });
        }
        if matches!(mode, "bounds" | "all") {
            offers.push(SponsorOffer {
                kind: "bounds",
                output: sponsorship::exact_offer(
                    sponsorship::EXACT_MASK_OFFER_AMOUNT,
                    &bounds_mask,
                ),
                requested_mask: Some(bounds_mask),
                requested_pool: None,
                id: None,
                claimed: false,
            });
        }
        offers.push(SponsorOffer {
            kind: "unclaimed",
            output: sponsorship::exact_offer(sponsorship::EXACT_MASK_OFFER_AMOUNT, &unclaimed_mask),
            requested_mask: Some(unclaimed_mask),
            requested_pool: None,
            id: None,
            claimed: false,
        });
    }
    let sponsor_total: u64 = offers.iter().map(|offer| offer.output.amount()).sum();
    if sponsor_total > funding_draw {
        return Err(HarnessError::msg("sponsorship funding exceeds Block draw"));
    }
    let mut store = BodyStore::new(profile);
    let mut now_ms = 0u64;
    let mut funding_payouts: Vec<Output> = offers.iter().map(|offer| offer.output).collect();
    let funding_miner_payout = funding_draw - sponsor_total;
    let miner0_sk = miner_secret(seed, 0);
    let miner0_pk = keypair(&miner0_sk).verifying_key().to_bytes();
    if funding_miner_payout > 0 {
        funding_payouts.push(Output::new_v1(funding_miner_payout, &miner0_pk, &[0; 32]));
    }
    let funding_pool = profile.initial_supply - funding_draw;
    now_ms = now_ms.saturating_add(dispute_interval_ms(
        config.attempts_per_sec,
        solved_difficulty,
        seed,
        1,
    ));
    events.emit_at(
        0,
        "controller",
        "scenario_start",
        serde_json::json!({
            "scenario": "sponsorship",
            "sponsor_mode": mode,
            "attempts_per_sec": config.attempts_per_sec,
            "target_pool_b2": target_pool_b2.to_string(),
            "target_pool_b3": target_pool_b3.to_string(),
        }),
    )?;
    let block1 = mine_offer_block(
        config,
        run_dir,
        client,
        &mut store,
        manifest,
        profile.genesis_hash,
        0,
        initial_mask,
        funding_pool,
        Vec::new(),
        funding_payouts,
        now_ms,
        events,
    )?;
    let mut parent_hash = block1.header().hash();
    let funding_tx = block1.transactions[0].hash();
    for (index, offer) in offers.iter_mut().enumerate() {
        let id = OutputId::new(funding_tx, 1 + index as u8);
        offer.id = Some(id);
        events.emit_at(
            now_ms,
            "controller",
            "offer_funded",
            serde_json::json!({
                "offer_id": id.to_string(),
                "kind": offer.kind,
                "sponsor_cost": offer.output.amount().to_string(),
                "requested_mask": offer.requested_mask.map(|mask| hex_encode(&mask)),
                "requested_pool": offer.requested_pool.map(|pool| pool.to_string()),
                "funding_block": hex_encode(&parent_hash),
                "funding_tx": hex_encode(&funding_tx),
                "height": 1,
            }),
        )?;
    }
    let funding_miner_id = config.miners[0].id.clone();
    if funding_miner_payout > 0 {
        events.emit_at(
            now_ms,
            &funding_miner_id,
            "miner_payout",
            serde_json::json!({
                "miner": funding_miner_id,
                "amount": funding_miner_payout.to_string(),
                "block_hash": hex_encode(&parent_hash),
                "height": 1,
                "solved_difficulty": solved_difficulty,
                "announced_difficulty": solved_difficulty,
                "sponsor_cost": "0",
            }),
        )?;
    }

    // Deterministic invalid offer attempts recorded before the claim Block.
    let view = helm_core::ReplayView::from_ledger(&store, profile, &parent_hash)
        .map_err(|err| HarnessError::msg(format!("sponsorship parent view: {err}")))?;
    let miner2_index = 1 % config.miners.len();
    let miner2_sk = miner_secret(seed, miner2_index);
    let miner2_pk = keypair(&miner2_sk).verifying_key().to_bytes();
    let find_offer = |kind: &str| {
        offers
            .iter()
            .find(|offer| offer.kind == kind && offer.id.is_some())
    };
    if let Some(bounds) = find_offer("bounds") {
        let err = try_sponsor_template(
            profile,
            &view,
            parent_hash,
            &miner2_sk,
            &[bounds.id.unwrap()],
            bounds_mask,
            target_pool_b2,
        )
        .err()
        .ok_or_else(|| HarnessError::msg("bounds-invalid offer was unexpectedly accepted"))?;
        events.emit_at(
            now_ms,
            "controller",
            "offer_rejected",
            serde_json::json!({
                "kind": "bounds",
                "offer_id": bounds.id.unwrap().to_string(),
                "reason": err.to_string(),
                "requested_difficulty": bounds_difficulty,
                "max_increase": profile.max_increase,
            }),
        )?;
    }
    if let Some(alt) = find_offer("alternative")
        && find_offer("exact").is_some()
    {
        let err = try_sponsor_template(
            profile,
            &view,
            parent_hash,
            &miner2_sk,
            &[alt.id.unwrap()],
            requested_a,
            target_pool_b2,
        )
        .err()
        .ok_or_else(|| {
            HarnessError::msg("equal-Difficulty alternative was unexpectedly accepted")
        })?;
        events.emit_at(
            now_ms,
            "controller",
            "offer_rejected",
            serde_json::json!({
                "kind": "equal_difficulty",
                "offer_id": alt.id.unwrap().to_string(),
                "chosen_mask": hex_encode(&requested_a),
                "requested_mask": hex_encode(&alt_equal),
                "sponsor_cost": alt.output.amount().to_string(),
                "reason": err.to_string(),
                "note": "rejected at requested Mask A; accepted later when chosen Mask B is used",
            }),
        )?;
    }
    if let Some(pool) = find_offer("pool")
        && let Some(conflict) = find_offer("pool_conflict")
    {
        let err = try_sponsor_template(
            profile,
            &view,
            parent_hash,
            &miner2_sk,
            &[pool.id.unwrap(), conflict.id.unwrap()],
            requested_a,
            target_pool_b2,
        )
        .err()
        .ok_or_else(|| HarnessError::msg("conflicting pool offers were unexpectedly accepted"))?;
        events.emit_at(
            now_ms,
            "controller",
            "offer_rejected",
            serde_json::json!({
                "kind": "conflicting",
                "offer_id": conflict.id.unwrap().to_string(),
                "chosen_pool": target_pool_b2.to_string(),
                "requested_pool": (target_pool_b2 - 1).to_string(),
                "sponsor_cost": conflict.output.amount().to_string(),
                "reason": err.to_string(),
            }),
        )?;
    }
    if mode != "baseline" {
        let lead = view.metadata().lead_output;
        let v1_output = Output::new_v1(funding_pool, &miner2_pk, &requested_a);
        let digest = sighash([&lead], [&v1_output]);
        let input = Input::builder()
            .with_output_id(lead)
            .sign(&miner2_sk, digest)
            .build()
            .unwrap();
        let mut v1_block = Block::new(helm_core::Version::ONE, parent_hash);
        v1_block.transactions = vec![Transaction::new(vec![input], vec![v1_output])];
        let v1_hash = v1_block.header().hash();
        let (status, response, _) = http_post(client, &format!("{origin}/blocks"), &v1_block)?;
        if status == 200 {
            return Err(HarnessError::msg(
                "Version 1 successor offer attempt was unexpectedly accepted",
            ));
        }
        events.emit_at(
            now_ms,
            "controller",
            "offer_rejected",
            serde_json::json!({
                "kind": "v1_successor",
                "block_hash": hex_encode(&v1_hash),
                "http_status": status,
                "reason": response.to_string(),
            }),
        )?;
    }

    let mut claim_at_b2: Vec<&str> = Vec::new();
    match mode {
        "exact" => claim_at_b2.push("exact"),
        "pool" => claim_at_b2.push("pool"),
        "coordinated" | "all" => {
            claim_at_b2.push("exact");
            claim_at_b2.push("pool");
        }
        "alternative" => claim_at_b2.push("alternative"),
        _ => {}
    }
    let next_mask_b2 = match mode {
        "exact" | "coordinated" | "all" => requested_a,
        "alternative" => alt_equal,
        _ => default_next_mask(solved_difficulty),
    };
    let mut ordinary_inputs_b2 = Vec::new();
    let mut claimed_b2 = Vec::new();
    for kind in &claim_at_b2 {
        if let Some(offer) = offers
            .iter_mut()
            .find(|offer| offer.kind == *kind && !offer.claimed)
        {
            offer.claimed = true;
            ordinary_inputs_b2.push(offer_input(offer.id.unwrap()));
            claimed_b2.push((offer.kind, offer.id.unwrap(), offer.output.amount()));
        }
    }
    let input_total_b2: u64 = claimed_b2.iter().map(|(_, _, amount)| *amount).sum();
    let payout_b2 = funding_draw + input_total_b2;
    now_ms = now_ms.saturating_add(dispute_interval_ms(
        config.attempts_per_sec,
        solved_difficulty,
        seed,
        2,
    ));
    let block2 = mine_offer_block(
        config,
        run_dir,
        client,
        &mut store,
        manifest,
        parent_hash,
        miner2_index,
        next_mask_b2,
        target_pool_b2,
        ordinary_inputs_b2,
        vec![Output::new_v1(payout_b2, &miner2_pk, &[0; 32])],
        now_ms,
        events,
    )?;
    parent_hash = block2.header().hash();
    let block2_hash = parent_hash;
    let miner2_id = config.miners[miner2_index % config.miners.len()].id.clone();
    for (kind, id, amount) in &claimed_b2 {
        events.emit_at(
            now_ms,
            "controller",
            "offer_claimed",
            serde_json::json!({
                "kind": kind,
                "offer_id": id.to_string(),
                "sponsor_cost": amount.to_string(),
                "block_hash": hex_encode(&block2_hash),
                "height": 2,
                "miner": miner2_id,
                "choosing_block_solved_difficulty": solved_difficulty,
                "successor_mask": hex_encode(&next_mask_b2),
                "successor_announced_difficulty": mask_difficulty(&next_mask_b2),
                "successor_pool": target_pool_b2.to_string(),
            }),
        )?;
    }
    events.emit_at(
        now_ms,
        "controller",
        "offer_decision",
        serde_json::json!({
            "height": 2,
            "block_hash": hex_encode(&block2_hash),
            "miner": miner2_id,
            "chosen_block_solved_difficulty": solved_difficulty,
            "successor_mask": hex_encode(&next_mask_b2),
            "successor_announced_difficulty": mask_difficulty(&next_mask_b2),
            "successor_pool": target_pool_b2.to_string(),
            "claimed": claimed_b2.iter().map(|(kind, _, _)| *kind).collect::<Vec<_>>(),
            "sponsor_cost": input_total_b2.to_string(),
            "miner_payout": payout_b2.to_string(),
        }),
    )?;
    events.emit_at(
        now_ms,
        &miner2_id,
        "miner_payout",
        serde_json::json!({
            "miner": miner2_id,
            "amount": payout_b2.to_string(),
            "block_hash": hex_encode(&block2_hash),
            "height": 2,
            "solved_difficulty": solved_difficulty,
            "announced_difficulty": mask_difficulty(&next_mask_b2),
            "sponsor_cost": input_total_b2.to_string(),
        }),
    )?;

    // Block 3: only `all` claims the equal-Difficulty alternative offer.
    let claim_alt = mode == "all";
    let solved3 = mask_difficulty(&next_mask_b2) as u16;
    let next_mask_b3 = if claim_alt {
        alt_equal
    } else {
        default_next_mask(solved3)
    };
    let mut ordinary_inputs_b3 = Vec::new();
    let mut claimed_b3 = Vec::new();
    if claim_alt
        && let Some(offer) = offers
            .iter_mut()
            .find(|offer| offer.kind == "alternative" && !offer.claimed)
    {
        offer.claimed = true;
        ordinary_inputs_b3.push(offer_input(offer.id.unwrap()));
        claimed_b3.push((offer.kind, offer.id.unwrap(), offer.output.amount()));
    }
    let input_total_b3: u64 = claimed_b3.iter().map(|(_, _, amount)| *amount).sum();
    let payout_b3 = funding_draw + input_total_b3;
    let miner3_index = 0;
    let miner3_sk = miner_secret(seed, miner3_index);
    let miner3_pk = keypair(&miner3_sk).verifying_key().to_bytes();
    let miner3_id = config.miners[miner3_index % config.miners.len()].id.clone();
    now_ms = now_ms.saturating_add(dispute_interval_ms(
        config.attempts_per_sec,
        solved3,
        seed,
        3,
    ));
    let block3 = mine_offer_block(
        config,
        run_dir,
        client,
        &mut store,
        manifest,
        parent_hash,
        miner3_index,
        next_mask_b3,
        target_pool_b3,
        ordinary_inputs_b3,
        vec![Output::new_v1(payout_b3, &miner3_pk, &[0; 32])],
        now_ms,
        events,
    )?;
    let block3_hash = block3.header().hash();
    for (kind, id, amount) in &claimed_b3 {
        events.emit_at(
            now_ms,
            "controller",
            "offer_claimed",
            serde_json::json!({
                "kind": kind,
                "offer_id": id.to_string(),
                "sponsor_cost": amount.to_string(),
                "block_hash": hex_encode(&block3_hash),
                "height": 3,
                "miner": miner3_id,
                "choosing_block_solved_difficulty": solved3,
                "successor_mask": hex_encode(&next_mask_b3),
                "successor_announced_difficulty": mask_difficulty(&next_mask_b3),
                "successor_pool": target_pool_b3.to_string(),
            }),
        )?;
    }
    events.emit_at(
        now_ms,
        "controller",
        "offer_decision",
        serde_json::json!({
            "height": 3,
            "block_hash": hex_encode(&block3_hash),
            "miner": miner3_id,
            "chosen_block_solved_difficulty": solved3,
            "successor_mask": hex_encode(&next_mask_b3),
            "successor_announced_difficulty": mask_difficulty(&next_mask_b3),
            "successor_pool": target_pool_b3.to_string(),
            "claimed": claimed_b3.iter().map(|(kind, _, _)| *kind).collect::<Vec<_>>(),
            "sponsor_cost": input_total_b3.to_string(),
            "miner_payout": payout_b3.to_string(),
        }),
    )?;
    events.emit_at(
        now_ms,
        &miner3_id,
        "miner_payout",
        serde_json::json!({
            "miner": miner3_id,
            "amount": payout_b3.to_string(),
            "block_hash": hex_encode(&block3_hash),
            "height": 3,
            "solved_difficulty": solved3,
            "announced_difficulty": mask_difficulty(&next_mask_b3),
            "sponsor_cost": input_total_b3.to_string(),
        }),
    )?;

    // Verify claimed offers are spent and unclaimed offers remain canonical.
    let (_, outputs_value, _) = http_post(
        client,
        &format!("{origin}/outputs/search"),
        &serde_json::json!({ "TransactionID": hex_encode(&funding_tx) }),
    )?;
    let mut present_indices = std::collections::HashSet::new();
    if let Some(array) = outputs_value.as_array() {
        for entry in array {
            if let Some(id) = entry.get("id")
                && id.get("tx_hash").and_then(serde_json::Value::as_str)
                    == Some(&hex_encode(&funding_tx))
                && let Some(index) = id.get("index").and_then(serde_json::Value::as_u64)
            {
                present_indices.insert(index as u8);
            }
        }
    }
    let mut unclaimed_count = 0u64;
    for offer in &offers {
        let id = offer.id.unwrap();
        if offer.claimed {
            if present_indices.contains(&id.index) {
                return Err(HarnessError::msg(format!(
                    "claimed offer {} is still unspent",
                    offer.kind
                )));
            }
        } else {
            if !present_indices.contains(&id.index) {
                return Err(HarnessError::msg(format!(
                    "unclaimed offer {} is missing from canonical UTXOs",
                    offer.kind
                )));
            }
            unclaimed_count += 1;
            events.emit_at(
                now_ms,
                "controller",
                "offer_unclaimed",
                serde_json::json!({
                    "kind": offer.kind,
                    "offer_id": id.to_string(),
                    "sponsor_cost": offer.output.amount().to_string(),
                    "still_unspent": true,
                    "requested_mask": offer.requested_mask.map(|mask| hex_encode(&mask)),
                    "requested_pool": offer.requested_pool.map(|pool| pool.to_string()),
                }),
            )?;
        }
    }
    let claimed_count: u64 = offers.iter().filter(|offer| offer.claimed).count() as u64;
    let claimed_cost: u64 = offers
        .iter()
        .filter(|offer| offer.claimed)
        .map(|offer| offer.output.amount())
        .sum();
    events.emit_at(
        now_ms,
        "controller",
        "sponsor_summary",
        serde_json::json!({
            "sponsor_mode": mode,
            "funded_offers": offers.len(),
            "claimed_offers": claimed_count,
            "claimed_sponsor_cost": claimed_cost.to_string(),
            "unclaimed_offers": unclaimed_count,
            "unclaimed_sponsor_cost": offers.iter().filter(|offer| !offer.claimed).map(|offer| offer.output.amount()).sum::<u64>(),
            "alt_equal_difficulty": alt_equal_check,
        }),
    )?;

    // Wait for node agreement and record final state.
    if let Some(primary) = manifest.nodes.first() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected_tip = loop {
            check_interrupted()?;
            let (primary_info, _) = http_get(client, &format!("{}/info", primary.api_url))?;
            let expected_tip = field_str(&primary_info, "tip_hash")
                .unwrap_or("")
                .to_string();
            let mut all_match = true;
            for record in &manifest.nodes {
                let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
                if field_str(&info, "tip_hash") != Some(expected_tip.as_str()) {
                    all_match = false;
                    break;
                }
            }
            if all_match {
                break expected_tip;
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::msg(format!(
                    "sponsorship nodes did not converge to tip {expected_tip}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        for record in &manifest.nodes {
            let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
            let (supply, _) = http_get(client, &format!("{}/supply", record.api_url))?;
            events.emit_at(
                now_ms,
                &format!("node-{}", record.index),
                "winning_branch_agreement",
                serde_json::json!({
                    "tip_hash": field_str(&info, "tip_hash"),
                    "expected_tip_hash": expected_tip,
                    "agreed": field_str(&info, "tip_hash") == Some(expected_tip.as_str()),
                    "height": field_u64(&info, "tip_height"),
                    "cumulative_work": field_str(&info, "cumulative_work"),
                    "locked_supply": field_str(&supply, "locked_supply"),
                    "outside_pool": field_str(&supply, "outside_pool"),
                }),
            )?;
        }
    }
    Ok(())
}

fn dispute_interval_ms(attempts_per_sec: u64, difficulty: u16, seed: u64, height: u32) -> u64 {
    let mut value = seed
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add((height as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9));
    value ^= value >> 29;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^= value >> 32;
    let uniform = ((value >> 11) as f64) / ((1u64 << 53) as f64);
    pacing::interval_ms(attempts_per_sec as f64, difficulty, uniform)
}

#[allow(clippy::too_many_arguments)]
fn mine_dispute_block(
    config: &RunConfig,
    run_dir: &Path,
    client: &Client,
    store: &mut BodyStore,
    manifest: &manifest::Manifest,
    parent_hash: Hash,
    next_mask: Hash,
    next_pool_amount: u64,
    payout_outputs: Vec<Output>,
    extra_transactions: Vec<Transaction>,
    logical_ms: u64,
    events: &mut EventSink<'_>,
) -> Result<Block, HarnessError> {
    let node = manifest
        .nodes
        .first()
        .ok_or_else(|| HarnessError::msg("dispute-window requires at least one node"))?;
    let miner_cfg = config
        .miners
        .first()
        .ok_or_else(|| HarnessError::msg("dispute-window requires at least one miner"))?;
    let miner_sk = miner_secret(config.seed, 0);
    let result = mine_paced_block(
        config,
        run_dir,
        client,
        store,
        &node.api_url,
        parent_hash,
        miner_cfg,
        &miner_sk,
        next_mask,
        next_pool_amount,
        Vec::new(),
        Vec::new(),
        payout_outputs,
        extra_transactions,
        logical_ms,
        events,
    )?;
    match result {
        Some(PacedBlock {
            block,
            canonical: true,
            ..
        }) => {
            store.insert(block.clone());
            Ok(block)
        }
        Some(_) => Err(HarnessError::msg(
            "dispute-window Block was accepted but not canonical",
        )),
        None => Err(HarnessError::msg(
            "dispute-window fixture Block was rejected or failed to prepare",
        )),
    }
}

fn run_dispute_window(
    config: &RunConfig,
    run_dir: &Path,
    seed: u64,
    client: &Client,
    events: &mut EventSink<'_>,
    manifest: &manifest::Manifest,
) -> Result<(), HarnessError> {
    let fee_amount = if config.fee_demand > 0 {
        config.fee_demand
    } else {
        500
    };
    let solved_difficulty = mask_difficulty(&config.profile.initial_mask) as u16;
    let profile_reward = config.profile.reward(solved_difficulty);
    let total_draw = dispute::CHANNEL_AMOUNT
        .checked_add(fee_amount.saturating_mul(3))
        .ok_or_else(|| HarnessError::msg("dispute funding overflow"))?;
    if total_draw > profile_reward {
        return Err(HarnessError::msg(format!(
            "dispute funding {total_draw} exceeds Reward Curve allowance {profile_reward} at Difficulty {solved_difficulty}"
        )));
    }
    let node = manifest
        .nodes
        .first()
        .ok_or_else(|| HarnessError::msg("dispute-window requires at least one node"))?;
    let origin = node.api_url.clone();
    let miner_sk = miner_secret(seed, 0);
    let miner_pk = keypair(&miner_sk).verifying_key().to_bytes();
    let fee_keys = [[0x71u8; 32], [0x72u8; 32], [0x73u8; 32]];
    let next_mask = config.profile.initial_mask;
    let mut store = BodyStore::new(&config.profile);
    let mut parent_hash = config.profile.genesis_hash;
    let mut parent_amount = config.profile.initial_supply;
    let mut now_ms = 0u64;
    let advance = |height: u32, now: &mut u64| {
        *now = now.saturating_add(dispute_interval_ms(
            config.attempts_per_sec,
            solved_difficulty,
            seed,
            height,
        ));
        *now
    };

    events.emit_at(
        0,
        "controller",
        "scenario_start",
        serde_json::json!({
            "scenario": "dispute-window",
            "delay_blocks": dispute::DELAY_BLOCKS,
            "channel_amount": dispute::CHANNEL_AMOUNT.to_string(),
            "fee_amount": fee_amount.to_string(),
            "miss": config.dispute_miss,
            "attempts_per_sec": config.attempts_per_sec,
        }),
    )?;

    // Block 1: fund the channel U_0 and three pre-split Fee UTXOs.
    let funding_outputs = vec![
        dispute::state_output(0, dispute::CHANNEL_AMOUNT),
        Output::new_v1(
            fee_amount,
            &dispute::public_key_for(&fee_keys[0]),
            &[0xE1; 32],
        ),
        Output::new_v1(
            fee_amount,
            &dispute::public_key_for(&fee_keys[1]),
            &[0xE2; 32],
        ),
        Output::new_v1(
            fee_amount,
            &dispute::public_key_for(&fee_keys[2]),
            &[0xE3; 32],
        ),
    ];
    let next_pool = parent_amount - total_draw;
    let funding_time = advance(1, &mut now_ms);
    let block1 = mine_dispute_block(
        config,
        run_dir,
        client,
        &mut store,
        manifest,
        parent_hash,
        next_mask,
        next_pool,
        funding_outputs,
        Vec::new(),
        funding_time,
        events,
    )?;
    parent_hash = block1.header().hash();
    parent_amount = next_pool;
    let funding_tx = block1.transactions[0].hash();
    let channel_id = OutputId::new(funding_tx, 1);
    let fee_ids = [
        OutputId::new(funding_tx, 2),
        OutputId::new(funding_tx, 3),
        OutputId::new(funding_tx, 4),
    ];
    events.emit_at(
        funding_time,
        "controller",
        "channel_funded",
        serde_json::json!({
            "channel_id": channel_id.to_string(),
            "state": 0,
            "amount": dispute::CHANNEL_AMOUNT.to_string(),
            "fee_amount": fee_amount.to_string(),
            "fee_outputs": fee_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "block_hash": hex_encode(&parent_hash),
            "height": 1,
        }),
    )?;

    // Block 2: publish the old disputed state U_3.
    let old_update = dispute::update_tx(
        channel_id,
        dispute::CHANNEL_AMOUNT,
        3,
        &dispute::CHANNEL_SECRET,
        vec![dispute::FeeInput {
            output_id: fee_ids[0],
            secret_key: fee_keys[0],
        }],
    );
    let (status, response, _) = http_post(client, &format!("{origin}/transactions"), &old_update)?;
    if status != 201 {
        return Err(HarnessError::msg(format!(
            "old-state update rejected with HTTP {status}: {response}"
        )));
    }
    events.emit_at(
        now_ms,
        "controller",
        "channel_tx_submitted",
        serde_json::json!({
            "kind": "update_old_state",
            "tx_hash": hex_encode(&old_update.hash()),
            "from_state": 0,
            "to_state": 3,
            "fee": fee_amount.to_string(),
        }),
    )?;
    let old_time = advance(2, &mut now_ms);
    let block2 = mine_dispute_block(
        config,
        run_dir,
        client,
        &mut store,
        manifest,
        parent_hash,
        next_mask,
        parent_amount,
        vec![Output::new_v1(fee_amount, &miner_pk, &[0; 32])],
        vec![old_update],
        old_time,
        events,
    )?;
    parent_hash = block2.header().hash();
    let old_state_id = OutputId::new(block2.transactions[1].hash(), 0);
    let old_height = 2u32;
    let old_expiry_tip_height = old_height + dispute::DELAY_BLOCKS + 1;
    events.emit_at(
        old_time,
        "controller",
        "dispute_started",
        serde_json::json!({
            "old_state": 3,
            "new_state": 5,
            "old_state_id": old_state_id.to_string(),
            "block_hash": hex_encode(&parent_hash),
            "height": old_height,
            "self_height": old_height,
            "delay_blocks": dispute::DELAY_BLOCKS,
            "expiry_tip_height": old_expiry_tip_height,
            "logical_ms": old_time,
        }),
    )?;

    // A settlement of U_3 is rejected while the delay has not elapsed.
    let early_settlement = dispute::settlement_tx(old_state_id, 3, Vec::new());
    let (status, response, _) =
        http_post(client, &format!("{origin}/transactions"), &early_settlement)?;
    events.emit_at(
        old_time,
        "controller",
        "settlement_rejected_early",
        serde_json::json!({
            "state": 3,
            "tip_height": old_height,
            "expiry_tip_height": old_expiry_tip_height,
            "http_status": status,
            "reason": response.to_string(),
        }),
    )?;
    if status == 201 {
        return Err(HarnessError::msg(
            "early channel settlement was unexpectedly accepted",
        ));
    }

    if !config.dispute_miss {
        let new_update = dispute::update_tx(
            old_state_id,
            dispute::CHANNEL_AMOUNT,
            5,
            &dispute::CHANNEL_SECRET,
            vec![dispute::FeeInput {
                output_id: fee_ids[1],
                secret_key: fee_keys[1],
            }],
        );
        let (status, response, _) =
            http_post(client, &format!("{origin}/transactions"), &new_update)?;
        if status != 201 {
            return Err(HarnessError::msg(format!(
                "newer-state update rejected with HTTP {status}: {response}"
            )));
        }
        events.emit_at(
            now_ms,
            "controller",
            "watchtower_update_submitted",
            serde_json::json!({
                "tx_hash": hex_encode(&new_update.hash()),
                "from_state": 3,
                "to_state": 5,
                "fee": fee_amount.to_string(),
            }),
        )?;
        let new_time = advance(3, &mut now_ms);
        let block3 = mine_dispute_block(
            config,
            run_dir,
            client,
            &mut store,
            manifest,
            parent_hash,
            next_mask,
            parent_amount,
            vec![Output::new_v1(fee_amount, &miner_pk, &[0; 32])],
            vec![new_update],
            new_time,
            events,
        )?;
        parent_hash = block3.header().hash();
        let new_state_id = OutputId::new(block3.transactions[1].hash(), 0);
        let new_height = 3u32;
        let new_expiry_tip_height = new_height + dispute::DELAY_BLOCKS + 1;
        events.emit_at(
            new_time,
            "controller",
            "newer_state_included",
            serde_json::json!({
                "old_state": 3,
                "new_state": 5,
                "old_height": old_height,
                "new_height": new_height,
                "inclusion_delay_blocks": new_height - old_height,
                "inclusion_delay_ms": new_time.saturating_sub(old_time),
                "watchtower_response_ms": new_time.saturating_sub(old_time),
                "new_expiry_tip_height": new_expiry_tip_height,
                "block_hash": hex_encode(&parent_hash),
            }),
        )?;

        // Mine filler Blocks up to the old state's expiry threshold.
        for height in 4..=old_expiry_tip_height {
            let block_time = advance(height, &mut now_ms);
            let block = mine_dispute_block(
                config,
                run_dir,
                client,
                &mut store,
                manifest,
                parent_hash,
                next_mask,
                parent_amount,
                Vec::new(),
                Vec::new(),
                block_time,
                events,
            )?;
            parent_hash = block.header().hash();
            if height == old_expiry_tip_height {
                events.emit_at(
                    block_time,
                    "controller",
                    "dispute_expiry",
                    serde_json::json!({
                        "old_state": 3,
                        "old_height": old_height,
                        "expiry_tip_height": old_expiry_tip_height,
                        "expiry_elapsed_ms": block_time.saturating_sub(old_time),
                        "watchtower_responded": true,
                        "newer_height": new_height,
                        "watchtower_response_ms": new_time.saturating_sub(old_time),
                        "watchtower_margin_ms": block_time.saturating_sub(new_time),
                    }),
                )?;
            }
        }
        let new_expiry_tip_height = 3 + dispute::DELAY_BLOCKS + 1;
        for height in (old_expiry_tip_height + 1)..=new_expiry_tip_height {
            let block_time = advance(height, &mut now_ms);
            let block = mine_dispute_block(
                config,
                run_dir,
                client,
                &mut store,
                manifest,
                parent_hash,
                next_mask,
                parent_amount,
                Vec::new(),
                Vec::new(),
                block_time,
                events,
            )?;
            parent_hash = block.header().hash();
            if height == new_expiry_tip_height {
                events.emit_at(
                    block_time,
                    "controller",
                    "newer_state_expiry",
                    serde_json::json!({
                        "state": 5,
                        "expiry_tip_height": new_expiry_tip_height,
                        "elapsed_since_new_state_ms": block_time.saturating_sub(new_time),
                    }),
                )?;
            }
        }
        let settlement = dispute::settlement_tx(
            new_state_id,
            5,
            vec![dispute::FeeInput {
                output_id: fee_ids[2],
                secret_key: fee_keys[2],
            }],
        );
        let (status, response, _) =
            http_post(client, &format!("{origin}/transactions"), &settlement)?;
        if status != 201 {
            return Err(HarnessError::msg(format!(
                "newer-state settlement rejected with HTTP {status}: {response}"
            )));
        }
        events.emit_at(
            now_ms,
            "controller",
            "settlement_submitted",
            serde_json::json!({
                "state": 5,
                "tx_hash": hex_encode(&settlement.hash()),
                "fee": fee_amount.to_string(),
            }),
        )?;
        let settlement_time = advance(10, &mut now_ms);
        let settlement_block = mine_dispute_block(
            config,
            run_dir,
            client,
            &mut store,
            manifest,
            parent_hash,
            next_mask,
            parent_amount,
            vec![Output::new_v1(fee_amount, &miner_pk, &[0; 32])],
            vec![settlement],
            settlement_time,
            events,
        )?;
        parent_hash = settlement_block.header().hash();
        let settlement_info = http_get(
            client,
            &format!(
                "{origin}/transactions/{}/settlement",
                hex_encode(&settlement_block.transactions[1].hash())
            ),
        )
        .ok()
        .map(|(value, _)| value)
        .unwrap_or(serde_json::Value::Null);
        events.emit_at(
            settlement_time,
            "controller",
            "settlement_included",
            serde_json::json!({
                "state": 5,
                "block_hash": hex_encode(&parent_hash),
                "height": 10,
                "tx_hash": hex_encode(&settlement_block.transactions[1].hash()),
                "elapsed_since_new_state_ms": settlement_time.saturating_sub(new_time),
                "elapsed_since_dispute_ms": settlement_time.saturating_sub(old_time),
                "settlement": settlement_info,
            }),
        )?;
    } else {
        // Watchtower miss: no newer state; the old state settles after D.
        for height in 3..=old_expiry_tip_height {
            let block_time = advance(height, &mut now_ms);
            let block = mine_dispute_block(
                config,
                run_dir,
                client,
                &mut store,
                manifest,
                parent_hash,
                next_mask,
                parent_amount,
                Vec::new(),
                Vec::new(),
                block_time,
                events,
            )?;
            parent_hash = block.header().hash();
        }
        events.emit_at(
            now_ms,
            "controller",
            "dispute_expiry",
            serde_json::json!({
                "old_state": 3,
                "old_height": old_height,
                "expiry_tip_height": old_expiry_tip_height,
                "expiry_elapsed_ms": now_ms.saturating_sub(old_time),
                "watchtower_responded": false,
            }),
        )?;
        let settlement = dispute::settlement_tx(
            old_state_id,
            3,
            vec![dispute::FeeInput {
                output_id: fee_ids[2],
                secret_key: fee_keys[2],
            }],
        );
        let (status, response, _) =
            http_post(client, &format!("{origin}/transactions"), &settlement)?;
        if status != 201 {
            return Err(HarnessError::msg(format!(
                "missed-watchtower old-state settlement rejected with HTTP {status}: {response}"
            )));
        }
        events.emit_at(
            now_ms,
            "controller",
            "watchtower_miss",
            serde_json::json!({
                "old_state": 3,
                "missed": true,
                "old_height": old_height,
                "settled_at_tip_height": old_expiry_tip_height,
                "elapsed_ms": now_ms.saturating_sub(old_time),
                "settlement_tx_hash": hex_encode(&settlement.hash()),
            }),
        )?;
        let settlement_time = advance(old_expiry_tip_height + 1, &mut now_ms);
        let settlement_block = mine_dispute_block(
            config,
            run_dir,
            client,
            &mut store,
            manifest,
            parent_hash,
            next_mask,
            parent_amount,
            vec![Output::new_v1(fee_amount, &miner_pk, &[0; 32])],
            vec![settlement],
            settlement_time,
            events,
        )?;
        parent_hash = settlement_block.header().hash();
        events.emit_at(
            settlement_time,
            "controller",
            "settlement_included",
            serde_json::json!({
                "state": 3,
                "block_hash": hex_encode(&parent_hash),
                "height": old_expiry_tip_height + 1,
                "tx_hash": hex_encode(&settlement_block.transactions[1].hash()),
                "elapsed_since_dispute_ms": settlement_time.saturating_sub(old_time),
                "watchtower_missed": true,
            }),
        )?;
    }

    // Wait for both nodes to report the winning Tip and record final views.
    if let Some(primary) = manifest.nodes.first() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let expected_tip = loop {
            check_interrupted()?;
            let (primary_info, _) = http_get(client, &format!("{}/info", primary.api_url))?;
            let expected_tip = field_str(&primary_info, "tip_hash")
                .unwrap_or("")
                .to_string();
            let mut all_match = true;
            for record in &manifest.nodes {
                let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
                if field_str(&info, "tip_hash") != Some(expected_tip.as_str()) {
                    all_match = false;
                    break;
                }
            }
            if all_match {
                break expected_tip;
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::msg(format!(
                    "dispute nodes did not converge to tip {expected_tip}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        for record in &manifest.nodes {
            let (info, _) = http_get(client, &format!("{}/info", record.api_url))?;
            let (supply, _) = http_get(client, &format!("{}/supply", record.api_url))?;
            events.emit_at(
                now_ms,
                &format!("node-{}", record.index),
                "winning_branch_agreement",
                serde_json::json!({
                    "tip_hash": field_str(&info, "tip_hash"),
                    "expected_tip_hash": expected_tip,
                    "agreed": field_str(&info, "tip_hash") == Some(expected_tip.as_str()),
                    "height": field_u64(&info, "tip_height"),
                    "cumulative_work": field_str(&info, "cumulative_work"),
                    "locked_supply": field_str(&supply, "locked_supply"),
                    "outside_pool": field_str(&supply, "outside_pool"),
                }),
            )?;
        }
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
    let node_revision = match BUNDLED_NODE_BIN {
        Some(bundled_node) if bundled_node != config.node_bin => "unknown".into(),
        _ => revision.clone(),
    };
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
        git_revision: revision,
        node_binary: config.node_bin.clone(),
        node_binary_revision: node_revision,
        container_image: std::env::var("HELM_EXPERIMENT_IMAGE")
            .ok()
            .filter(|image| !image.trim().is_empty()),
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
                "fee_demand": config.fee_demand,
                "contribution": config.contribution,
                "dispute_miss": config.dispute_miss,
                "sponsor_mode": config.sponsor_mode,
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
                // Mask any ancestor `.env` mining/bootstrap/discovery settings.
                .env("HELM_MINING_DIFFICULTY", "")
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
            events.emit_at(
                0,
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
            events.emit_at(
                0,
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
            ScenarioArg::MinerMonetary | ScenarioArg::ForkRecovery => {
                run_miner_monetary(config, base_dir, seed, &client, &mut events, &manifest)?
            }
            ScenarioArg::DisputeWindow => {
                run_dispute_window(config, base_dir, seed, &client, &mut events, &manifest)?
            }
            ScenarioArg::Sponsorship => {
                run_sponsorship(config, base_dir, seed, &client, &mut events, &manifest)?
            }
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
