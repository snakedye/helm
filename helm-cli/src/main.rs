use clap::{Parser, Subcommand};
use const_hex as hex;
use helm_core::{
    Hash, Input, Output, Transaction, TransactionHash, Version, commitment, keypair,
    ledger::{OutputEntry, Query},
    sighash,
};
use std::time::Duration;

// ============================================================================
// CLI STRUCTURES
// ============================================================================

/// A CLI for interacting with the Eupp node via its HTTP REST API.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Cli {
    /// The base URL of the node's REST API (e.g. http://127.0.0.1:3000).
    peer: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Send a P2PKH transaction to a recipient identified by their public key hash (address).
    SendTo {
        /// The secret key to sign the transaction with (hex-encoded).
        #[arg(long)]
        secret_key: String,

        /// The public key hash (address/commitment) of the recipient (hex-encoded, 32 bytes).
        #[arg(long)]
        address: Option<String>,

        /// The amount to send in the transaction.
        #[arg(long)]
        amount: u64,
    },

    /// Broadcast a ready-made transaction provided as a JSON string.
    Broadcast {
        /// The transaction in JSON format.
        #[arg(long)]
        tx: String,
    },

    /// Fetch and display network information from the node.
    Info,

    /// Fetch the canonical supply and Mint Pool snapshot from the node.
    Supply,

    /// Fetch the canonical settlement view of a transaction.
    Settlement {
        /// Transaction hash (hex-encoded, optional 0x prefix).
        tx_hash: String,
    },

    /// Fetch a block summary: `latest` or a block hash.
    Block {
        /// `latest` or a hex-encoded block hash.
        hash: String,
    },
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

fn build_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("Failed to build HTTP client")
}

fn base_url(peer: &str) -> String {
    peer.trim_end_matches('/').to_string()
}

fn post_json<B, T>(client: &reqwest::blocking::Client, url: String, body: &B, action: &str) -> T
where
    B: serde::Serialize,
    T: serde::de::DeserializeOwned,
{
    let resp = client
        .post(url)
        .json(body)
        .send()
        .unwrap_or_else(|error| panic!("Failed to {action}: {error}"));

    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        panic!("Failed to {action}: {text}");
    }

    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("Failed to parse {action} response: {error}: {text}"))
}

fn fetch_outputs(
    client: &reqwest::blocking::Client,
    base: &str,
    query: &Query,
) -> Vec<OutputEntry> {
    post_json(
        client,
        format!("{base}/outputs/search"),
        query,
        "fetch UTXOs",
    )
}

fn broadcast_transaction(
    client: &reqwest::blocking::Client,
    base: &str,
    tx: &Transaction,
) -> TransactionHash {
    post_json(
        client,
        format!("{base}/transactions"),
        tx,
        "broadcast transaction",
    )
}

// ============================================================================
// OUTPUT FORMATTING
// ============================================================================

fn print_section(title: &str) {
    println!("\n╭─ {} ─────────────────────────────────────", title);
}

fn print_entry(key: &str, value: &str) {
    println!("│  {:<25} {}", format!("{}:", key), value);
}

fn print_end_section() {
    println!("╰────────────────────────────────────────────\n");
}

// ============================================================================
// COMMAND HANDLERS
// ============================================================================

fn cmd_send_to(peer: &str, secret_key: &str, address_hex: Option<&String>, amount: u64) {
    let base = base_url(peer);
    let client = build_client();

    // --- Parse credentials ---
    let secret_key = hex::decode_to_array(secret_key).expect("Invalid hex for secret key");
    let signing_key = keypair(&secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let data = [0_u8; 32];
    let self_address = commitment(&public_key, Some(data.as_slice()));

    // --- Parse recipient address ---
    let recipient_address: Hash = address_hex
        .map(|hex| hex::decode_to_array(hex).expect("Invalid hex for recipient address"))
        .unwrap_or(self_address);

    // --- Fetch UTXOs ---
    let query = Query::Addresses(vec![self_address]);
    let outputs = fetch_outputs(&client, &base, &query);
    let utxos = outputs.iter().take(255);
    let balance: u64 = utxos.clone().map(|entry| entry.output.amount()).sum();

    print_section("Wallet Information");
    print_entry("Address", &hex::encode_prefixed(self_address));
    print_entry("Spendable Balance", &format!("{} units", balance));
    print_end_section();

    if amount > balance {
        panic!(
            "\n  ❌ Insufficient balance: have {} but trying to send {}",
            balance, amount
        );
    }

    // --- Build transaction ---
    let data: Hash = [0u8; 32];
    let to_remote = Output::to_address(Version::ONE, amount, &recipient_address, &data);
    let change = balance.saturating_sub(amount);
    let to_self = Output::new_v1(change, &public_key, &data);
    let new_outputs = vec![to_remote, to_self];

    // --- Sign inputs ---
    let sighash_val = sighash(utxos.clone().map(|entry| &entry.id), &new_outputs);

    let inputs: Vec<Input> = utxos
        .clone()
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(signing_key.as_bytes(), sighash_val)
                .build()
                .unwrap()
        })
        .collect();
    let tx = Transaction::new(inputs, new_outputs);

    let tx_hash = tx.hash();
    print_section("Transaction Details");
    print_entry("Hash", &format!("0x{}", hex::encode(tx_hash)));
    print_entry("Amount", &format!("{} units", amount));
    print_entry("Recipient", &hex::encode_prefixed(recipient_address));
    print_entry("Change", &format!("{} units", change));
    print_end_section();

    // --- Broadcast transaction ---
    let broadcasted_hash = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted_hash));
    print_end_section();
}

fn cmd_broadcast(peer: &str, tx_json: &str) {
    let base = base_url(peer);
    let client = build_client();

    // --- Parse and display transaction ---
    let tx: Transaction = serde_json::from_str(tx_json).expect("Failed to parse transaction JSON");
    let tx_hash = tx.hash();

    print_section("Transaction Information");
    print_entry("Hash", &hex::encode_prefixed(tx_hash));
    print_end_section();

    // --- Broadcast transaction ---
    let broadcasted_hash = broadcast_transaction(&client, &base, &tx);
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Confirmed Hash", &hex::encode(broadcasted_hash));
    print_end_section();
}

fn get_json(client: &reqwest::blocking::Client, url: String, action: &str) -> serde_json::Value {
    let resp = client
        .get(url)
        .send()
        .unwrap_or_else(|error| panic!("Failed to {action}: {error}"));
    let status = resp.status();
    let text = resp.text().unwrap_or_default();
    if !status.is_success() {
        panic!("Failed to {action}: {text}");
    }
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("Failed to parse {action} response: {error}: {text}"))
}

fn display_value(value: &serde_json::Value, key: &str) -> String {
    match value.get(key) {
        Some(serde_json::Value::String(text)) => text.clone(),
        Some(serde_json::Value::Number(number)) => number.to_string(),
        Some(serde_json::Value::Bool(flag)) => flag.to_string(),
        Some(serde_json::Value::Null) => "none".into(),
        Some(other) => other.to_string(),
        None => "missing".into(),
    }
}

fn cmd_info(peer: &str) {
    let base = base_url(peer);
    let client = build_client();
    let info = get_json(&client, format!("{base}/info"), "fetch network info");

    print_section("Network Information");
    print_entry("Status", &display_value(&info, "status"));
    print_entry("Syncing", &display_value(&info, "syncing"));
    print_entry("Tip Hash", &display_value(&info, "tip_hash"));
    print_entry("Tip Height", &display_value(&info, "tip_height"));
    print_entry("Network Name", &display_value(&info, "network_name"));
    print_entry("Network ID", &display_value(&info, "network_id"));
    print_entry("Genesis Hash", &display_value(&info, "genesis_hash"));
    print_entry("Initial Supply", &display_value(&info, "initial_supply"));
    print_entry("Cumulative Work", &display_value(&info, "cumulative_work"));
    print_entry(
        "Tip Solved Difficulty",
        &display_value(&info, "tip_solved_difficulty"),
    );
    print_entry(
        "Tip Announced Difficulty",
        &display_value(&info, "tip_announced_difficulty"),
    );
    print_entry("Locked Supply", &display_value(&info, "locked_supply"));
    print_entry("Outside Pool", &display_value(&info, "outside_pool"));
    print_entry(
        "Historical Available Supply",
        &display_value(&info, "historical_available_supply"),
    );
    print_entry("Public Key", &display_value(&info, "public_key"));
    print_entry("Peers", &display_value(&info, "peers"));
    print_end_section();
}

fn cmd_supply(peer: &str) {
    let base = base_url(peer);
    let client = build_client();
    let supply = get_json(&client, format!("{base}/supply"), "fetch supply");

    print_section("Supply Information");
    print_entry("Tip Hash", &display_value(&supply, "tip_hash"));
    print_entry("Network ID", &display_value(&supply, "network_id"));
    print_entry("Network Name", &display_value(&supply, "network_name"));
    print_entry(
        "Cumulative Work",
        &display_value(&supply, "cumulative_work"),
    );
    print_entry("Initial Supply", &display_value(&supply, "initial_supply"));
    print_entry("Locked Supply", &display_value(&supply, "locked_supply"));
    print_entry("Outside Pool", &display_value(&supply, "outside_pool"));
    print_entry(
        "Historical Available Supply",
        &display_value(&supply, "historical_available_supply"),
    );
    print_entry(
        "Tip Solved Difficulty",
        &display_value(&supply, "tip_solved_difficulty"),
    );
    print_entry(
        "Tip Announced Difficulty",
        &display_value(&supply, "tip_announced_difficulty"),
    );
    print_end_section();
}

fn cmd_settlement(peer: &str, tx_hash: &str) {
    let base = base_url(peer);
    let client = build_client();
    let hash = tx_hash.trim_start_matches("0x");
    let settlement = get_json(
        &client,
        format!("{base}/transactions/{hash}/settlement"),
        "fetch transaction settlement",
    );

    print_section("Transaction Settlement");
    print_entry("Tx Hash", &display_value(&settlement, "tx_hash"));
    print_entry("Canonical", &display_value(&settlement, "canonical"));
    print_entry("Block Hash", &display_value(&settlement, "block_hash"));
    print_entry(
        "Confirmations",
        &display_value(&settlement, "confirmations"),
    );
    print_entry(
        "Credited Work",
        &display_value(&settlement, "credited_work"),
    );
    print_entry(
        "Included Height",
        &display_value(&settlement, "included_height"),
    );
    print_end_section();
}

fn cmd_block(peer: &str, hash: &str) {
    let base = base_url(peer);
    let client = build_client();
    let path = if hash == "latest" {
        format!("{base}/blocks/latest")
    } else {
        format!("{base}/blocks/{}", hash.trim_start_matches("0x"))
    };
    let block = get_json(&client, path, "fetch block");

    print_section("Block Information");
    print_entry("Version", &display_value(&block, "version"));
    print_entry("Hash", &display_value(&block, "hash"));
    print_entry("Prev Block Hash", &display_value(&block, "prev_block_hash"));
    print_entry("Height", &display_value(&block, "height"));
    print_entry("Cumulative Work", &display_value(&block, "cumulative_work"));
    print_entry("Work Credit", &display_value(&block, "work_credit"));
    print_entry(
        "Solved Difficulty",
        &display_value(&block, "solved_difficulty"),
    );
    print_entry(
        "Announced Difficulty",
        &display_value(&block, "announced_difficulty"),
    );
    print_entry("Locked Supply", &display_value(&block, "locked_supply"));
    print_entry("Outside Pool", &display_value(&block, "outside_pool"));
    print_entry(
        "Historical Available Supply",
        &display_value(&block, "historical_available_supply"),
    );
    print_entry("Net Issuance", &display_value(&block, "net_issuance"));
    print_entry(
        "Net Replenishment",
        &display_value(&block, "net_replenishment"),
    );
    print_entry("Fees", &display_value(&block, "fees"));
    print_entry(
        "Ordinary Mining Inputs",
        &display_value(&block, "ordinary_mining_inputs"),
    );
    print_entry("Lead Tx Hash", &display_value(&block, "lead_tx_hash"));
    print_entry("Merkle Root", &display_value(&block, "merkle_root"));
    print_end_section();
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::SendTo {
            secret_key,
            address,
            amount,
        } => cmd_send_to(&cli.peer, &secret_key, address.as_ref(), amount),
        Command::Broadcast { tx } => cmd_broadcast(&cli.peer, &tx),
        Command::Info => cmd_info(&cli.peer),
        Command::Supply => cmd_supply(&cli.peer),
        Command::Settlement { tx_hash } => cmd_settlement(&cli.peer, &tx_hash),
        Command::Block { hash } => cmd_block(&cli.peer, &hash),
    }
}
