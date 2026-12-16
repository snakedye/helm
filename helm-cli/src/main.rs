use clap::{Parser, Subcommand};
use const_hex as hex;
use helm_core::{
    Hash, Input, Output, Transaction, TransactionHash, Version, commitment, keypair,
    ledger::{OutputEntry, Query},
    sighash,
};
use reqwest::blocking::{Client, RequestBuilder};
use std::time::Duration;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// A CLI for interacting with the HELM node via its HTTP REST API.
#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    /// The base URL of the node's REST API (e.g. http://127.0.0.1:3000).
    peer: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Send a P2PKH transaction to a recipient identified by their public key hash (address).
    SendTo {
        /// The secret key to sign the transaction with (hex-encoded).
        #[arg(long, env = "HELM_WALLET_SECRET_KEY", hide_env_values = true)]
        secret_key: String,

        /// Absolute Fee in ledger units, deducted in addition to the amount.
        #[arg(long, default_value_t = 0)]
        fee: u64,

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

fn request<T: serde::de::DeserializeOwned>(builder: RequestBuilder) -> Result<T> {
    let response = builder.send()?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("node returned {status}: {}", response.text()?).into());
    }
    Ok(response.json()?)
}

fn broadcast(client: &Client, base: &str, tx: &Transaction) -> Result<TransactionHash> {
    let hash: TransactionHash = request(client.post(format!("{base}/transactions")).json(tx))?;
    if hash != tx.hash() {
        return Err("node returned a different Transaction Hash".into());
    }
    Ok(hash)
}

fn print_section(title: &str) {
    println!("\n╭─ {} ─────────────────────────────────────", title);
}

fn print_entry(key: &str, value: &str) {
    println!("│  {:<25} {}", format!("{}:", key), value);
}

fn print_end_section() {
    println!("╰────────────────────────────────────────────\n");
}

fn cmd_send_to(
    client: &Client,
    base: &str,
    secret_key: &str,
    address_hex: Option<&str>,
    amount: u64,
    fee: u64,
) -> Result<()> {
    let secret_key =
        hex::decode_to_array(secret_key).map_err(|_| "expected a 32-byte hex wallet key")?;
    let signing_key = keypair(&secret_key);
    let public_key = signing_key.verifying_key().to_bytes();
    let data = [0_u8; 32];
    let self_address = commitment(&public_key, Some(data.as_slice()));
    let recipient_address: Hash = address_hex
        .map(hex::decode_to_array)
        .transpose()
        .map_err(|_| "expected a 32-byte hex recipient address")?
        .unwrap_or(self_address);

    let query = Query::Addresses(vec![self_address]);
    let outputs: Vec<OutputEntry> =
        request(client.post(format!("{base}/outputs/search")).json(&query))?;
    // The address index includes every Output Version. Only spend the
    // Single-Key Outputs locked to this wallet's key and data.
    let utxos = outputs
        .iter()
        .filter(|entry| {
            entry.output.version() == Version::ONE
                && entry.output.address() == &self_address
                && entry.output.data() == &data
                && entry.output.amount() > 0
        })
        .take(256);
    let balance = utxos
        .clone()
        .try_fold(0_u64, |total, entry| {
            total.checked_add(entry.output.amount())
        })
        .ok_or("wallet balance overflow")?;
    let change = balance
        .checked_sub(amount)
        .and_then(|rest| rest.checked_sub(fee))
        .ok_or("insufficient spendable balance for amount and fee")?;

    print_section("Wallet Information");
    print_entry("Address", &hex::encode_prefixed(self_address));
    print_entry("Spendable Balance", &format!("{} units", balance));
    print_end_section();

    let to_remote = Output::to_address(Version::ONE, amount, &recipient_address, &data);
    let to_self = Output::new_v1(change, &public_key, &data);
    let new_outputs = vec![to_remote, to_self];

    let sighash_val = sighash(utxos.clone().map(|entry| &entry.id), &new_outputs);

    let inputs: Vec<Input> = utxos
        .map(|entry| {
            Input::builder()
                .with_output_id(entry.id)
                .sign(signing_key.as_bytes(), sighash_val)
                .build()
        })
        .collect::<Option<_>>()
        .ok_or("failed to sign input")?;
    let tx = Transaction::new(inputs, new_outputs);

    let tx_hash = tx.hash();
    print_section("Transaction Details");
    print_entry("Hash", &format!("0x{}", hex::encode(tx_hash)));
    print_entry("Amount", &format!("{} units", amount));
    print_entry("Recipient", &hex::encode_prefixed(recipient_address));
    print_entry("Fee", &format!("{} units", fee));
    print_entry("Change", &format!("{} units", change));
    print_end_section();

    let broadcasted_hash = broadcast(client, base, &tx)?;
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Transaction Hash", &hex::encode_prefixed(broadcasted_hash));
    print_end_section();
    Ok(())
}

fn cmd_broadcast(client: &Client, base: &str, tx_json: &str) -> Result<()> {
    let tx: Transaction = serde_json::from_str(tx_json)?;
    let tx_hash = tx.hash();

    print_section("Transaction Information");
    print_entry("Hash", &hex::encode_prefixed(tx_hash));
    print_end_section();

    let broadcasted_hash = broadcast(client, base, &tx)?;
    print_section("Broadcast Status");
    print_entry("Status", "✓ Success");
    print_entry("Confirmed Hash", &hex::encode(broadcasted_hash));
    print_end_section();
    Ok(())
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

fn cmd_info(client: &Client, base: &str) -> Result<()> {
    let info = request(client.get(format!("{base}/info")))?;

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
    Ok(())
}

fn cmd_supply(client: &Client, base: &str) -> Result<()> {
    let supply = request(client.get(format!("{base}/supply")))?;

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
    Ok(())
}

fn cmd_settlement(client: &Client, base: &str, tx_hash: &str) -> Result<()> {
    let hash = tx_hash.trim_start_matches("0x");
    let settlement = request(client.get(format!("{base}/transactions/{hash}/settlement")))?;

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
    Ok(())
}

fn cmd_block(client: &Client, base: &str, hash: &str) -> Result<()> {
    let path = if hash == "latest" {
        format!("{base}/blocks/latest")
    } else {
        format!("{base}/blocks/{}", hash.trim_start_matches("0x"))
    };
    let block = request(client.get(path))?;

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
    Ok(())
}

fn main() {
    if let Err(err) = run(Cli::parse()) {
        eprintln!("helm-cli: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<()> {
    let base = cli.peer.trim_end_matches('/');
    let client = Client::builder().timeout(Duration::from_secs(10)).build()?;

    match cli.command {
        Command::SendTo {
            secret_key,
            address,
            amount,
            fee,
        } => cmd_send_to(&client, base, &secret_key, address.as_deref(), amount, fee),
        Command::Broadcast { tx } => cmd_broadcast(&client, base, &tx),
        Command::Info => cmd_info(&client, base),
        Command::Supply => cmd_supply(&client, base),
        Command::Settlement { tx_hash } => cmd_settlement(&client, base, &tx_hash),
        Command::Block { hash } => cmd_block(&client, base, &hash),
    }
}
