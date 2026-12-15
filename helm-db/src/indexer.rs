use std::{
    borrow::{Borrow, Cow},
    path::Path,
    usize,
};

use helm_core::{
    CumulativeWork,
    ledger::{BlockMetadata, Cursor, IndexerExt, Ledger, OutputEntry},
    mask_difficulty, *,
};
use redb::{
    Key, MultimapTable, MultimapTableDefinition, ReadableDatabase, ReadableTable,
    ReadableTableMetadata, Table, TableDefinition, Value, backends::InMemoryBackend,
};

use crate::{FileStore, LegacyBlockMetadataV1};

const MAIN_CHAIN_TIP_KEY: &str = "main_chain_tip";
const CANONICAL_TIP_KEY: &str = "canonical_tip";
const SCHEMA_VERSION_KEY: &str = "schema_version";
const NETWORK_ID_KEY: &str = "network_id";
const PROFILE_NAME_KEY: &str = "profile_name";

/// Current experimental storage schema version.
pub const SCHEMA_VERSION: u32 = 2;

/// Recovery-table key that marks a quarantine requiring a reindex.
pub const NEEDS_REINDEX_KEY: &str = "needs_reindex";

const RECOVERY_TABLE: TableDefinition<&str, Vec<u8>> = TableDefinition::new("recovery_table");
const METADATA_TABLE: TableDefinition<Hash, BlockMetadataValue> =
    TableDefinition::new("block_index");
const METADATA_TABLE_V2: TableDefinition<Hash, BlockMetadataValueV2> =
    TableDefinition::new("block_index_v2");
const UTXO_TABLE: TableDefinition<OutputKey, OutputValue> = TableDefinition::new("utxo_set");
const TRANSACTION_TABLE: TableDefinition<Hash, Hash> = TableDefinition::new("transaction_table");
const ADDRESS_TABLE: MultimapTableDefinition<Hash, OutputKey> =
    MultimapTableDefinition::new("address_table");

/// Errors opening or checking profile-isolated storage.
#[derive(Debug)]
pub enum StorageError {
    /// Storage belongs to another profile/schema; use fresh experimental storage.
    ProfileMismatch(String),
    /// Underlying database error.
    Database(String),
    /// Invalid profile supplied to storage.
    InvalidProfile(String),
}

impl std::fmt::Display for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProfileMismatch(message) => {
                write!(f, "storage_profile_mismatch: {message}")
            }
            Self::Database(message) => write!(f, "storage database error: {message}"),
            Self::InvalidProfile(message) => write!(f, "invalid network profile: {message}"),
        }
    }
}

impl std::error::Error for StorageError {}

#[derive(Debug)]
struct BlockMetadataValue;
#[derive(Debug)]
struct BlockMetadataValueV2;
#[derive(Debug)]
struct OutputValue;
#[derive(Debug)]
struct OutputKey;

impl Value for BlockMetadataValue {
    type SelfType<'a>
        = LegacyBlockMetadataV1
    where
        Self: 'a;
    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;
    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        postcard::to_allocvec(value).unwrap()
    }
    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        postcard::from_bytes(data).unwrap()
    }
    fn fixed_width() -> Option<usize> {
        None
    }
    fn type_name() -> redb::TypeName {
        redb::TypeName::new("LegacyBlockMetadataV1")
    }
}

impl Value for OutputValue {
    type SelfType<'a>
        = Output
    where
        Self: 'a;
    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;
    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        postcard::to_allocvec(value).unwrap()
    }
    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        postcard::from_bytes(data).unwrap()
    }
    fn fixed_width() -> Option<usize> {
        None
    }
    fn type_name() -> redb::TypeName {
        redb::TypeName::new("Output")
    }
}

impl Value for OutputKey {
    type SelfType<'a>
        = OutputId
    where
        Self: 'a;
    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;
    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        postcard::to_allocvec(value).unwrap()
    }
    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        postcard::from_bytes(data).unwrap()
    }
    fn fixed_width() -> Option<usize> {
        None
    }
    fn type_name() -> redb::TypeName {
        redb::TypeName::new("OutputId")
    }
}

impl Value for BlockMetadataValueV2 {
    type SelfType<'a>
        = BlockMetadata
    where
        Self: 'a;
    type AsBytes<'a>
        = Vec<u8>
    where
        Self: 'a;
    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        postcard::to_allocvec(value).unwrap()
    }
    fn from_bytes<'a>(data: &'a [u8]) -> Self::SelfType<'a>
    where
        Self: 'a,
    {
        postcard::from_bytes(data).unwrap()
    }
    fn fixed_width() -> Option<usize> {
        None
    }
    fn type_name() -> redb::TypeName {
        redb::TypeName::new("BlockMetadataV2")
    }
}

impl Key for OutputKey {
    fn compare(data1: &[u8], data2: &[u8]) -> std::cmp::Ordering {
        let out_1 = postcard::from_bytes::<OutputId>(data1).unwrap();
        let out_2 = postcard::from_bytes::<OutputId>(data2).unwrap();
        out_1.cmp(&out_2)
    }
}

/// RedbIndexer is an indexer that uses Redb as the underlying storage.
pub struct RedbIndexer<S = fn(&Output) -> bool, T = ()> {
    tip: Option<Hash>,
    db: redb::Database,
    scanner: S,
    fs: T,
    profile: Option<helm_core::NetworkProfile>,
}

impl Default for RedbIndexer {
    fn default() -> Self {
        let db = redb::Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .expect("Failed to create database");
        RedbIndexer {
            db,
            tip: Default::default(),
            scanner: |_| false,
            fs: (),
            profile: None,
        }
    }
}

impl RedbIndexer {
    /// Creates a new RedbIndexer instance using the legacy storage schema.
    pub fn new(db: redb::Database) -> Self {
        RedbIndexer {
            db,
            tip: Default::default(),
            scanner: |_| false,
            fs: (),
            profile: None,
        }
    }

    /// Creates an in-memory or supplied-database experimental indexer bound to
    /// `profile`, creating or verifying its v2 profile identity.
    pub fn with_profile(
        db: redb::Database,
        profile: helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        let tip = Self::initialize_or_verify_identity(&db, &profile)?;
        Ok(RedbIndexer {
            db,
            tip,
            scanner: |_| false,
            fs: (),
            profile: Some(profile),
        })
    }

    /// Opens experimental storage for `profile`, creating a fresh v2 identity
    /// or verifying the existing identity matches.
    pub fn open_experimental(
        path: impl AsRef<Path>,
        profile: &helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        let db = redb::Database::builder()
            .create(path)
            .map_err(|err| StorageError::Database(err.to_string()))?;
        Self::with_profile(db, profile.clone())
    }

    /// Creates an in-memory experimental indexer bound to `profile`.
    pub fn in_memory_experimental(
        profile: &helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        let db = redb::Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|err| StorageError::Database(err.to_string()))?;
        Self::with_profile(db, profile.clone())
    }

    /// Opens legacy v1 storage, rejecting experimental v2 storage.
    pub fn open_legacy(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let db = redb::Database::builder()
            .create(path)
            .map_err(|err| StorageError::Database(err.to_string()))?;
        let read_tx = db
            .begin_read()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        if let Ok(recovery_table) = read_tx.open_table(RECOVERY_TABLE) {
            if let Ok(Some(schema)) = recovery_table.get(SCHEMA_VERSION_KEY)
                && schema.value().as_slice() == SCHEMA_VERSION.to_string().as_bytes()
            {
                return Err(StorageError::ProfileMismatch(
                    "v2 experimental storage cannot be opened under the legacy profile; use fresh legacy storage".into(),
                ));
            }
        }
        drop(read_tx);
        let tip = Self::recover_tip(&db);
        Ok(RedbIndexer {
            db,
            tip,
            scanner: |_| false,
            fs: (),
            profile: None,
        })
    }

    fn initialize_or_verify_identity(
        db: &redb::Database,
        profile: &helm_core::NetworkProfile,
    ) -> Result<Option<Hash>, StorageError> {
        profile
            .verify_profile()
            .map_err(|err| StorageError::InvalidProfile(err.to_string()))?;
        let write_tx = db
            .begin_write()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        let existing_tip;
        {
            let mut recovery_table = write_tx
                .open_table(RECOVERY_TABLE)
                .map_err(|err| StorageError::Database(err.to_string()))?;
            let schema = recovery_table
                .get(SCHEMA_VERSION_KEY)
                .map_err(|err| StorageError::Database(err.to_string()))?
                .map(|value| value.value());
            let expected_schema = SCHEMA_VERSION.to_string().into_bytes();
            match schema {
                Some(bytes) if bytes == expected_schema => {
                    let network_id = recovery_table
                        .get(NETWORK_ID_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .map(|value| value.value());
                    let profile_name = recovery_table
                        .get(PROFILE_NAME_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .map(|value| value.value());
                    if network_id.as_deref() != Some(profile.network_id.as_slice())
                        || profile_name.as_deref() != Some(profile.name.as_bytes())
                    {
                        return Err(StorageError::ProfileMismatch(format!(
                            "stored network identity does not match profile '{}'",
                            profile.name
                        )));
                    }
                    existing_tip = recovery_table
                        .get(CANONICAL_TIP_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .map(|tip| tip.value().try_into().ok())
                        .flatten()
                        .or(recovery_table
                            .get(MAIN_CHAIN_TIP_KEY)
                            .map_err(|err| StorageError::Database(err.to_string()))?
                            .map(|tip| tip.value().try_into().ok())
                            .flatten());
                }
                Some(_) => {
                    return Err(StorageError::ProfileMismatch(
                        "unsupported storage schema version; use fresh experimental storage".into(),
                    ));
                }
                None => {
                    let legacy_marker = recovery_table
                        .get(MAIN_CHAIN_TIP_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .is_some()
                        || recovery_table
                            .get("public_key")
                            .map_err(|err| StorageError::Database(err.to_string()))?
                            .is_some()
                        || recovery_table
                            .get(NEEDS_REINDEX_KEY)
                            .map_err(|err| StorageError::Database(err.to_string()))?
                            .is_some();
                    let metadata_non_empty = write_tx
                        .open_table(METADATA_TABLE)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .is_empty()
                        .map(|empty| !empty)
                        .unwrap_or(false);
                    if legacy_marker || metadata_non_empty {
                        return Err(StorageError::ProfileMismatch(
                            "existing legacy/v1 storage cannot be opened under an experimental profile; use fresh experimental storage"
                                .into(),
                        ));
                    }
                    recovery_table
                        .insert(SCHEMA_VERSION_KEY, expected_schema)
                        .map_err(|err| StorageError::Database(err.to_string()))?;
                    recovery_table
                        .insert(NETWORK_ID_KEY, profile.network_id.to_vec())
                        .map_err(|err| StorageError::Database(err.to_string()))?;
                    recovery_table
                        .insert(PROFILE_NAME_KEY, profile.name.as_bytes().to_vec())
                        .map_err(|err| StorageError::Database(err.to_string()))?;
                    existing_tip = None;
                }
            }
        }
        write_tx
            .commit()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        Ok(existing_tip)
    }

    /// Whether this indexer uses the experimental profile schema.
    pub fn is_experimental(&self) -> bool {
        self.profile.is_some()
    }
}

impl<T: AsRef<Path>> From<T> for RedbIndexer {
    fn from(path: T) -> Self {
        Self::open_legacy(path).unwrap_or_else(|err| panic!("{err}"))
    }
}

impl<S, Fs> RedbIndexer<S, Fs> {
    /// Enables the `Ledger` to be used with a file system.
    pub fn with_fs<T>(self, fs: T) -> RedbIndexer<S, T> {
        RedbIndexer {
            tip: self.tip,
            db: self.db,
            scanner: self.scanner,
            fs,
            profile: self.profile,
        }
    }
    fn recover_tip(db: &redb::Database) -> Option<Hash> {
        let read_tx = db.begin_read().ok()?;
        let recovery_table = read_tx.open_table(RECOVERY_TABLE).ok()?;
        recovery_table
            .get(CANONICAL_TIP_KEY)
            .ok()
            .flatten()
            .or_else(|| recovery_table.get(MAIN_CHAIN_TIP_KEY).ok().flatten())
            .map(|tip| tip.value().try_into().ok())
            .flatten()
    }
    /// Stores a key-value pair in the recovery table.
    pub fn store<'a, T: Into<Vec<u8>>>(
        &self,
        key: impl Borrow<&'a str>,
        value: T,
    ) -> Result<(), redb::Error> {
        let write_tx = self.db.begin_write()?;
        {
            let mut table = write_tx.open_table(RECOVERY_TABLE)?;
            table.insert(key, value.into())?;
        }
        write_tx.commit()?;
        Ok(())
    }
    /// Whether a persisted reindex marker is present.
    pub fn needs_reindex(&self) -> bool {
        let Ok(read_tx) = self.db.begin_read() else {
            return false;
        };
        let Ok(table) = read_tx.open_table(RECOVERY_TABLE) else {
            return false;
        };
        table
            .get(NEEDS_REINDEX_KEY)
            .ok()
            .flatten()
            .map(|value| !value.value().is_empty())
            .unwrap_or(false)
    }
    /// Persist the reindex marker.
    pub fn mark_needs_reindex(&self) -> Result<(), redb::Error> {
        self.store(NEEDS_REINDEX_KEY, vec![1])
    }
    /// Sets the scanner function for the indexer.
    pub fn with_scanner<F>(self, scanner: F) -> RedbIndexer<F, Fs>
    where
        F: Fn(&Output) -> bool,
    {
        RedbIndexer {
            tip: self.tip,
            db: self.db,
            scanner,
            fs: self.fs,
            profile: self.profile,
        }
    }
    fn get<'a, K, V, F, U, T>(
        &self,
        table: &T,
        key: impl Borrow<K::SelfType<'a>>,
        f: F,
    ) -> Option<U>
    where
        K: Key + 'static,
        V: Value + 'static,
        T: ReadableTable<K, V>,
        for<'f> F: FnOnce(V::SelfType<'f>) -> U,
    {
        table.get(key).ok().flatten().map(|value| f(value.value()))
    }
    /// Applies a block to the indexer database.
    fn write_block_to_utxo_set(
        &mut self,
        utxo_set: &mut Table<OutputKey, OutputValue>,
        tx_table: &mut Table<Hash, Hash>,
        address_table: &mut MultimapTable<Hash, OutputKey>,
        block: &Block,
    ) -> Result<(), BlockError>
    where
        S: Fn(&Output) -> bool,
    {
        // We keep the previous block's lead UTXO
        let mut prev_lead_output = None;

        // Check for double spending within the block
        for (i, input) in block
            .transactions
            .iter()
            .flat_map(|txs| txs.inputs.iter())
            .enumerate()
        {
            let output_id = input.output_id();
            let spent_output = utxo_set.remove(output_id).map_err(BlockError::other)?;
            match spent_output {
                Some(output) if i == 0 => prev_lead_output = Some((output_id, output.value())),
                Some(_) => {}
                None => {
                    return Err(TransactionError::InvalidOutput(output_id).into());
                }
            }
        }

        // We re-insert the lead UTXO to allow for forks
        if let Some((prev_lead_utxo, prev_lead_output)) = prev_lead_output {
            utxo_set
                .insert(prev_lead_utxo, prev_lead_output)
                .map_err(BlockError::other)?;
        }

        let block_hash = block.header().hash();
        // Add new UTXOs
        for (i, tx_id, output) in block.transactions.iter().flat_map(|tx| {
            let tx_id = tx.hash();
            tx.outputs
                .iter()
                .enumerate()
                .map(move |(i, output)| (i, tx_id, output))
        }) {
            let output_id = OutputId::new(tx_id, i as u8);
            if (self.scanner)(output) {
                address_table
                    .insert(output.address(), output_id.clone())
                    .map_err(BlockError::other)?;
            }
            utxo_set
                .insert(output_id, output)
                .map_err(BlockError::other)?;
            tx_table
                .insert(tx_id, block_hash)
                .map_err(BlockError::other)?;
        }
        Ok(())
    }
}

impl<S, Fs> RedbIndexer<S, Fs>
where
    S: Fn(&Output) -> bool,
    Fs: TryAsRef<FileStore>,
{
    fn add_block_experimental(&mut self, block: &Block) -> Result<(), BlockError> {
        let Some(profile) = self.profile.clone() else {
            return Err(BlockError::Other(Box::new(std::io::Error::other(
                "missing profile for experimental storage",
            ))));
        };
        let write_tx = self.db.begin_write().map_err(BlockError::other)?;
        {
            let mut metadata_table = write_tx
                .open_table(METADATA_TABLE_V2)
                .map_err(BlockError::other)?;
            if block.prev_block_hash == [0; 32] {
                if block != &profile.genesis_block() {
                    return Err(BlockError::GenesisMismatch);
                }
                if !metadata_table.is_empty().unwrap_or(true) {
                    return Err(BlockError::SecondGenesis);
                }
                block.verify(self)?;
                let announced_difficulty = u16::try_from(mask_difficulty(&profile.initial_mask))
                    .map_err(|_| BlockError::WorkOverflow)?;
                let header = block.header();
                let block_hash = header.hash();
                let tx_hash = block.transactions[0].hash();
                let cursor = self
                    .fs
                    .try_as_ref()
                    .and_then(|fs| fs.append(block).ok())
                    .map(|(pos, len)| Cursor {
                        pos: pos as usize,
                        len,
                    });
                let metadata = BlockMetadata {
                    version: header.version,
                    hash: block_hash,
                    prev_block_hash: header.prev_block_hash,
                    height: 0,
                    cumulative_work: CumulativeWork::ZERO,
                    work_credit: CumulativeWork::ZERO,
                    solved_difficulty: 0,
                    announced_difficulty,
                    locked_supply: profile.initial_supply,
                    outside_pool: 0,
                    historical_available_supply: 0,
                    net_issuance: 0,
                    net_replenishment: 0,
                    fees: 0,
                    ordinary_mining_inputs: 0,
                    lead_output: OutputId::new(tx_hash, 0),
                    merkle_root: header.merkle_root,
                    cursor,
                    available_supply: 0,
                };
                let mut utxo_set = write_tx.open_table(UTXO_TABLE).map_err(BlockError::other)?;
                let mut tx_table = write_tx
                    .open_table(TRANSACTION_TABLE)
                    .map_err(BlockError::other)?;
                let mut address_table = write_tx
                    .open_multimap_table(ADDRESS_TABLE)
                    .map_err(BlockError::other)?;
                self.write_block_to_utxo_set(
                    &mut utxo_set,
                    &mut tx_table,
                    &mut address_table,
                    block,
                )?;
                metadata_table
                    .insert(block_hash, metadata)
                    .map_err(BlockError::other)?;
                let mut recovery_table = write_tx
                    .open_table(RECOVERY_TABLE)
                    .map_err(BlockError::other)?;
                recovery_table
                    .insert(CANONICAL_TIP_KEY, block_hash.to_vec())
                    .map_err(BlockError::other)?;
                self.tip = Some(block_hash);
            } else {
                return Err(BlockError::Other(Box::new(std::io::Error::other(
                    "experimental descendant admission is not wired yet",
                ))));
            }
        }
        if let Some(fs) = self.fs.try_as_ref() {
            fs.commit().map_err(BlockError::other)?;
        }
        write_tx.commit().map_err(BlockError::other)?;
        Ok(())
    }
}

impl<F, T> helm_core::ledger::Indexer for RedbIndexer<F, T>
where
    T: TryAsRef<FileStore>,
    F: Fn(&Output) -> bool,
{
    fn add_block(&mut self, block: &helm_core::Block) -> Result<(), BlockError> {
        if self.profile.is_some() {
            return self.add_block_experimental(block);
        }
        let write_tx = self.db.begin_write().unwrap();

        {
            let mut utxo_set = write_tx.open_table(UTXO_TABLE).unwrap();
            let mut tx_table = write_tx.open_table(TRANSACTION_TABLE).unwrap();
            let mut address_table = write_tx.open_multimap_table(ADDRESS_TABLE).unwrap();
            let mut metadata_table = write_tx.open_table(METADATA_TABLE).unwrap();
            let mut recovery_table = write_tx.open_table(RECOVERY_TABLE).unwrap();

            let cursor;
            let height;
            let available_supply;
            let is_genesis = metadata_table.is_empty().unwrap_or(true);
            let prev_block: Option<BlockMetadata> = self.get(
                &metadata_table,
                &block.prev_block_hash,
                LegacyBlockMetadataV1::into_metadata,
            );
            let prev_locked_supply = prev_block
                .as_ref()
                .map_or(0, |meta| meta.locked_supply(self));
            let prev_cumulative_work = prev_block
                .as_ref()
                .map_or(CumulativeWork::ZERO, |meta| meta.cumulative_work.clone());
            let locked_supply = block.lead_output().map_or(0, |utxo| utxo.amount());
            let block_difficulty = prev_block
                .as_ref()
                .and_then(|meta| self.get_output(&meta.lead_output))
                .and_then(|utxo| utxo.mask().copied())
                .as_ref()
                .map_or(0, mask_difficulty);

            // Verify the block before recording any work or state.
            block.verify(self)?;

            let mut work_credit = CumulativeWork::ZERO;
            let mut cumulative_work = prev_cumulative_work;
            if !is_genesis {
                let difficulty =
                    u16::try_from(block_difficulty).map_err(|_| BlockError::WorkOverflow)?;
                work_credit
                    .add_pow2(difficulty)
                    .map_err(|_| BlockError::WorkOverflow)?;
                cumulative_work
                    .add_pow2(difficulty)
                    .map_err(|_| BlockError::WorkOverflow)?;
            }

            if !is_genesis {
                let prev_block = prev_block.unwrap();

                let reward = prev_locked_supply.saturating_sub(locked_supply);
                available_supply = prev_block.available_supply + reward;

                // Update height
                height = prev_block.height + 1;
            } else {
                height = 0;
                available_supply = 0;
            }

            // Set the cursor to read the block
            cursor = self
                .fs
                .try_as_ref()
                .and_then(|fs| fs.append(block).ok())
                .map(|(pos, len)| Cursor {
                    pos: pos as usize,
                    len,
                });

            let header = block.header();
            let metadata = BlockMetadata {
                version: header.version,
                hash: header.hash(),
                prev_block_hash: header.prev_block_hash,
                merkle_root: header.merkle_root,
                lead_output: OutputId::new(block.transactions[0].hash(), 0),
                cumulative_work,
                work_credit,
                solved_difficulty: 0,
                announced_difficulty: 0,
                locked_supply: 0,
                outside_pool: 0,
                historical_available_supply: available_supply as u128,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                available_supply,
                height,
                cursor,
            };

            // Update the UTXO Set (Spend inputs, add new outputs)
            self.write_block_to_utxo_set(&mut utxo_set, &mut tx_table, &mut address_table, &block)?;

            let current_prev_metadata = self.tip.as_ref().and_then(|tip| {
                self.get(&metadata_table, tip, LegacyBlockMetadataV1::into_metadata)
            });

            // Update Tip if this chain is now heavier or if there's no block for the tip
            if self.get_tip().is_none()
                || metadata.cumulative_work
                    > current_prev_metadata
                        .map(|meta| meta.cumulative_work)
                        .unwrap_or_default()
            {
                // Update the tip to the new metadata hash.
                self.tip = Some(metadata.hash);
                recovery_table
                    .insert(MAIN_CHAIN_TIP_KEY, metadata.hash.to_vec())
                    .map_err(BlockError::other)?;
            }

            let legacy_metadata = LegacyBlockMetadataV1::from_metadata(&metadata)
                .map_err(|_| BlockError::WorkOverflow)?;
            metadata_table
                .insert(metadata.hash, legacy_metadata)
                .map_err(BlockError::other)?;
        }

        if let Some(fs) = self.fs.try_as_ref() {
            fs.commit().map_err(BlockError::other)?;
        }

        write_tx.commit().map_err(BlockError::other)?;
        Ok(())
    }
    fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
        let read_tx = self.db.begin_read().ok()?;
        if self.profile.is_some() {
            let table = read_tx.open_table(METADATA_TABLE_V2).ok()?;
            return self.get(&table, hash, Cow::Owned);
        }
        let table = read_tx.open_table(METADATA_TABLE).ok()?;
        self.get(&table, hash, |legacy| Cow::Owned(legacy.into()))
    }
    fn get_tip(&'_ self) -> Option<Hash> {
        self.tip
    }
    fn get_output(&self, output_id: &OutputId) -> Option<Output> {
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(UTXO_TABLE).ok()?;
        self.get(&table, output_id, |output| output)
    }
    fn query_outputs(&self, query: &helm_core::ledger::Query) -> Vec<OutputEntry> {
        let read_tx = self.db.begin_read().unwrap();
        let address_table = read_tx.open_multimap_table(ADDRESS_TABLE).unwrap();
        let utxo_table = read_tx.open_table(UTXO_TABLE).unwrap();

        match query {
            ledger::Query::Addresses(addresses) => addresses
                .iter()
                .filter_map(|address| address_table.get(address).ok())
                .flat_map(|values| values)
                .filter_map(|value| value.ok())
                .map(|output_id| output_id.value())
                .filter_map(|output_id| {
                    utxo_table
                        .get(output_id)
                        .ok()
                        .flatten()
                        .map(move |value| (output_id, value.value()).into())
                })
                .collect(),
            ledger::Query::TransactionID(tx_hash) => utxo_table
                .range(OutputId::new(*tx_hash, 0)..OutputId::new(*tx_hash, 255))
                .map(|iter| {
                    iter.filter_map(|output| output.ok())
                        .map(|(output_id, output)| (output_id.value(), output.value()).into())
                        .collect()
                })
                .unwrap_or_default(),
        }
    }
    fn get_block_from_output(&self, output_id: &OutputId) -> Option<Hash> {
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(TRANSACTION_TABLE).ok()?;
        self.get(&table, output_id.tx_hash, |hash| hash)
    }
}

impl<'a, F, T> TryAsRef<dyn Ledger + 'a> for RedbIndexer<F, T>
where
    T: TryAsRef<FileStore> + 'a,
    F: Fn(&Output) -> bool + 'a,
{
    fn try_as_ref(&self) -> Option<&(dyn Ledger + 'a)> {
        self.fs.try_as_ref().map(|_| self as &(dyn Ledger + 'a))
    }
}

impl<F, T> Ledger for RedbIndexer<F, T>
where
    T: TryAsRef<FileStore>,
    F: Fn(&Output) -> bool,
{
    fn get_block(&'_ self, hash: &Hash) -> Option<Cow<'_, Block>> {
        let mut iter = self.metadata_from(hash);
        if let Some(cursor) = iter.next().and_then(|metadata| metadata.cursor) {
            self.fs
                .try_as_ref()?
                .get(cursor.pos as u64, cursor.len)
                .ok()
                .map(Cow::Owned)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::FileStore;

    use super::*;

    use helm_core::ledger::{Indexer, Query};
    use redb::Database;
    use redb::backends::InMemoryBackend;

    fn create_db() -> Database {
        Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .unwrap()
    }

    #[test]
    fn no_tip() {
        let db = create_db();
        let indexer = RedbIndexer::new(db);

        assert_eq!(indexer.get_tip(), None)
    }

    #[test]
    fn add_genesis_and_get_utxo() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        // Create a simple genesis block containing a single funding transaction
        let pk = [0u8; 32];
        let data = [12u8; 32];
        let output = Output::new_v1(100, &pk, &data);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![output],
        };
        let funding_txid = funding_tx.hash();

        let mut block = Block::new(Version::ZERO, [0u8; 32]);
        block.transactions.push(funding_tx);

        // Adding the genesis block should succeed
        indexer.add_block(&block).expect("add genesis");

        // The UTXO should now be present
        let utxo_id = OutputId::new(funding_txid, 0);
        let maybe = indexer.get_output(&utxo_id);
        assert_eq!(maybe, Some(output));
    }

    #[test]
    fn address_indexing_and_query() {
        let db = create_db();

        // We'll index a specific commitment as an address
        let output = Output::new_v1(42, &[7u8; 32], &[0u8; 32]);
        let address = output.address();
        let mut indexer =
            RedbIndexer::new(db).with_scanner(move |output| output.address().eq(address));

        // Create a block with an output that has this commitment
        let tx = Transaction {
            inputs: vec![],
            outputs: vec![output],
        };
        let txid = tx.hash();
        let mut block = Block::new(Version::ZERO, [0u8; 32]);
        block.transactions.push(tx);

        indexer.add_block(&block).expect("add block");

        // Query with an empty Query should return indexed addresses (the indexer stores added addresses)
        let q = Query::Addresses(vec![*address]);
        let res = indexer.query_outputs(&q);
        // We expect at least one UTXO for our address
        let OutputEntry { id, output } = res.first().unwrap();
        assert_eq!(id.tx_hash, txid);
        assert_eq!(output.address(), address);
    }

    #[test]
    fn get_utxo_block_hash_is_recorded() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        let tx = Transaction {
            inputs: vec![],
            outputs: vec![Output::new_v0(11, &[1u8; 32], &[2u8; 32])],
        };
        let txid = tx.hash();
        let mut block = Block::new(Version::ZERO, [0u8; 32]);
        block.transactions.push(tx);

        indexer.add_block(&block).expect("add block");

        let utxo_id = OutputId::new(txid, 0);
        let block_hash = block.header().hash();

        let maybe = indexer.get_block_from_output(&utxo_id);
        assert_eq!(maybe, Some(block_hash));
    }

    #[test]
    fn get_block_metadata() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        // Create a simple genesis block containing a single funding transaction
        let pk = [0u8; 32];
        let data = [12u8; 32];
        let output = Output::new_v0(100, &pk, &data);
        let funding_tx = Transaction {
            inputs: vec![],
            outputs: vec![output],
        };
        let mut block = Block::new(Version::ZERO, [0u8; 32]);
        block.transactions.push(funding_tx);

        // Adding the genesis block should succeed
        indexer.add_block(&block).expect("add genesis");

        // Retrieve the block metadata
        let block_hash = block.header().hash();
        let metadata = indexer.get_block_metadata(&block_hash);

        // Ensure metadata is present and matches the block
        assert!(metadata.is_some());
        let metadata = metadata.unwrap();
        assert_eq!(metadata.hash, block_hash);
        assert_eq!(metadata.height, 0);
        assert_eq!(metadata.prev_block_hash, [0u8; 32]);
    }

    #[test]
    fn detect_double_spend_within_block() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        // Build and add the first block
        let data = [0u8; 32];
        let out1 = Output::new_v0(100, &data, &data);
        let tx1 = Transaction {
            inputs: vec![],
            outputs: vec![out1],
        };
        let tx_hash = tx1.hash();
        let mut block1 = Block::new(Version::ZERO, [0u8; 32]);
        block1.transactions.push(tx1);
        indexer.add_block(&block1).expect("add block1");

        // Build a second block that spends the same output twice.
        let out2 = Output::new_v0(99, &data, &data);
        let output_id = OutputId::new(tx_hash, 0);
        let sighash = sighash([&output_id; 2], [&out2]);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(&[0; 32], sighash)
            .build()
            .unwrap();
        let tx2 = Transaction {
            inputs: vec![input; 2],
            outputs: vec![out2],
        };
        let mut block2 = Block::new(Version::ZERO, block1.header().hash());
        block2.transactions.push(tx2.clone());

        match indexer.add_block(&block2) {
            Err(BlockError::TransactionError(TransactionError::DoubleSpend(id))) => {
                assert_eq!(id, output_id);
            }
            other => panic!("expected double spend error, got: {:?}", other),
        }

        // The indexer's defensive check still rejects the same block if
        // validation is bypassed.
        let write_tx = indexer.db.begin_write().unwrap();
        {
            let mut utxo_set = write_tx.open_table(UTXO_TABLE).unwrap();
            let mut tx_table = write_tx.open_table(TRANSACTION_TABLE).unwrap();
            let mut address_table = write_tx.open_multimap_table(ADDRESS_TABLE).unwrap();
            let res = indexer.write_block_to_utxo_set(
                &mut utxo_set,
                &mut tx_table,
                &mut address_table,
                &block2,
            );
            match res {
                Err(BlockError::TransactionError(TransactionError::InvalidOutput(id))) => {
                    assert_eq!(id, output_id);
                }
                other => panic!("expected defensive invalid output error, got: {:?}", other),
            }
        }
    }

    #[test]
    fn get_block_via_fs() {
        // This test exercises the FileBlockStore integration: we attach a FileBlockStore to the
        // indexer, add two blocks (so the first block has a 'next' cursor) and then retrieve the
        // first block through the indexer's Ledger implementation.
        let db = create_db();

        // create a temporary file for the ledger
        let mut path = std::env::temp_dir();
        path.push("helm-db-indexer-get-block-test.dat");
        // ensure clean
        let _ = std::fs::remove_file(&path);

        let mut indexer = RedbIndexer::new(db).with_fs(FileStore::new(&path).unwrap());

        // Build and add the first block
        let data = [0u8; 32];
        let out1 = Output::new_v0(100, &data, &data);
        let tx1 = Transaction {
            inputs: vec![],
            outputs: vec![out1],
        };
        let tx_hash = tx1.hash();
        let mut block1 = Block::new(Version::ZERO, [0u8; 32]);
        block1.transactions.push(tx1);
        indexer.add_block(&block1).expect("add block1");

        // Build and add a second block that points to the first (so metadata iterator yields a next cursor)
        let out2 = Output::new_v0(99, &data, &data);
        let output_id = OutputId::new(tx_hash, 0);
        let sighash = sighash([&output_id], [&out2]);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(&[0; 32], sighash)
            .build()
            .unwrap();
        let tx2 = Transaction {
            inputs: vec![input],
            outputs: vec![out2],
        };
        let mut block2 = Block::new(Version::ZERO, block1.header().hash());
        block2.transactions.push(tx2);
        indexer.add_block(&block2).expect("add block2");

        // Retrieve block1 through the Ledger interface implemented by the indexer
        let hash1 = block1.header().hash();
        let maybe = indexer.get_block(&hash1);
        assert!(
            maybe.is_some(),
            "expected to retrieve block via fs-backed ledger"
        );
        let read_block = maybe.unwrap();
        assert_eq!(read_block.header().hash(), hash1);

        // cleanup
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unsupported_block_version_rejected_without_state_mutation() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        let tx = Transaction::new(vec![], vec![Output::new_v0(100, &[0; 32], &[0; 32])]);
        let mut block = Block::new(Version::TWO, [0; 32]);
        block.transactions.push(tx);
        let block_hash = block.header().hash();

        assert_eq!(
            indexer.add_block(&block),
            Err(BlockError::UnsupportedBlockVersion(2))
        );
        assert_eq!(indexer.get_tip(), None);
        assert!(indexer.get_block_metadata(&block_hash).is_none());
    }

    #[test]
    fn stored_legacy_block_remains_readable_on_reopen() {
        let unique = format!(
            "helm_db_readable_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut db_path = std::env::temp_dir();
        db_path.push(format!("{unique}.db"));
        let mut block_path = std::env::temp_dir();
        block_path.push(format!("{unique}.dat"));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&block_path);

        let tx = Transaction::new(vec![], vec![Output::new_v0(100, &[0; 32], &[0; 32])]);
        let mut block = Block::new(Version::ZERO, [0; 32]);
        block.transactions.push(tx);
        let block_hash = block.header().hash();

        {
            let mut indexer =
                RedbIndexer::from(&db_path).with_fs(FileStore::new(&block_path).unwrap());
            indexer.add_block(&block).expect("add legacy block");
            assert_eq!(indexer.get_tip(), Some(block_hash));
        }

        {
            let indexer = RedbIndexer::from(&db_path).with_fs(FileStore::new(&block_path).unwrap());
            assert_eq!(indexer.get_tip(), Some(block_hash));
            assert_eq!(
                indexer.get_block(&block_hash).as_deref(),
                Some(&block),
                "opening storage must not revalidate historical legacy blocks"
            );
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&block_path);
    }

    fn temp_paths(tag: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let unique = format!(
            "helm_db_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut db_path = std::env::temp_dir();
        db_path.push(format!("{unique}.db"));
        let mut block_path = std::env::temp_dir();
        block_path.push(format!("{unique}.dat"));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&block_path);
        (db_path, block_path)
    }

    #[test]
    fn experimental_storage_pins_genesis_identity_and_resumes_on_restart() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = genesis.header().hash();
        let (db_path, block_path) = temp_paths("experimental_pilot");

        {
            let mut indexer = RedbIndexer::open_experimental(&db_path, &profile)
                .unwrap()
                .with_fs(FileStore::new(&block_path).unwrap());
            assert!(indexer.get_tip().is_none());
            indexer.add_block(&genesis).unwrap();
            assert_eq!(indexer.get_tip(), Some(genesis_hash));

            let metadata = indexer.get_block_metadata(&genesis_hash).unwrap();
            assert_eq!(metadata.height, 0);
            assert_eq!(metadata.cumulative_work, CumulativeWork::ZERO);
            assert_eq!(metadata.work_credit, CumulativeWork::ZERO);
            assert_eq!(metadata.solved_difficulty, 0);
            assert_eq!(metadata.announced_difficulty, 4);
            assert_eq!(metadata.locked_supply, profile.initial_supply);
            assert_eq!(metadata.outside_pool, 0);
            assert_eq!(metadata.historical_available_supply, 0);
            assert_eq!(metadata.available_supply, 0);

            let tx_hash = genesis.transactions[0].hash();
            let lead_id = OutputId::new(tx_hash, 0);
            assert_eq!(metadata.lead_output, lead_id);
            let lead = indexer.get_output(&lead_id).unwrap();
            assert_eq!(lead.version(), Version::ZERO);
            assert_eq!(lead.amount(), profile.initial_supply);
            assert_eq!(lead.data(), &profile.initial_mask);

            // A second Genesis and a substitute Genesis are rejected.
            assert_eq!(indexer.add_block(&genesis), Err(BlockError::SecondGenesis));
            let mut substitute = genesis.clone();
            substitute.transactions[0] = Transaction::new(
                vec![],
                vec![Output::new_v0(
                    profile.initial_supply - 1,
                    &profile.initial_mask,
                    &[0; 32],
                )],
            );
            assert_eq!(
                indexer.add_block(&substitute),
                Err(BlockError::GenesisMismatch)
            );
        }

        {
            let indexer = RedbIndexer::open_experimental(&db_path, &profile)
                .unwrap()
                .with_fs(FileStore::new(&block_path).unwrap());
            assert_eq!(indexer.get_tip(), Some(genesis_hash));
            let metadata = indexer.get_block_metadata(&genesis_hash).unwrap();
            assert_eq!(metadata.locked_supply, profile.initial_supply);
            assert_eq!(metadata.announced_difficulty, 4);
            assert_eq!(indexer.get_block(&genesis_hash).as_deref(), Some(&genesis));
        }

        // A second independent storage produces the same pinned identity.
        let (db_path_2, block_path_2) = temp_paths("experimental_pilot_2");
        let mut second = RedbIndexer::open_experimental(&db_path_2, &profile)
            .unwrap()
            .with_fs(FileStore::new(&block_path_2).unwrap());
        second.add_block(&genesis).unwrap();
        assert_eq!(second.get_tip(), Some(genesis_hash));
        assert_eq!(
            second.get_block_metadata(&genesis_hash).unwrap().hash,
            genesis_hash
        );

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&block_path);
        let _ = std::fs::remove_file(&db_path_2);
        let _ = std::fs::remove_file(&block_path_2);
    }

    #[test]
    fn storage_rejects_profile_mismatch_and_cross_schema_open() {
        let profile = helm_core::NetworkProfile::pilot();
        let (db_path, block_path) = temp_paths("profile_mismatch");
        {
            let mut indexer = RedbIndexer::open_experimental(&db_path, &profile).unwrap();
            indexer.add_block(&profile.genesis_block()).unwrap();
        }

        let alternate_json = helm_core::network::PILOT_PROFILE_JSON
            .replace("\"max_increase\": 2", "\"max_increase\": 1");
        let alternate = helm_core::NetworkProfile::from_json(&alternate_json).unwrap();
        assert_eq!(alternate.genesis_hash, profile.genesis_hash);
        assert_ne!(alternate.network_id, profile.network_id);
        let err = RedbIndexer::open_experimental(&db_path, &alternate)
            .err()
            .expect("non-Genesis parameter mismatch must be rejected");
        assert!(matches!(err, StorageError::ProfileMismatch(_)));
        assert!(err.to_string().contains("storage_profile_mismatch"));

        let legacy_err = RedbIndexer::open_legacy(&db_path)
            .err()
            .expect("v2 storage must be rejected under legacy");
        assert!(matches!(legacy_err, StorageError::ProfileMismatch(_)));
        assert!(legacy_err.to_string().contains("storage_profile_mismatch"));
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(&block_path);

        // Existing legacy storage cannot be reinterpreted as experimental.
        let (legacy_db, _) = temp_paths("legacy_to_experimental");
        {
            let mut legacy = RedbIndexer::open_legacy(&legacy_db).unwrap();
            let tx = Transaction::new(vec![], vec![Output::new_v0(100, &[0; 32], &[0; 32])]);
            let mut block = Block::new(Version::ZERO, [0; 32]);
            block.transactions.push(tx);
            legacy.add_block(&block).unwrap();
        }
        let mismatch = RedbIndexer::open_experimental(&legacy_db, &profile)
            .err()
            .expect("legacy storage must not open under experimental profile");
        assert!(matches!(mismatch, StorageError::ProfileMismatch(_)));
        assert!(mismatch.to_string().contains("storage_profile_mismatch"));
        let _ = std::fs::remove_file(&legacy_db);
    }

    #[test]
    fn add_multiple_blocks_and_get_tip() {
        let db = create_db();
        let mut indexer = RedbIndexer::new(db);

        // Create and add the first block
        let data = [0u8; 32];
        let out1 = Output::new_v0(100, &data, &data);
        let tx1 = Transaction {
            inputs: vec![],
            outputs: vec![out1],
        };
        let tx1_hash = tx1.hash();
        let mut block1 = Block::new(Version::ZERO, [0u8; 32]);
        block1.transactions.push(tx1);
        indexer.add_block(&block1).expect("add block1");

        // Create and add the second block
        let out2 = Output::new_v0(99, &data, &data);
        let output_id = OutputId::new(tx1_hash, 0);
        let sighash1 = sighash([&output_id], [&out2]);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(&[0; 32], sighash1)
            .build()
            .unwrap();
        let tx2 = Transaction {
            inputs: vec![input],
            outputs: vec![out2],
        };
        let tx2_hash = tx2.hash();
        let mut block2 = Block::new(Version::ZERO, block1.header().hash());
        block2.transactions.push(tx2);
        indexer.add_block(&block2).expect("add block2");

        // Create and add the third block
        let out3 = Output::new_v0(98, &data, &data);
        let output_id = OutputId::new(tx2_hash, 0);
        let sighash2 = sighash([&output_id], [&out3]);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(&[0; 32], sighash2)
            .build()
            .unwrap();
        let tx3 = Transaction {
            inputs: vec![input],
            outputs: vec![out3],
        };
        let mut block3 = Block::new(Version::ZERO, block2.header().hash());
        block3.transactions.push(tx3);
        indexer.add_block(&block3).expect("add block3");

        // Get the tip and verify it matches the hash of the third block
        let tip = indexer.get_tip();
        assert_eq!(tip, Some(block3.header().hash()));

        // Genesis contributes zero work; every descendant on a zero-Difficulty
        // Mask contributes 2^0 = 1 exact work unit.
        let genesis_meta = indexer.get_block_metadata(&block1.header().hash()).unwrap();
        assert_eq!(genesis_meta.cumulative_work, CumulativeWork::ZERO);
        assert_eq!(genesis_meta.work_credit, CumulativeWork::ZERO);
        let second_meta = indexer.get_block_metadata(&block2.header().hash()).unwrap();
        // The legacy v1 codec leaves experimental-only work_credit as a
        // deterministic placeholder while preserving exact cumulative work.
        assert_eq!(second_meta.work_credit, CumulativeWork::ZERO);
        assert_eq!(second_meta.cumulative_work, CumulativeWork::from(1u64));
        let third_meta = indexer.get_block_metadata(&block3.header().hash()).unwrap();
        assert_eq!(third_meta.work_credit, CumulativeWork::ZERO);
        assert_eq!(third_meta.cumulative_work, CumulativeWork::from(2u64));
    }
}
