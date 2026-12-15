use std::{
    borrow::{Borrow, Cow},
    collections::{HashMap, HashSet},
    path::Path,
    usize,
};

use helm_core::{
    ledger::{BlockMetadata, BranchViewError, Cursor, Indexer, IndexerExt, Ledger, OutputEntry},
    *,
};
use redb::{
    Key, MultimapTable, MultimapTableDefinition, MultimapTableHandle, ReadOnlyDatabase,
    ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition, TableHandle,
    Value, backends::InMemoryBackend,
};
use serde::{Deserialize, Serialize};

use crate::FileStore;

const CANONICAL_TIP_KEY: &str = "canonical_tip";
const SCHEMA_VERSION_KEY: &str = "schema_version";
const NETWORK_ID_KEY: &str = "network_id";
const PROFILE_NAME_KEY: &str = "profile_name";
const LEGACY_TIP_KEY: &str = "main_chain_tip";
const LEGACY_PUBLIC_KEY_KEY: &str = "public_key";
const LEGACY_METADATA_TABLE_NAME: &str = "block_index";

/// Current experimental storage schema version.
pub const SCHEMA_VERSION: u32 = 2;

const RECOVERY_TABLE: TableDefinition<&str, Vec<u8>> = TableDefinition::new("recovery_table");
const METADATA_TABLE_V2: TableDefinition<Hash, BlockMetadataValueV2> =
    TableDefinition::new("block_index_v2");
const UTXO_TABLE_V2: TableDefinition<OutputKey, OutputValue> = TableDefinition::new("utxo_set_v2");
const ADDRESS_TABLE_V2: MultimapTableDefinition<Hash, OutputKey> =
    MultimapTableDefinition::new("address_table_v2");
const CANONICAL_TX_TABLE_V2: TableDefinition<Hash, Hash> =
    TableDefinition::new("canonical_tx_table_v2");
const TRANSACTION_BLOCKS_TABLE_V2: MultimapTableDefinition<Hash, Hash> =
    MultimapTableDefinition::new("transaction_blocks_v2");
const BLOCK_UNDO_TABLE_V2: TableDefinition<Hash, Vec<u8>> = TableDefinition::new("block_undo_v2");

#[derive(Clone, Debug, Serialize, Deserialize)]
struct UndoSpent {
    output_id: OutputId,
    output: Output,
    creator_block: Hash,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BlockUndo {
    spent: Vec<UndoSpent>,
    created: Vec<(OutputId, Output)>,
    transactions: Vec<Hash>,
}

/// Errors opening or checking profile-isolated storage.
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

impl std::fmt::Debug for StorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[derive(Debug)]
struct BlockMetadataValueV2;
#[derive(Debug)]
struct OutputValue;
#[derive(Debug)]
struct OutputKey;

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
    profile: helm_core::NetworkProfile,
    /// Fallback body cache for in-memory indexers without a `FileStore`.
    blocks: HashMap<Hash, Block>,
}

enum IdentityState {
    Existing(Option<Hash>),
    Fresh,
}

impl RedbIndexer {
    /// Creates an in-memory or supplied-database indexer bound to `profile`,
    /// creating or verifying its revised profile identity.
    pub fn with_profile(
        db: redb::Database,
        profile: helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        profile
            .verify_profile()
            .map_err(|err| StorageError::InvalidProfile(err.to_string()))?;
        let tip = match Self::inspect_identity(&db, &profile)? {
            IdentityState::Existing(tip) => tip,
            IdentityState::Fresh => Self::write_fresh_identity(&db, &profile)?,
        };
        Ok(RedbIndexer {
            db,
            tip,
            scanner: |_| false,
            fs: (),
            profile,
            blocks: HashMap::new(),
        })
    }

    /// Opens revised storage for `profile`, creating a fresh identity or
    /// verifying that the existing identity matches. Existing storage is
    /// inspected read-only first so mismatches leave the file untouched.
    pub fn open_experimental(
        path: impl AsRef<Path>,
        profile: &helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        profile
            .verify_profile()
            .map_err(|err| StorageError::InvalidProfile(err.to_string()))?;
        let path = path.as_ref();
        if path.exists() {
            match ReadOnlyDatabase::open(path) {
                Ok(read_only) => match Self::inspect_identity(&read_only, profile)? {
                    IdentityState::Existing(_) => {
                        drop(read_only);
                        let db = redb::Database::builder()
                            .open(path)
                            .map_err(|err| StorageError::Database(err.to_string()))?;
                        Self::with_profile(db, profile.clone())
                    }
                    IdentityState::Fresh => {
                        drop(read_only);
                        let db = redb::Database::builder()
                            .create(path)
                            .map_err(|err| StorageError::Database(err.to_string()))?;
                        Self::with_profile(db, profile.clone())
                    }
                },
                Err(_) => {
                    // An unclean database may need repair before it can be
                    // inspected; open it writable and validate its identity.
                    let db = redb::Database::builder()
                        .create(path)
                        .map_err(|err| StorageError::Database(err.to_string()))?;
                    Self::with_profile(db, profile.clone())
                }
            }
        } else {
            let db = redb::Database::builder()
                .create(path)
                .map_err(|err| StorageError::Database(err.to_string()))?;
            Self::with_profile(db, profile.clone())
        }
    }

    /// Creates an in-memory revised indexer bound to `profile`.
    pub fn in_memory_experimental(
        profile: &helm_core::NetworkProfile,
    ) -> Result<Self, StorageError> {
        let db = redb::Database::builder()
            .create_with_backend(InMemoryBackend::new())
            .map_err(|err| StorageError::Database(err.to_string()))?;
        Self::with_profile(db, profile.clone())
    }

    fn inspect_identity<D>(
        db: &D,
        profile: &helm_core::NetworkProfile,
    ) -> Result<IdentityState, StorageError>
    where
        D: ReadableDatabase + ?Sized,
    {
        const FRESH_PATH_GUIDANCE: &str =
            "use fresh storage paths for this revised network; existing data was left unchanged";
        let expected_schema = SCHEMA_VERSION.to_string().into_bytes();
        let read_tx = db
            .begin_read()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        let table_names: Vec<String> = read_tx
            .list_tables()
            .map_err(|err| StorageError::Database(err.to_string()))?
            .map(|handle| handle.name().to_string())
            .collect();
        let multimap_names: Vec<String> = read_tx
            .list_multimap_tables()
            .map_err(|err| StorageError::Database(err.to_string()))?
            .map(|handle| handle.name().to_string())
            .collect();
        let recovery_table = if table_names.iter().any(|name| name == "recovery_table") {
            Some(
                read_tx
                    .open_table(RECOVERY_TABLE)
                    .map_err(|err| StorageError::Database(err.to_string()))?,
            )
        } else {
            None
        };
        let schema = match recovery_table.as_ref() {
            Some(table) => table
                .get(SCHEMA_VERSION_KEY)
                .map_err(|err| StorageError::Database(err.to_string()))?
                .map(|value| value.value().to_vec()),
            None => None,
        };

        match schema {
            Some(bytes) if bytes == expected_schema => {
                const REVISED_TABLES: [&str; 5] = [
                    "recovery_table",
                    "block_index_v2",
                    "utxo_set_v2",
                    "canonical_tx_table_v2",
                    "block_undo_v2",
                ];
                const REVISED_MULTIMAPS: [&str; 2] = ["address_table_v2", "transaction_blocks_v2"];
                if table_names
                    .iter()
                    .any(|name| !REVISED_TABLES.contains(&name.as_str()))
                    || multimap_names
                        .iter()
                        .any(|name| !REVISED_MULTIMAPS.contains(&name.as_str()))
                {
                    return Err(StorageError::ProfileMismatch(format!(
                        "storage schema tables do not match the revised layout; {FRESH_PATH_GUIDANCE}"
                    )));
                }
                if table_names.iter().any(|name| name == "block_index_v2")
                    && (REVISED_TABLES
                        .iter()
                        .any(|name| !table_names.iter().any(|table| table == name))
                        || REVISED_MULTIMAPS
                            .iter()
                            .any(|name| !multimap_names.iter().any(|table| table == name)))
                {
                    return Err(StorageError::ProfileMismatch(format!(
                        "storage is missing revised canonical tables; {FRESH_PATH_GUIDANCE}"
                    )));
                }
                let table = recovery_table.expect("recovery table exists");
                let network_id = table
                    .get(NETWORK_ID_KEY)
                    .map_err(|err| StorageError::Database(err.to_string()))?
                    .map(|value| value.value());
                let profile_name = table
                    .get(PROFILE_NAME_KEY)
                    .map_err(|err| StorageError::Database(err.to_string()))?
                    .map(|value| value.value());
                if network_id.as_deref() != Some(profile.network_id.as_slice())
                    || profile_name.as_deref() != Some(profile.name.as_bytes())
                {
                    return Err(StorageError::ProfileMismatch(format!(
                        "stored network identity does not match profile '{}'; {FRESH_PATH_GUIDANCE}",
                        profile.name
                    )));
                }
                Ok(IdentityState::Existing(
                    table
                        .get(CANONICAL_TIP_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .map(|tip| tip.value().try_into().ok())
                        .flatten(),
                ))
            }
            Some(_) => Err(StorageError::ProfileMismatch(format!(
                "unsupported storage schema version; {FRESH_PATH_GUIDANCE}"
            ))),
            None => {
                let recovery_non_empty = match recovery_table.as_ref() {
                    Some(table) => !table
                        .is_empty()
                        .map_err(|err| StorageError::Database(err.to_string()))?,
                    None => false,
                };
                let legacy_marker = if let Some(table) = recovery_table.as_ref() {
                    let has_legacy_tip = table
                        .get(LEGACY_TIP_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .is_some();
                    let has_legacy_key = table
                        .get(LEGACY_PUBLIC_KEY_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .is_some();
                    has_legacy_tip || has_legacy_key
                } else {
                    false
                };
                let legacy_table = table_names
                    .iter()
                    .any(|name| name == LEGACY_METADATA_TABLE_NAME);
                if legacy_marker || legacy_table {
                    return Err(StorageError::ProfileMismatch(format!(
                        "legacy v1 storage cannot be opened by the revised runtime; {FRESH_PATH_GUIDANCE}"
                    )));
                }
                if recovery_non_empty
                    || table_names.iter().any(|name| name != "recovery_table")
                    || !multimap_names.is_empty()
                {
                    return Err(StorageError::ProfileMismatch(format!(
                        "storage is missing a revised profile identity; {FRESH_PATH_GUIDANCE}"
                    )));
                }
                Ok(IdentityState::Fresh)
            }
        }
    }

    fn write_fresh_identity(
        db: &redb::Database,
        profile: &helm_core::NetworkProfile,
    ) -> Result<Option<Hash>, StorageError> {
        let expected_schema = SCHEMA_VERSION.to_string().into_bytes();
        let write_tx = db
            .begin_write()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        {
            let mut recovery_table = write_tx
                .open_table(RECOVERY_TABLE)
                .map_err(|err| StorageError::Database(err.to_string()))?;
            recovery_table
                .insert(SCHEMA_VERSION_KEY, expected_schema)
                .map_err(|err| StorageError::Database(err.to_string()))?;
            recovery_table
                .insert(NETWORK_ID_KEY, profile.network_id.to_vec())
                .map_err(|err| StorageError::Database(err.to_string()))?;
            recovery_table
                .insert(PROFILE_NAME_KEY, profile.name.as_bytes().to_vec())
                .map_err(|err| StorageError::Database(err.to_string()))?;
        }
        write_tx
            .commit()
            .map_err(|err| StorageError::Database(err.to_string()))?;
        Ok(None)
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
            blocks: self.blocks,
        }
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
            blocks: self.blocks,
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
}

impl<S, Fs> RedbIndexer<S, Fs>
where
    S: Fn(&Output) -> bool,
    Fs: TryAsRef<FileStore>,
{
    fn append_block_body(&mut self, block: &Block) -> Result<Option<Cursor>, BlockError> {
        if let Some(fs) = self.fs.try_as_ref() {
            let (pos, len) = fs.append(block).map_err(BlockError::other)?;
            fs.commit().map_err(BlockError::other)?;
            Ok(Some(Cursor {
                pos: pos as usize,
                len,
            }))
        } else {
            self.blocks.insert(block.header().hash(), block.clone());
            Ok(None)
        }
    }

    fn read_block_body(&self, meta: &BlockMetadata) -> Result<Option<Block>, BlockError> {
        if let (Some(cursor), Some(fs)) = (meta.cursor, self.fs.try_as_ref()) {
            return fs
                .get::<Block>(cursor.pos as u64, cursor.len)
                .map(Some)
                .map_err(BlockError::other);
        }
        Ok(self.blocks.get(&meta.hash).cloned())
    }

    fn read_all_metadata(&self) -> Result<HashMap<Hash, BlockMetadata>, BlockError> {
        let read_tx = self.db.begin_read().map_err(BlockError::other)?;
        let table = match read_tx.open_table(METADATA_TABLE_V2) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(HashMap::new()),
            Err(err) => return Err(BlockError::other(err)),
        };
        let mut out = HashMap::new();
        for entry in table.iter().map_err(BlockError::other)? {
            let (key, value) = entry.map_err(BlockError::other)?;
            out.insert(key.value(), value.value());
        }
        Ok(out)
    }

    fn recovery_tip(&self) -> Option<Hash> {
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(RECOVERY_TABLE).ok()?;
        table
            .get(CANONICAL_TIP_KEY)
            .ok()
            .flatten()
            .and_then(|value| value.value().try_into().ok())
    }

    /// Apply one Block to the canonical tables and write its undo record.
    fn apply_canonical_block(
        &self,
        block: &Block,
        block_hash: Hash,
        utxo_set: &mut Table<OutputKey, OutputValue>,
        address_table: &mut MultimapTable<Hash, OutputKey>,
        canonical_tx: &mut Table<Hash, Hash>,
        undo_table: &mut Table<Hash, Vec<u8>>,
    ) -> Result<(), BlockError> {
        let mut undo = BlockUndo {
            spent: Vec::new(),
            created: Vec::new(),
            transactions: block.transactions.iter().map(Transaction::hash).collect(),
        };
        for input in block.transactions.iter().flat_map(|tx| tx.inputs.iter()) {
            let output_id = input.output_id();
            let spent = utxo_set
                .remove(output_id)
                .map_err(BlockError::other)?
                .ok_or(TransactionError::InvalidOutput(output_id))?;
            let output = spent.value();
            let creator_block = canonical_tx
                .get(output_id.tx_hash)
                .ok()
                .flatten()
                .map(|guard| guard.value())
                .unwrap_or([0; 32]);
            if (self.scanner)(&output) {
                address_table
                    .remove(output.address(), output_id)
                    .map_err(BlockError::other)?;
            }
            undo.spent.push(UndoSpent {
                output_id,
                output,
                creator_block,
            });
        }
        for transaction in &block.transactions {
            let tx_hash = transaction.hash();
            canonical_tx
                .insert(tx_hash, block_hash)
                .map_err(BlockError::other)?;
            for (index, output) in transaction.outputs.iter().enumerate() {
                let output_id = OutputId::new(tx_hash, index as u8);
                if (self.scanner)(output) {
                    address_table
                        .insert(output.address(), output_id)
                        .map_err(BlockError::other)?;
                }
                utxo_set
                    .insert(output_id, output)
                    .map_err(BlockError::other)?;
                undo.created.push((output_id, *output));
            }
        }
        let bytes = postcard::to_allocvec(&undo).map_err(BlockError::other)?;
        undo_table
            .insert(block_hash, bytes)
            .map_err(BlockError::other)?;
        Ok(())
    }

    /// Undo one canonical Block, restoring the parent canonical view.
    fn unwind_canonical_block(
        &self,
        block_hash: Hash,
        utxo_set: &mut Table<OutputKey, OutputValue>,
        address_table: &mut MultimapTable<Hash, OutputKey>,
        canonical_tx: &mut Table<Hash, Hash>,
        undo_table: &mut Table<Hash, Vec<u8>>,
    ) -> Result<(), BlockError> {
        let bytes = undo_table
            .remove(block_hash)
            .map_err(BlockError::other)?
            .ok_or(BlockError::MissingParentHistory)?;
        let undo: BlockUndo = postcard::from_bytes(&bytes.value()).map_err(BlockError::other)?;
        for (output_id, output) in undo.created.iter().rev() {
            utxo_set.remove(output_id).map_err(BlockError::other)?;
            if (self.scanner)(output) {
                address_table
                    .remove(output.address(), *output_id)
                    .map_err(BlockError::other)?;
            }
        }
        for tx_hash in &undo.transactions {
            let current = canonical_tx
                .get(tx_hash)
                .ok()
                .flatten()
                .map(|guard| guard.value());
            if current == Some(block_hash) {
                canonical_tx.remove(tx_hash).map_err(BlockError::other)?;
            }
        }
        for spent in undo.spent.into_iter().rev() {
            utxo_set
                .insert(spent.output_id, spent.output)
                .map_err(BlockError::other)?;
            if (self.scanner)(&spent.output) {
                address_table
                    .insert(spent.output.address(), spent.output_id)
                    .map_err(BlockError::other)?;
            }
            canonical_tx
                .insert(spent.output_id.tx_hash, spent.creator_block)
                .map_err(BlockError::other)?;
        }
        Ok(())
    }

    fn map_branch_error(err: BranchViewError) -> BlockError {
        match err {
            BranchViewError::MissingGenesis | BranchViewError::MissingHistory => {
                BlockError::MissingParentHistory
            }
            BranchViewError::GenesisMismatch => BlockError::GenesisMismatch,
            BranchViewError::InvalidBlock(err) => err,
        }
    }

    /// Re-build canonical tables, the undo journal, and the canonical
    /// transaction index from stored retained Blocks.
    pub fn reconcile(&mut self) -> Result<(), BlockError> {
        let metadata = self.read_all_metadata()?;
        if metadata.is_empty() {
            let write_tx = self.db.begin_write().map_err(BlockError::other)?;
            let _ = write_tx
                .delete_table(UTXO_TABLE_V2)
                .map_err(BlockError::other)?;
            let _ = write_tx
                .delete_multimap_table(ADDRESS_TABLE_V2)
                .map_err(BlockError::other)?;
            let _ = write_tx
                .delete_table(CANONICAL_TX_TABLE_V2)
                .map_err(BlockError::other)?;
            let _ = write_tx
                .delete_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
                .map_err(BlockError::other)?;
            let _ = write_tx
                .delete_table(BLOCK_UNDO_TABLE_V2)
                .map_err(BlockError::other)?;
            {
                let mut recovery = write_tx
                    .open_table(RECOVERY_TABLE)
                    .map_err(BlockError::other)?;
                recovery
                    .remove(CANONICAL_TIP_KEY)
                    .map_err(BlockError::other)?;
            }
            write_tx.commit().map_err(BlockError::other)?;
            self.tip = None;
            self.blocks.clear();
            return Ok(());
        }

        let mut all_blocks = HashMap::new();
        for (hash, meta) in &metadata {
            let block = self
                .read_block_body(meta)?
                .ok_or(BlockError::MissingParentHistory)?;
            all_blocks.insert(*hash, block);
        }

        // Revalidate every retained branch and rebuild all metadata from the
        // stored Blocks before choosing the winning branch. This ensures stale
        // or corrupted losing-branch metadata cannot select a wrong winner.
        let mut hashes: Vec<Hash> = metadata.keys().copied().collect();
        hashes.sort_by(|a, b| {
            metadata[b]
                .height
                .cmp(&metadata[a].height)
                .then_with(|| a.cmp(b))
        });
        let mut recomputed: HashMap<Hash, BlockMetadata> = HashMap::new();
        for hash in hashes {
            if recomputed.contains_key(&hash) {
                continue;
            }
            let view = helm_core::ReplayView::from_ledger(self, &self.profile, &hash)
                .map_err(Self::map_branch_error)?;
            let mut cursor = hash;
            let mut seen = HashSet::new();
            loop {
                if !seen.insert(cursor) {
                    return Err(BlockError::InvalidBlockHash(cursor));
                }
                let validated = view
                    .get_block_metadata(&cursor)
                    .ok_or(BlockError::MissingParentHistory)?
                    .into_owned();
                let prev = validated.prev_block_hash;
                recomputed.insert(cursor, validated);
                if prev == [0; 32] {
                    break;
                }
                cursor = prev;
            }
        }
        let metadata: HashMap<Hash, BlockMetadata> = recomputed
            .into_iter()
            .map(|(hash, mut meta)| {
                meta.cursor = metadata.get(&hash).and_then(|stored| stored.cursor);
                (hash, meta)
            })
            .collect();

        let stored_tip = self
            .recovery_tip()
            .filter(|hash| metadata.contains_key(hash));
        let mut best_hash = None;
        let mut best_work: Option<CumulativeWork> = None;
        for (hash, meta) in &metadata {
            let better = match &best_work {
                None => true,
                Some(work) => {
                    if meta.cumulative_work == *work {
                        if Some(*hash) == stored_tip {
                            true
                        } else if best_hash == stored_tip {
                            false
                        } else {
                            hash < best_hash.as_ref().expect("best hash exists")
                        }
                    } else {
                        meta.cumulative_work > *work
                    }
                }
            };
            if better {
                best_hash = Some(*hash);
                best_work = Some(meta.cumulative_work.clone());
            }
        }
        let winning_hash = best_hash.ok_or(BlockError::MissingParentHistory)?;

        let mut chain = Vec::new();
        let mut cursor = winning_hash;
        loop {
            chain.push(cursor);
            let meta = metadata
                .get(&cursor)
                .ok_or(BlockError::MissingParentHistory)?;
            if meta.prev_block_hash == [0; 32] {
                break;
            }
            cursor = meta.prev_block_hash;
        }
        chain.reverse();
        let first = *chain.first().ok_or(BlockError::MissingParentHistory)?;
        if first != self.profile.genesis_hash {
            return Err(BlockError::GenesisMismatch);
        }

        let canonical_blocks: Vec<(Hash, Block)> = chain
            .iter()
            .map(|hash| {
                all_blocks
                    .get(hash)
                    .cloned()
                    .map(|block| (*hash, block))
                    .ok_or(BlockError::MissingParentHistory)
            })
            .collect::<Result<_, _>>()?;

        let write_tx = self.db.begin_write().map_err(BlockError::other)?;
        let _ = write_tx
            .delete_table(UTXO_TABLE_V2)
            .map_err(BlockError::other)?;
        let _ = write_tx
            .delete_multimap_table(ADDRESS_TABLE_V2)
            .map_err(BlockError::other)?;
        let _ = write_tx
            .delete_table(CANONICAL_TX_TABLE_V2)
            .map_err(BlockError::other)?;
        let _ = write_tx
            .delete_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
            .map_err(BlockError::other)?;
        let _ = write_tx
            .delete_table(BLOCK_UNDO_TABLE_V2)
            .map_err(BlockError::other)?;
        {
            let mut metadata_table = write_tx
                .open_table(METADATA_TABLE_V2)
                .map_err(BlockError::other)?;
            for (hash, meta) in &metadata {
                metadata_table
                    .insert(*hash, meta.clone())
                    .map_err(BlockError::other)?;
            }
            let mut tx_blocks = write_tx
                .open_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
                .map_err(BlockError::other)?;
            for (hash, block) in &all_blocks {
                for transaction in &block.transactions {
                    tx_blocks
                        .insert(transaction.hash(), *hash)
                        .map_err(BlockError::other)?;
                }
            }
            let mut utxo_set = write_tx
                .open_table(UTXO_TABLE_V2)
                .map_err(BlockError::other)?;
            let mut address_table = write_tx
                .open_multimap_table(ADDRESS_TABLE_V2)
                .map_err(BlockError::other)?;
            let mut canonical_tx = write_tx
                .open_table(CANONICAL_TX_TABLE_V2)
                .map_err(BlockError::other)?;
            let mut undo_table = write_tx
                .open_table(BLOCK_UNDO_TABLE_V2)
                .map_err(BlockError::other)?;
            for (hash, block) in &canonical_blocks {
                self.apply_canonical_block(
                    block,
                    *hash,
                    &mut utxo_set,
                    &mut address_table,
                    &mut canonical_tx,
                    &mut undo_table,
                )?;
            }
            let mut recovery = write_tx
                .open_table(RECOVERY_TABLE)
                .map_err(BlockError::other)?;
            recovery
                .insert(CANONICAL_TIP_KEY, winning_hash.to_vec())
                .map_err(BlockError::other)?;
        }
        write_tx.commit().map_err(BlockError::other)?;
        self.tip = Some(winning_hash);
        Ok(())
    }
}

impl<S, Fs> RedbIndexer<S, Fs>
where
    S: Fn(&Output) -> bool,
    Fs: TryAsRef<FileStore>,
{
    fn add_block_experimental(&mut self, block: &Block) -> Result<(), BlockError> {
        if block.version != Version::ONE {
            return Err(BlockError::UnsupportedBlockVersion(block.version.inner()));
        }
        block.check_size()?;
        let profile = self.profile.clone();
        let block_hash = block.header().hash();

        if block.prev_block_hash == [0; 32] {
            let validated =
                helm_core::validation::verify_candidate_block(block, &profile, self, true)?;
            if !self.read_all_metadata()?.is_empty() {
                return Err(BlockError::SecondGenesis);
            }
            let cursor = self.append_block_body(block)?;
            let mut metadata = validated.metadata;
            metadata.cursor = cursor;
            let write_tx = self.db.begin_write().map_err(BlockError::other)?;
            {
                let mut metadata_table = write_tx
                    .open_table(METADATA_TABLE_V2)
                    .map_err(BlockError::other)?;
                metadata_table
                    .insert(block_hash, metadata)
                    .map_err(BlockError::other)?;
                let mut tx_blocks = write_tx
                    .open_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
                    .map_err(BlockError::other)?;
                for transaction in &block.transactions {
                    tx_blocks
                        .insert(transaction.hash(), block_hash)
                        .map_err(BlockError::other)?;
                }
                let mut utxo_set = write_tx
                    .open_table(UTXO_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut address_table = write_tx
                    .open_multimap_table(ADDRESS_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut canonical_tx = write_tx
                    .open_table(CANONICAL_TX_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut undo_table = write_tx
                    .open_table(BLOCK_UNDO_TABLE_V2)
                    .map_err(BlockError::other)?;
                self.apply_canonical_block(
                    block,
                    block_hash,
                    &mut utxo_set,
                    &mut address_table,
                    &mut canonical_tx,
                    &mut undo_table,
                )?;
                let mut recovery = write_tx
                    .open_table(RECOVERY_TABLE)
                    .map_err(BlockError::other)?;
                recovery
                    .insert(CANONICAL_TIP_KEY, block_hash.to_vec())
                    .map_err(BlockError::other)?;
            }
            write_tx.commit().map_err(BlockError::other)?;
            self.tip = Some(block_hash);
            return Ok(());
        }

        if self.get_block_metadata(&block_hash).is_some() {
            return Ok(());
        }
        let parent_hash = block.prev_block_hash;
        if self.get_block_metadata(&parent_hash).is_none() {
            return Err(BlockError::InvalidBlockHash(parent_hash));
        }
        let view = helm_core::ReplayView::from_ledger(self, &profile, &parent_hash)
            .map_err(Self::map_branch_error)?;
        let validated =
            helm_core::validation::verify_candidate_block(block, &profile, &view, false)?;
        let old_tip = self
            .get_tip()
            .ok_or(BlockError::InvalidBlockHash(parent_hash))?;
        let old_tip_meta = self
            .get_block_metadata(&old_tip)
            .ok_or(BlockError::MissingParentHistory)?;
        let should_adopt = validated.metadata.cumulative_work > old_tip_meta.cumulative_work;

        let mut old_set = HashSet::new();
        let mut cursor = old_tip;
        loop {
            old_set.insert(cursor);
            let meta = self
                .get_block_metadata(&cursor)
                .ok_or(BlockError::MissingParentHistory)?;
            if meta.prev_block_hash == [0; 32] {
                break;
            }
            cursor = meta.prev_block_hash;
        }

        let mut unwind_hashes = Vec::new();
        let mut branch_blocks: Vec<(Hash, Block, BlockMetadata)> = Vec::new();
        if should_adopt {
            let mut ancestors = Vec::new();
            let mut cursor = parent_hash;
            while !old_set.contains(&cursor) && cursor != [0u8; 32] {
                ancestors.push(cursor);
                let meta = self
                    .get_block_metadata(&cursor)
                    .ok_or(BlockError::MissingParentHistory)?;
                cursor = meta.prev_block_hash;
            }
            let common_ancestor = cursor;
            let mut cursor = old_tip;
            while cursor != common_ancestor {
                unwind_hashes.push(cursor);
                let meta = self
                    .get_block_metadata(&cursor)
                    .ok_or(BlockError::MissingParentHistory)?;
                cursor = meta.prev_block_hash;
            }
            ancestors.reverse();
            for hash in ancestors {
                let meta = self
                    .get_block_metadata(&hash)
                    .ok_or(BlockError::MissingParentHistory)?
                    .into_owned();
                let block = self
                    .read_block_body(&meta)?
                    .ok_or(BlockError::MissingParentHistory)?;
                branch_blocks.push((hash, block, meta));
            }
        }

        let cursor = self.append_block_body(block)?;
        let mut new_metadata = validated.metadata;
        new_metadata.cursor = cursor;
        let write_tx = self.db.begin_write().map_err(BlockError::other)?;
        {
            let mut metadata_table = write_tx
                .open_table(METADATA_TABLE_V2)
                .map_err(BlockError::other)?;
            metadata_table
                .insert(block_hash, new_metadata.clone())
                .map_err(BlockError::other)?;
            let mut tx_blocks = write_tx
                .open_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
                .map_err(BlockError::other)?;
            for transaction in &block.transactions {
                tx_blocks
                    .insert(transaction.hash(), block_hash)
                    .map_err(BlockError::other)?;
            }
            if should_adopt {
                let mut utxo_set = write_tx
                    .open_table(UTXO_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut address_table = write_tx
                    .open_multimap_table(ADDRESS_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut canonical_tx = write_tx
                    .open_table(CANONICAL_TX_TABLE_V2)
                    .map_err(BlockError::other)?;
                let mut undo_table = write_tx
                    .open_table(BLOCK_UNDO_TABLE_V2)
                    .map_err(BlockError::other)?;
                for hash in unwind_hashes {
                    self.unwind_canonical_block(
                        hash,
                        &mut utxo_set,
                        &mut address_table,
                        &mut canonical_tx,
                        &mut undo_table,
                    )?;
                }
                for (hash, branch_block, _) in &branch_blocks {
                    self.apply_canonical_block(
                        branch_block,
                        *hash,
                        &mut utxo_set,
                        &mut address_table,
                        &mut canonical_tx,
                        &mut undo_table,
                    )?;
                }
                self.apply_canonical_block(
                    block,
                    block_hash,
                    &mut utxo_set,
                    &mut address_table,
                    &mut canonical_tx,
                    &mut undo_table,
                )?;
                let mut recovery = write_tx
                    .open_table(RECOVERY_TABLE)
                    .map_err(BlockError::other)?;
                recovery
                    .insert(CANONICAL_TIP_KEY, block_hash.to_vec())
                    .map_err(BlockError::other)?;
            }
        }
        write_tx.commit().map_err(BlockError::other)?;
        if should_adopt {
            self.tip = Some(block_hash);
        }
        Ok(())
    }
}

impl<F, T> helm_core::ledger::Indexer for RedbIndexer<F, T>
where
    T: TryAsRef<FileStore>,
    F: Fn(&Output) -> bool,
{
    fn add_block(&mut self, block: &helm_core::Block) -> Result<(), BlockError> {
        self.add_block_experimental(block)
    }
    fn get_block_metadata(&'_ self, hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(METADATA_TABLE_V2).ok()?;
        self.get(&table, hash, Cow::Owned)
    }
    fn get_tip(&'_ self) -> Option<Hash> {
        self.tip
    }
    fn get_output(&self, output_id: &OutputId) -> Option<Output> {
        let read_tx = self.db.begin_read().ok()?;
        let table = read_tx.open_table(UTXO_TABLE_V2).ok()?;
        self.get(&table, output_id, |output| output)
    }
    fn query_outputs(&self, query: &helm_core::ledger::Query) -> Vec<OutputEntry> {
        let Ok(read_tx) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(address_table) = read_tx.open_multimap_table(ADDRESS_TABLE_V2) else {
            return Vec::new();
        };
        let Ok(utxo_table) = read_tx.open_table(UTXO_TABLE_V2) else {
            return Vec::new();
        };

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
        let table = read_tx.open_table(CANONICAL_TX_TABLE_V2).ok()?;
        if let Some(hash) = self.get(&table, output_id.tx_hash, |hash| hash) {
            return Some(hash);
        }
        self.get_block_from_transaction(&output_id.tx_hash)
    }
    fn get_block_from_transaction(&self, tx_hash: &TransactionHash) -> Option<Hash> {
        let read_tx = self.db.begin_read().ok()?;
        {
            let canonical = read_tx.open_table(CANONICAL_TX_TABLE_V2).ok()?;
            if let Some(hash) = self.get(&canonical, tx_hash, |hash| hash) {
                return Some(hash);
            }
        }
        let tx_blocks = read_tx
            .open_multimap_table(TRANSACTION_BLOCKS_TABLE_V2)
            .ok()?;
        let candidates: Vec<Hash> = tx_blocks
            .get(tx_hash)
            .ok()?
            .filter_map(|value| value.ok().map(|guard| guard.value()))
            .collect();
        let metadata = read_tx.open_table(METADATA_TABLE_V2).ok()?;
        candidates
            .into_iter()
            .filter_map(|hash| {
                metadata
                    .get(hash)
                    .ok()
                    .flatten()
                    .map(|guard| (hash, guard.value().cumulative_work))
            })
            .max_by(|(hash_a, work_a), (hash_b, work_b)| {
                work_a.cmp(work_b).then_with(|| hash_b.cmp(hash_a))
            })
            .map(|(hash, _)| hash)
    }
    fn get_block_hashes_from_transaction(&self, tx_hash: &TransactionHash) -> Vec<Hash> {
        let Ok(read_tx) = self.db.begin_read() else {
            return Vec::new();
        };
        let Ok(tx_blocks) = read_tx.open_multimap_table(TRANSACTION_BLOCKS_TABLE_V2) else {
            return Vec::new();
        };
        let mut hashes: Vec<Hash> = tx_blocks
            .get(tx_hash)
            .ok()
            .into_iter()
            .flat_map(|values| values)
            .filter_map(|value| value.ok().map(|guard| guard.value()))
            .collect();
        hashes.sort();
        hashes.dedup();
        hashes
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
        if let Some(metadata) = iter.next() {
            if let (Some(cursor), Some(fs)) = (metadata.cursor, self.fs.try_as_ref()) {
                return fs.get(cursor.pos as u64, cursor.len).ok().map(Cow::Owned);
            }
        }
        self.blocks.get(hash).map(Cow::Borrowed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileStore;
    use helm_core::CumulativeWork;
    use helm_core::ledger::{Indexer, Query};
    use redb::{Database, ReadableDatabase, TableDefinition};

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

    fn cleanup(db_path: &std::path::Path, block_path: &std::path::Path) {
        let _ = std::fs::remove_file(db_path);
        let _ = std::fs::remove_file(block_path);
    }

    #[test]
    fn no_tip_on_fresh_revised_storage() {
        let profile = helm_core::NetworkProfile::pilot();
        let indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();
        assert_eq!(indexer.get_tip(), None);
    }

    #[test]
    fn unsupported_block_versions_rejected_before_state_mutation() {
        let profile = helm_core::NetworkProfile::pilot();
        let mut indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();
        for version in [Version::ZERO, Version::TWO, Version::THREE] {
            let mut genesis_shaped = profile.genesis_block();
            genesis_shaped.version = version;
            assert_eq!(
                indexer.add_block(&genesis_shaped),
                Err(BlockError::UnsupportedBlockVersion(version.inner()))
            );

            let descendant_shaped = Block::new(version, [9; 32]);
            assert_eq!(
                indexer.add_block(&descendant_shaped),
                Err(BlockError::UnsupportedBlockVersion(version.inner()))
            );
            assert_eq!(indexer.get_tip(), None);
            assert!(indexer.get_block_metadata(&profile.genesis_hash).is_none());
        }
    }

    #[test]
    fn fresh_storage_initializes_revised_identity_and_resumes() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = genesis.header().hash();
        let (db_path, block_path) = temp_paths("revised_pilot");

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

        // Fresh storage persisted the revised schema and profile identity.
        {
            let db = Database::builder().open(&db_path).unwrap();
            let read_tx = db.begin_read().unwrap();
            let recovery = read_tx.open_table(RECOVERY_TABLE).unwrap();
            assert_eq!(
                recovery
                    .get(SCHEMA_VERSION_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                SCHEMA_VERSION.to_string().into_bytes()
            );
            assert_eq!(
                recovery
                    .get(NETWORK_ID_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                profile.network_id.to_vec()
            );
            assert_eq!(
                recovery
                    .get(PROFILE_NAME_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                profile.name.as_bytes().to_vec()
            );
            assert!(
                recovery
                    .get(CANONICAL_TIP_KEY)
                    .unwrap()
                    .map(|value| value.value().to_vec())
                    == Some(genesis_hash.to_vec())
            );
        }

        // Matching restart resumes the revised storage.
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

        // Mismatched non-Genesis profile parameters are rejected without
        // modifying the stored identity, and fresh-path guidance is included.
        let alternate_json = helm_core::network::PILOT_PROFILE_JSON
            .replace("\"max_increase\": 2", "\"max_increase\": 1");
        let alternate = helm_core::NetworkProfile::from_json(&alternate_json).unwrap();
        assert_eq!(alternate.genesis_hash, profile.genesis_hash);
        assert_ne!(alternate.network_id, profile.network_id);
        let bytes_before = std::fs::read(&db_path).unwrap();
        let err = RedbIndexer::open_experimental(&db_path, &alternate)
            .err()
            .expect("non-Genesis parameter mismatch must be rejected");
        assert!(matches!(err, StorageError::ProfileMismatch(_)));
        assert!(err.to_string().contains("storage_profile_mismatch"));
        assert!(err.to_string().contains("fresh storage paths"));
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            bytes_before,
            "mismatched profile open must not modify existing storage"
        );
        {
            let db = Database::builder().open(&db_path).unwrap();
            let read_tx = db.begin_read().unwrap();
            let recovery = read_tx.open_table(RECOVERY_TABLE).unwrap();
            assert_eq!(
                recovery
                    .get(NETWORK_ID_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                profile.network_id.to_vec()
            );
            assert_eq!(
                recovery
                    .get(PROFILE_NAME_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                profile.name.as_bytes().to_vec()
            );
        }
        let reopened = RedbIndexer::open_experimental(&db_path, &profile).unwrap();
        assert_eq!(reopened.get_tip(), Some(genesis_hash));

        cleanup(&db_path, &block_path);
    }

    #[test]
    fn legacy_v1_storage_is_rejected_without_modification() {
        let profile = helm_core::NetworkProfile::pilot();
        let (db_path, _) = temp_paths("legacy_rejection");
        const OLD_RECOVERY: TableDefinition<&str, Vec<u8>> = TableDefinition::new("recovery_table");
        const OLD_METADATA: TableDefinition<&str, Vec<u8>> = TableDefinition::new("block_index");

        {
            let db = Database::builder().create(&db_path).unwrap();
            let write_tx = db.begin_write().unwrap();
            {
                let mut recovery = write_tx.open_table(OLD_RECOVERY).unwrap();
                recovery.insert(LEGACY_TIP_KEY, vec![9u8; 32]).unwrap();
                recovery
                    .insert(LEGACY_PUBLIC_KEY_KEY, vec![7u8; 32])
                    .unwrap();
                recovery
                    .insert("legacy_sentinel", b"keep".to_vec())
                    .unwrap();
                let mut metadata = write_tx.open_table(OLD_METADATA).unwrap();
                metadata.insert("oldblock", b"payload".to_vec()).unwrap();
            }
            write_tx.commit().unwrap();
        }

        let bytes_before = std::fs::read(&db_path).unwrap();
        let err = RedbIndexer::open_experimental(&db_path, &profile)
            .err()
            .expect("legacy v1 storage must be rejected");
        assert!(matches!(err, StorageError::ProfileMismatch(_)));
        let message = err.to_string();
        assert!(message.contains("storage_profile_mismatch"));
        assert!(message.contains("legacy v1"));
        assert!(message.contains("fresh storage paths"));
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            bytes_before,
            "legacy storage rejection must not modify existing storage"
        );

        // Existing data and the absence of a revised schema remain untouched.
        {
            let db = Database::builder().open(&db_path).unwrap();
            let read_tx = db.begin_read().unwrap();
            let recovery = read_tx.open_table(OLD_RECOVERY).unwrap();
            assert!(recovery.get(SCHEMA_VERSION_KEY).unwrap().is_none());
            assert!(recovery.get(NETWORK_ID_KEY).unwrap().is_none());
            assert_eq!(
                recovery
                    .get("legacy_sentinel")
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                b"keep".to_vec()
            );
            assert_eq!(
                recovery
                    .get(LEGACY_TIP_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                vec![9u8; 32]
            );
            let metadata = read_tx.open_table(OLD_METADATA).unwrap();
            assert_eq!(
                metadata.get("oldblock").unwrap().unwrap().value().to_vec(),
                b"payload".to_vec()
            );
        }
        cleanup(&db_path, std::path::Path::new("unused"));
    }

    #[test]
    fn mismatched_revised_schema_is_rejected_without_modification() {
        let profile = helm_core::NetworkProfile::pilot();
        let (db_path, _) = temp_paths("schema_mismatch");
        {
            let db = Database::builder().create(&db_path).unwrap();
            let write_tx = db.begin_write().unwrap();
            {
                let mut recovery = write_tx.open_table(RECOVERY_TABLE).unwrap();
                recovery.insert(SCHEMA_VERSION_KEY, b"99".to_vec()).unwrap();
                recovery
                    .insert(NETWORK_ID_KEY, profile.network_id.to_vec())
                    .unwrap();
                recovery
                    .insert("schema_sentinel", b"keep".to_vec())
                    .unwrap();
            }
            write_tx.commit().unwrap();
        }

        let bytes_before = std::fs::read(&db_path).unwrap();
        let err = RedbIndexer::open_experimental(&db_path, &profile)
            .err()
            .expect("unsupported revised schema must be rejected");
        assert!(matches!(err, StorageError::ProfileMismatch(_)));
        let message = err.to_string();
        assert!(message.contains("storage_profile_mismatch"));
        assert!(message.contains("unsupported storage schema version"));
        assert!(message.contains("fresh storage paths"));
        assert_eq!(
            std::fs::read(&db_path).unwrap(),
            bytes_before,
            "schema rejection must not modify existing storage"
        );

        {
            let db = Database::builder().open(&db_path).unwrap();
            let read_tx = db.begin_read().unwrap();
            let recovery = read_tx.open_table(RECOVERY_TABLE).unwrap();
            assert_eq!(
                recovery
                    .get(SCHEMA_VERSION_KEY)
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                b"99".to_vec()
            );
            assert_eq!(
                recovery
                    .get("schema_sentinel")
                    .unwrap()
                    .unwrap()
                    .value()
                    .to_vec(),
                b"keep".to_vec()
            );
        }
        cleanup(&db_path, std::path::Path::new("unused"));
    }

    #[test]
    fn genesis_output_queries_and_block_lookup_work() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = genesis.header().hash();
        let tx = &genesis.transactions[0];
        let tx_hash = tx.hash();
        let lead_id = OutputId::new(tx_hash, 0);
        let lead = tx.outputs[0];
        let address = *lead.address();

        let mut indexer = RedbIndexer::in_memory_experimental(&profile)
            .unwrap()
            .with_scanner(move |output| output.address() == &address);
        indexer.add_block(&genesis).unwrap();

        assert_eq!(indexer.get_output(&lead_id), Some(lead));
        assert_eq!(indexer.get_block_from_output(&lead_id), Some(genesis_hash));
        assert_eq!(
            indexer.get_block_from_transaction(&tx_hash),
            Some(genesis_hash)
        );

        let by_address = indexer.query_outputs(&Query::Addresses(vec![address]));
        assert_eq!(by_address.len(), 1);
        assert_eq!(by_address[0].id, lead_id);
        assert_eq!(by_address[0].output, lead);

        let by_tx = indexer.query_outputs(&Query::TransactionID(tx_hash));
        assert_eq!(by_tx.len(), 1);
        assert_eq!(by_tx[0].id, lead_id);
    }

    #[test]
    fn full_block_store_roundtrips_genesis() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = genesis.header().hash();
        let (db_path, block_path) = temp_paths("fs_roundtrip");

        let mut indexer = RedbIndexer::open_experimental(&db_path, &profile)
            .unwrap()
            .with_fs(FileStore::new(&block_path).unwrap());
        indexer.add_block(&genesis).unwrap();
        assert_eq!(indexer.get_block(&genesis_hash).as_deref(), Some(&genesis));

        cleanup(&db_path, &block_path);
    }

    #[test]
    fn defensive_utxo_apply_rejects_double_spend_within_block() {
        let profile = helm_core::NetworkProfile::pilot();
        let indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();

        let output = Output::new_v1(42, &[0u8; 32], &[0u8; 32]);
        let source_tx = Transaction::new(vec![], vec![output]);
        let output_id = OutputId::new(source_tx.hash(), 0);
        {
            let write_tx = indexer.db.begin_write().unwrap();
            {
                let mut utxo_set = write_tx.open_table(UTXO_TABLE_V2).unwrap();
                utxo_set.insert(output_id, output).unwrap();
            }
            write_tx.commit().unwrap();
        }

        let digest = sighash([&output_id; 2], [&output]);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(&[0u8; 32], digest)
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input.clone(), input], vec![output]);
        let mut block = Block::new(Version::ONE, [1u8; 32]);
        block.transactions.push(tx);

        let block_hash = block.header().hash();
        let indexer = indexer;
        let write_tx = indexer.db.begin_write().unwrap();
        {
            let mut utxo_set = write_tx.open_table(UTXO_TABLE_V2).unwrap();
            let mut address_table = write_tx.open_multimap_table(ADDRESS_TABLE_V2).unwrap();
            let mut canonical_tx = write_tx.open_table(CANONICAL_TX_TABLE_V2).unwrap();
            let mut undo_table = write_tx.open_table(BLOCK_UNDO_TABLE_V2).unwrap();
            let res = indexer.apply_canonical_block(
                &block,
                block_hash,
                &mut utxo_set,
                &mut address_table,
                &mut canonical_tx,
                &mut undo_table,
            );
            match res {
                Err(BlockError::TransactionError(TransactionError::InvalidOutput(id))) => {
                    assert_eq!(id, output_id);
                }
                other => panic!("expected defensive invalid output error, got: {other:?}"),
            }
        }
    }

    #[test]
    fn add_genesis_and_get_utxo() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let mut indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();
        indexer.add_block(&genesis).unwrap();

        let lead = &genesis.transactions[0].outputs[0];
        let lead_id = OutputId::new(genesis.transactions[0].hash(), 0);
        assert_eq!(indexer.get_output(&lead_id), Some(*lead));
    }

    fn mask_with_difficulty(difficulty: u8) -> Hash {
        let mut mask = [0u8; 32];
        if difficulty > 0 {
            mask[0] = (1u16.checked_shl(difficulty as u32).unwrap_or(0) - 1) as u8;
        }
        mask
    }

    fn signed_tx(output_id: OutputId, sk: &SecretKey, outputs: Vec<Output>) -> Transaction {
        let digest = sighash([&output_id], &outputs);
        let input = Input::builder()
            .with_output_id(output_id)
            .sign(sk, digest)
            .build()
            .unwrap();
        Transaction::new(vec![input], outputs)
    }

    #[allow(clippy::too_many_arguments)]
    fn mine_candidate(
        parent_hash: Hash,
        parent_mask: Hash,
        lead_id: OutputId,
        lead_sk: &SecretKey,
        next_supply: u64,
        next_mask: Hash,
        lead_pk: &PublicKey,
        payout_outputs: Vec<Output>,
        extra_txs: Vec<Transaction>,
    ) -> Block {
        let mut outputs = vec![Output::new_v0(next_supply, &next_mask, &[0; 32])];
        outputs.extend(payout_outputs);
        let digest = sighash([&lead_id], outputs.iter());
        let input = Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        let draft = Transaction::new(vec![input], outputs);
        let mut transactions = vec![draft];
        transactions.extend(extra_txs);
        let mut block = Block::new(Version::ONE, parent_hash);
        block.transactions = transactions;
        let mining_root = block.mining_root();
        let nonce = (0u64..2_000_000)
            .find_map(|attempt| {
                let mut nonce = [0u8; 32];
                nonce[..8].copy_from_slice(&attempt.to_be_bytes());
                let solution =
                    helm_core::miner::mining_solution(&parent_hash, lead_pk, &mining_root, &nonce);
                helm_core::matches_mask(&parent_mask, &solution).then_some(nonce)
            })
            .expect("test nonce found");
        block.transactions[0].outputs[0] = Output::new_v0(next_supply, &next_mask, &nonce);
        let digest = sighash([&lead_id], block.transactions[0].outputs.iter());
        block.transactions[0].inputs[0] = Input::builder()
            .with_output_id(lead_id)
            .sign(lead_sk, digest)
            .build()
            .unwrap();
        block
    }

    #[test]
    fn revision_branch_switch_updates_all_canonical_views_and_survives_restart() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = profile.genesis_hash;
        let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
        let miner_sk = [7; 32];
        let miner_pk = helm_core::keypair(&miner_sk).verifying_key().to_bytes();
        let (db_path, block_path) = temp_paths("branch_switch");
        let mut indexer = RedbIndexer::open_experimental(&db_path, &profile)
            .unwrap()
            .with_scanner(|_| true)
            .with_fs(FileStore::new(&block_path).unwrap());
        indexer.add_block(&genesis).unwrap();

        // Branch A: [difficulty 1 then 0] total work 16 + 2 + 1 = 19.
        let mask1 = mask_with_difficulty(1);
        let block1a = mine_candidate(
            genesis_hash,
            profile.initial_mask,
            genesis_lead,
            &miner_sk,
            999_000,
            mask1,
            &miner_pk,
            vec![Output::new_v1(1_000, &miner_pk, &[0; 32])],
            vec![],
        );
        indexer.add_block(&block1a).unwrap();
        let meta1a = indexer
            .get_block_metadata(&block1a.header().hash())
            .unwrap();
        let lead1a = meta1a.lead_output;
        let block2a = mine_candidate(
            meta1a.hash,
            mask1,
            lead1a,
            &miner_sk,
            998_000,
            [0; 32],
            &miner_pk,
            vec![Output::new_v1(1_000, &miner_pk, &[1; 32])],
            vec![],
        );
        indexer.add_block(&block2a).unwrap();
        let hash1a = block1a.header().hash();
        let hash2a = block2a.header().hash();
        assert_eq!(indexer.get_tip(), Some(hash2a));
        let addr_a1 = *block1a.transactions[0].outputs[1].address();
        let addr_a2 = *block2a.transactions[0].outputs[1].address();
        assert_eq!(
            indexer
                .query_outputs(&Query::Addresses(vec![addr_a1]))
                .len(),
            1
        );
        assert_eq!(
            indexer
                .query_outputs(&Query::Addresses(vec![addr_a2]))
                .len(),
            1
        );
        let _ = (addr_a1, addr_a2);

        // Branch B: [difficulty 2 then 0] total work 16 + 4 + 1 = 21.
        let mask2 = mask_with_difficulty(2);
        let block1b = mine_candidate(
            genesis_hash,
            profile.initial_mask,
            genesis_lead,
            &miner_sk,
            999_000,
            mask2,
            &miner_pk,
            vec![Output::new_v1(1_000, &miner_pk, &[2; 32])],
            vec![],
        );
        indexer.add_block(&block1b).unwrap();
        let hash1b = block1b.header().hash();
        assert_eq!(
            indexer.get_tip(),
            Some(hash2a),
            "shorter branch retained only"
        );
        assert!(indexer.get_block_metadata(&hash1b).is_some());
        let payout_b1 = OutputId::new(block1b.transactions[0].hash(), 1);
        assert!(
            indexer.get_output(&payout_b1).is_none(),
            "losing branch canonical UTXO untouched"
        );
        assert_eq!(
            indexer.get_block_from_transaction(&block1b.transactions[0].hash()),
            Some(hash1b)
        );

        let meta1b = indexer.get_block_metadata(&hash1b).unwrap();
        let block2b = mine_candidate(
            hash1b,
            mask2,
            meta1b.lead_output,
            &miner_sk,
            998_000,
            [0; 32],
            &miner_pk,
            vec![Output::new_v1(1_000, &miner_pk, &[3; 32])],
            vec![],
        );
        indexer.add_block(&block2b).unwrap();
        let hash2b = block2b.header().hash();
        assert_eq!(
            indexer.get_tip(),
            Some(hash2b),
            "strictly heavier branch adopted"
        );
        assert_eq!(indexer.get_block_metadata(&hash2b).unwrap().height, 2);

        // Canonical UTXO/address/tx views follow the winning branch; stale
        // outputs from the losing branch disappear.
        let payout_a1 = OutputId::new(block1a.transactions[0].hash(), 1);
        let payout_a2 = OutputId::new(block2a.transactions[0].hash(), 1);
        let payout_b2 = OutputId::new(block2b.transactions[0].hash(), 1);
        assert!(indexer.get_output(&payout_a1).is_none());
        assert!(indexer.get_output(&payout_a2).is_none());
        assert!(indexer.get_output(&payout_b1).is_some());
        assert!(indexer.get_output(&payout_b2).is_some());
        assert_eq!(
            indexer
                .query_outputs(&Query::Addresses(vec![addr_a1]))
                .len(),
            0
        );
        assert_eq!(
            indexer
                .query_outputs(&Query::Addresses(vec![addr_a2]))
                .len(),
            0
        );
        assert_eq!(
            indexer
                .query_outputs(&Query::Addresses(vec![
                    *block2b.transactions[0].outputs[1].address()
                ]))
                .len(),
            1
        );
        assert_eq!(
            indexer.get_block_from_transaction(&block2a.transactions[0].hash()),
            Some(hash2a)
        );
        assert_eq!(
            indexer.get_block_from_transaction(&block2b.transactions[0].hash()),
            Some(hash2b)
        );
        assert_eq!(
            indexer.get_block_hashes_from_transaction(&block1a.transactions[0].hash()),
            vec![hash1a]
        );

        drop(indexer);

        // Clean restart and reconciliation preserve the winning canonical view.
        let mut reopened = RedbIndexer::open_experimental(&db_path, &profile)
            .unwrap()
            .with_scanner(|_| true)
            .with_fs(FileStore::new(&block_path).unwrap());
        reopened.reconcile().unwrap();
        assert_eq!(reopened.get_tip(), Some(hash2b));
        assert!(reopened.get_output(&payout_b2).is_some());
        assert!(reopened.get_output(&payout_a2).is_none());
        assert_eq!(reopened.get_block(&hash2b).unwrap().header().hash(), hash2b);

        // Simulate an interrupted switch by pointing canonical_tip at the
        // losing branch and corrupting the stored work of the heavier branch;
        // reconcile recomputes metadata from stored Blocks and rebuilds the
        // strictly heavier branch.
        {
            let write_tx = reopened.db.begin_write().unwrap();
            {
                let mut recovery = write_tx.open_table(RECOVERY_TABLE).unwrap();
                recovery.insert(CANONICAL_TIP_KEY, hash2a.to_vec()).unwrap();
                let mut metadata_table = write_tx.open_table(METADATA_TABLE_V2).unwrap();
                let mut stale = {
                    let guard = metadata_table.get(hash2b).unwrap().unwrap();
                    guard.value().clone()
                };
                stale.cumulative_work = CumulativeWork::ZERO;
                metadata_table.insert(hash2b, stale).unwrap();
            }
            write_tx.commit().unwrap();
        }
        reopened.tip = Some(hash2a);
        reopened.reconcile().unwrap();
        assert_eq!(reopened.get_tip(), Some(hash2b));
        assert!(reopened.get_output(&payout_b2).is_some());
        assert!(reopened.get_output(&payout_a2).is_none());
        cleanup(&db_path, &block_path);
    }

    #[test]
    fn duplicate_transactions_across_branches_resolve_canonical_first() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_hash = profile.genesis_hash;
        let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
        let miner_sk = [8; 32];
        let miner_pk = helm_core::keypair(&miner_sk).verifying_key().to_bytes();
        let owner_sk = [9; 32];
        let owner_pk = helm_core::keypair(&owner_sk).verifying_key().to_bytes();
        let (db_path, block_path) = temp_paths("duplicate_tx_branches");
        let mut indexer = RedbIndexer::open_experimental(&db_path, &profile)
            .unwrap()
            .with_scanner(|_| true)
            .with_fs(FileStore::new(&block_path).unwrap());
        indexer.add_block(&genesis).unwrap();

        // Shared block 1 funds an ordinary output and announces difficulty 1.
        let mask1 = mask_with_difficulty(1);
        let shared = mine_candidate(
            genesis_hash,
            profile.initial_mask,
            genesis_lead,
            &miner_sk,
            999_000,
            mask1,
            &miner_pk,
            vec![Output::new_v1(1_000, &owner_pk, &[0; 32])],
            vec![],
        );
        indexer.add_block(&shared).unwrap();
        let shared_hash = shared.header().hash();
        let shared_meta = indexer.get_block_metadata(&shared_hash).unwrap();
        let shared_lead = shared_meta.lead_output;
        let funded_id = OutputId::new(shared.transactions[0].hash(), 1);
        let duplicate_tx = signed_tx(
            funded_id,
            &owner_sk,
            vec![Output::new_v1(900, &owner_pk, &[4; 32])],
        );
        let duplicate_hash = duplicate_tx.hash();

        // Branch A and B both include the same ordinary Transaction and solve
        // the difficulty-1 Mask, giving equal work.
        let branch_a = mine_candidate(
            shared_hash,
            mask1,
            shared_lead,
            &miner_sk,
            998_000,
            mask1,
            &miner_pk,
            vec![Output::new_v1(1_100, &miner_pk, &[0xA1; 32])],
            vec![duplicate_tx.clone()],
        );
        indexer.add_block(&branch_a).unwrap();
        let hash_a = branch_a.header().hash();
        let branch_b = mine_candidate(
            shared_hash,
            mask1,
            shared_lead,
            &miner_sk,
            998_000,
            mask1,
            &miner_pk,
            vec![Output::new_v1(1_100, &miner_pk, &[0xB2; 32])],
            vec![duplicate_tx.clone()],
        );
        indexer.add_block(&branch_b).unwrap();
        let hash_b = branch_b.header().hash();
        assert_eq!(indexer.get_tip(), Some(hash_a), "tie keeps current Tip");
        assert_eq!(
            indexer.get_block_from_transaction(&duplicate_hash),
            Some(hash_a)
        );
        let mut hashes = indexer.get_block_hashes_from_transaction(&duplicate_hash);
        hashes.sort();
        let mut expected = vec![hash_a, hash_b];
        expected.sort();
        assert_eq!(hashes, expected);

        // Extend the losing branch so it becomes strictly heavier; the same
        // Transaction now resolves to the new canonical containing Block.
        let meta_b = indexer.get_block_metadata(&hash_b).unwrap();
        let extension = mine_candidate(
            hash_b,
            mask1,
            meta_b.lead_output,
            &miner_sk,
            997_000,
            mask1,
            &miner_pk,
            vec![Output::new_v1(1_000, &miner_pk, &[0xB3; 32])],
            vec![],
        );
        indexer.add_block(&extension).unwrap();
        let hash_ext = extension.header().hash();
        assert_eq!(indexer.get_tip(), Some(hash_ext));
        assert_eq!(
            indexer.get_block_from_transaction(&duplicate_hash),
            Some(hash_b)
        );
        assert_eq!(indexer.get_block_metadata(&hash_ext).unwrap().height, 3);
        cleanup(&db_path, &block_path);
    }

    #[test]
    fn opposite_delivery_order_keeps_local_tip_on_equal_work() {
        let profile = helm_core::NetworkProfile::pilot();
        let genesis = profile.genesis_block();
        let genesis_lead = OutputId::new(genesis.transactions[0].hash(), 0);
        let miner_sk = [31; 32];
        let miner_pk = helm_core::keypair(&miner_sk).verifying_key().to_bytes();
        let mut indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();
        indexer.add_block(&genesis).unwrap();
        let branch = |tag: u8| {
            mine_candidate(
                profile.genesis_hash,
                profile.initial_mask,
                genesis_lead,
                &miner_sk,
                999_000,
                [0; 32],
                &miner_pk,
                vec![Output::new_v1(1_000, &miner_pk, &[tag; 32])],
                vec![],
            )
        };
        let block_a = branch(0xA1);
        let block_b = branch(0xB2);
        let hash_a = block_a.header().hash();
        let hash_b = block_b.header().hash();
        indexer.add_block(&block_b).unwrap();
        assert_eq!(indexer.get_tip(), Some(hash_b));
        indexer.add_block(&block_a).unwrap();
        assert_eq!(
            indexer.get_tip(),
            Some(hash_b),
            "equal work from the opposite order preserves the existing Tip"
        );
        assert!(indexer.get_block_metadata(&hash_a).is_some());
        assert!(indexer.get_block_metadata(&hash_b).is_some());
    }
}
