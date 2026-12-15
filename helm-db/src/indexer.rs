use std::{
    borrow::{Borrow, Cow},
    path::Path,
    usize,
};

use helm_core::{
    ledger::{BlockMetadata, Cursor, IndexerExt, Ledger, OutputEntry},
    *,
};
use redb::{
    Key, MultimapTable, MultimapTableDefinition, MultimapTableHandle, ReadOnlyDatabase,
    ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition, TableHandle,
    Value, backends::InMemoryBackend,
};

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

/// Recovery-table key that marks a quarantine requiring a reindex.
pub const NEEDS_REINDEX_KEY: &str = "needs_reindex";

const RECOVERY_TABLE: TableDefinition<&str, Vec<u8>> = TableDefinition::new("recovery_table");
const METADATA_TABLE_V2: TableDefinition<Hash, BlockMetadataValueV2> =
    TableDefinition::new("block_index_v2");
const UTXO_TABLE: TableDefinition<OutputKey, OutputValue> = TableDefinition::new("utxo_set");
const TRANSACTION_TABLE: TableDefinition<Hash, Hash> = TableDefinition::new("transaction_table");
const ADDRESS_TABLE: MultimapTableDefinition<Hash, OutputKey> =
    MultimapTableDefinition::new("address_table");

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
                    let has_reindex_key = table
                        .get(NEEDS_REINDEX_KEY)
                        .map_err(|err| StorageError::Database(err.to_string()))?
                        .is_some();
                    has_legacy_tip || has_legacy_key || has_reindex_key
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
        if block.version != Version::ONE {
            return Err(BlockError::UnsupportedBlockVersion(block.version.inner()));
        }
        let profile = self.profile.clone();
        if block.prev_block_hash != [0; 32] {
            return Err(BlockError::Other(Box::new(std::io::Error::other(
                "experimental descendant admission is not wired yet",
            ))));
        }
        let validated = helm_core::validation::verify_candidate_block(block, &profile, self, true)?;
        let write_tx = self.db.begin_write().map_err(BlockError::other)?;
        {
            let mut metadata_table = write_tx
                .open_table(METADATA_TABLE_V2)
                .map_err(BlockError::other)?;
            if !metadata_table.is_empty().unwrap_or(true) {
                return Err(BlockError::SecondGenesis);
            }
            let cursor = self
                .fs
                .try_as_ref()
                .and_then(|fs| fs.append(block).ok())
                .map(|(pos, len)| Cursor {
                    pos: pos as usize,
                    len,
                });
            let mut metadata = validated.metadata;
            metadata.cursor = cursor;
            let block_hash = metadata.hash;
            let mut utxo_set = write_tx.open_table(UTXO_TABLE).map_err(BlockError::other)?;
            let mut tx_table = write_tx
                .open_table(TRANSACTION_TABLE)
                .map_err(BlockError::other)?;
            let mut address_table = write_tx
                .open_multimap_table(ADDRESS_TABLE)
                .map_err(BlockError::other)?;
            self.write_block_to_utxo_set(&mut utxo_set, &mut tx_table, &mut address_table, block)?;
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
    fn defensive_utxo_write_rejects_double_spend_within_block() {
        let profile = helm_core::NetworkProfile::pilot();
        let indexer = RedbIndexer::in_memory_experimental(&profile).unwrap();

        let output = Output::new_v1(42, &[0u8; 32], &[0u8; 32]);
        let source_tx = Transaction::new(vec![], vec![output]);
        let output_id = OutputId::new(source_tx.hash(), 0);
        {
            let write_tx = indexer.db.begin_write().unwrap();
            {
                let mut utxo_set = write_tx.open_table(UTXO_TABLE).unwrap();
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

        let mut indexer = indexer;
        let write_tx = indexer.db.begin_write().unwrap();
        {
            let mut utxo_set = write_tx.open_table(UTXO_TABLE).unwrap();
            let mut tx_table = write_tx.open_table(TRANSACTION_TABLE).unwrap();
            let mut address_table = write_tx.open_multimap_table(ADDRESS_TABLE).unwrap();
            let res = indexer.write_block_to_utxo_set(
                &mut utxo_set,
                &mut tx_table,
                &mut address_table,
                &block,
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
}
