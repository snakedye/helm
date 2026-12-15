mod fs;
mod indexer;
mod legacy;

pub use fs::FileStore;
pub use indexer::{RedbIndexer, SCHEMA_VERSION, StorageError};
pub use legacy::LegacyBlockMetadataV1;

use helm_core::TryAsRef;

impl TryAsRef<FileStore> for () {
    fn try_as_ref(&self) -> Option<&FileStore> {
        None
    }
}
