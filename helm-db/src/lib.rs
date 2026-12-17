mod fs;
mod indexer;

pub use fs::FileStore;
pub use indexer::{RedbIndexer, SCHEMA_VERSION, StorageError};

use helm_core::TryAsRef;

impl TryAsRef<FileStore> for () {
    fn try_as_ref(&self) -> Option<&FileStore> {
        None
    }
}

impl TryAsRef<FileStore> for Option<FileStore> {
    fn try_as_ref(&self) -> Option<&FileStore> {
        self.as_ref()
    }
}
