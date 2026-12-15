use std::ops::{Deref, DerefMut};

use helm_core::Output;
use helm_core::TryAsRef;
use helm_core::ledger::{Indexer, Ledger};
use helm_db::RedbIndexer;

/// A local wrapper over the full revised node store.
///
/// Every node requires the full block store, so `NodeStore` no longer chooses
/// between a pruned and a full store at startup. The wrapper still erases the
/// concrete indexer type behind `dyn Indexer` and provides optional access to
/// the inner [`Ledger`] through [`TryAsRef::<dyn Ledger>::try_as_ref`].
pub struct NodeStore<L>(L);

impl<L> NodeStore<L> {
    /// Wrap a full store.
    pub fn new(ledger: L) -> Self {
        Self(ledger)
    }
}

impl<L: Indexer + 'static> Deref for NodeStore<L> {
    type Target = dyn Indexer;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<L: Indexer + 'static> DerefMut for NodeStore<L> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<L: Ledger + 'static> TryAsRef<dyn Ledger> for NodeStore<L> {
    fn try_as_ref(&self) -> Option<&(dyn Ledger + 'static)> {
        Some(&self.0)
    }
}

/// Persist the fork-quarantine marker through the concrete Redb store.
impl<F, U> helm_net::ReindexMarker for NodeStore<RedbIndexer<F, U>>
where
    F: Fn(&Output) -> bool + Send + Sync,
    U: Send + Sync,
{
    fn reindex_required(&self) -> bool {
        self.0.needs_reindex()
    }

    fn mark_reindex_required(&self) -> Result<(), String> {
        self.0.mark_needs_reindex().map_err(|err| err.to_string())
    }
}
