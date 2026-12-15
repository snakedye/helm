use std::ops::{Deref, DerefMut};

use helm_core::TryAsRef;
use helm_core::ledger::{Indexer, Ledger};

/// A local wrapper over the full revised node store.
///
/// Every node requires the full block store, so `NodeStore` no longer chooses
/// between a pruned and a full store at startup. The wrapper erases the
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

impl<L: Ledger> Ledger for NodeStore<L> {
    fn get_block(
        &'_ self,
        hash: &helm_core::Hash,
    ) -> Option<std::borrow::Cow<'_, helm_core::Block>> {
        self.0.get_block(hash)
    }
}

impl<L: Ledger + 'static> TryAsRef<dyn Ledger> for NodeStore<L> {
    fn try_as_ref(&self) -> Option<&(dyn Ledger + 'static)> {
        Some(&self.0)
    }
}
