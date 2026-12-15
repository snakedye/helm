use crate::protocol::AddOutcome;
use helm_core::ledger::Indexer;
use helm_core::{
    NetworkProfile, OutputId, Transaction, TransactionError, TransactionHash, VirtualSize,
};
use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt::Display;

/// Error type for mempool operations.
#[derive(Debug)]
pub enum MempoolError {
    /// Transaction already exists in the mempool.
    Duplicate { tx_hash: TransactionHash },
    /// Transaction verification failed.
    FailedVerification(String),
    /// The transaction's fee rate is below the relay floor.
    FeeTooLow { rate: f64, min_rate: f64 },
    /// A direct conflict at an equal or lower fee rate is already present.
    Conflict { spent_by: TransactionHash },
}

impl Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempoolError::Duplicate { tx_hash } => {
                write!(
                    f,
                    "transaction already exists in mempool: {}",
                    const_hex::encode(tx_hash)
                )
            }
            MempoolError::FailedVerification(err) => write!(f, "{}", err),
            MempoolError::FeeTooLow { rate, min_rate } => {
                write!(f, "fee rate {rate} below minimum relay fee rate {min_rate}")
            }
            MempoolError::Conflict { spent_by } => write!(
                f,
                "conflicts with mempool transaction {} at an equal or higher fee rate",
                const_hex::encode(spent_by)
            ),
        }
    }
}

impl std::error::Error for MempoolError {}

/// Mempool policy knobs.
#[derive(Debug, Clone, Copy)]
pub struct MempoolConfig {
    /// Minimum relay fee rate in units per virtual byte.
    pub min_relay_fee_rate: f64,
}

impl Default for MempoolConfig {
    fn default() -> Self {
        Self {
            min_relay_fee_rate: 1.0,
        }
    }
}

/// Compare two fee rates exactly by cross-multiplication.
pub fn fee_rate_cmp(fee_a: u64, vsize_a: u64, fee_b: u64, vsize_b: u64) -> Ordering {
    let lhs = fee_a as u128 * vsize_b as u128;
    let rhs = fee_b as u128 * vsize_a as u128;
    lhs.cmp(&rhs)
}

/// Trait for mempools, providing transaction management and a spend index.
pub trait Mempool: Send + Sync {
    /// Add a transaction to the mempool after Ordinary-mode verification and policy checks.
    fn add<L: Indexer>(
        &mut self,
        tx: Transaction,
        indexer: &L,
        profile: &NetworkProfile,
    ) -> Result<AddOutcome, MempoolError>;
    /// Fetch a transaction by hash.
    fn get(&self, tx_hash: &TransactionHash) -> Option<Cow<'_, Transaction>>;
    /// Return the transaction spending `output_id`, if any.
    fn spender(&self, output_id: &OutputId) -> Option<TransactionHash>;
    /// Returns an iterator over transactions currently in the mempool.
    fn get_transactions(&'_ self) -> impl Iterator<Item = Cow<'_, Transaction>>;
    /// Removes transactions from the mempool by their hashes.
    fn remove_transactions(&mut self, tx_hashes: impl IntoIterator<Item = TransactionHash>);
    /// Remove every transaction that spends any of `inputs`. Returns the hashes removed.
    fn remove_spending(
        &mut self,
        inputs: impl IntoIterator<Item = OutputId>,
    ) -> Vec<TransactionHash>;
    /// Re-run Ordinary-mode verification against the chain indexer and evict every transaction that now fails.
    fn prune_invalid<L: Indexer>(
        &mut self,
        indexer: &L,
        profile: &NetworkProfile,
    ) -> Vec<TransactionHash>;
    /// Clears all transactions from the mempool.
    fn clear(&mut self);
    /// The configured minimum relay fee rate.
    fn min_relay_fee_rate(&self) -> f64;
}

/// A simple in-memory mempool implementation with a spend index.
pub struct SimpleMempool {
    transactions: HashMap<TransactionHash, Transaction>,
    spends: HashMap<OutputId, TransactionHash>,
    config: MempoolConfig,
}

impl Default for SimpleMempool {
    fn default() -> Self {
        Self::new(MempoolConfig::default())
    }
}

impl SimpleMempool {
    /// Create an empty mempool with the given policy.
    pub fn new(config: MempoolConfig) -> Self {
        Self {
            transactions: HashMap::new(),
            spends: HashMap::new(),
            config,
        }
    }

    fn remove_one(&mut self, tx_hash: &TransactionHash) -> Option<Transaction> {
        let tx = self.transactions.remove(tx_hash)?;
        for input in &tx.inputs {
            let id = input.output_id();
            if self.spends.get(&id) == Some(tx_hash) {
                self.spends.remove(&id);
            }
        }
        Some(tx)
    }

    fn rate(fee: u64, vsize: u64) -> f64 {
        if vsize == 0 {
            0.0
        } else {
            fee as f64 / vsize as f64
        }
    }
}

impl Mempool for SimpleMempool {
    fn add<L: Indexer>(
        &mut self,
        tx: Transaction,
        indexer: &L,
        profile: &NetworkProfile,
    ) -> Result<AddOutcome, MempoolError> {
        let hash = tx.hash();
        if self.transactions.contains_key(&hash) {
            return Err(MempoolError::Duplicate { tx_hash: hash });
        }

        tx.verify(indexer, profile)
            .map_err(|err: TransactionError| MempoolError::FailedVerification(err.to_string()))?;

        let fee = tx
            .fee(indexer)
            .map_err(|err| MempoolError::FailedVerification(err.to_string()))?;
        let vsize = tx.vsize() as u64;
        let rate = Self::rate(fee, vsize);
        if vsize > 0 && rate < self.config.min_relay_fee_rate {
            return Err(MempoolError::FeeTooLow {
                rate,
                min_rate: self.config.min_relay_fee_rate,
            });
        }

        // Only direct double-spends can conflict: a transaction spending an
        // unconfirmed output fails verification because the indexer cannot see it.
        let mut conflicts: Vec<TransactionHash> = tx
            .inputs
            .iter()
            .filter_map(|input| self.spends.get(&input.output_id()).copied())
            .collect();
        conflicts.sort();
        conflicts.dedup();

        if !conflicts.is_empty() {
            let mut highest: Option<(u64, u64, TransactionHash)> = None;

            for conflict in &conflicts {
                let conflict_tx = self
                    .transactions
                    .get(conflict)
                    .expect("spend index points at a mempool transaction");
                let conflict_fee = conflict_tx
                    .fee(indexer)
                    .map_err(|err| MempoolError::FailedVerification(err.to_string()))?;
                let conflict_vsize = conflict_tx.vsize() as u64;

                // Integer cross-multiplication keeps the strict comparison exact.
                if vsize == 0
                    || fee_rate_cmp(fee, vsize, conflict_fee, conflict_vsize) != Ordering::Greater
                {
                    // Track the highest-rate conflict (tie broken by hash) so the
                    // rejection is deterministic.
                    let better = match highest {
                        None => true,
                        Some((best_fee, best_vsize, best_hash)) => {
                            let cmp =
                                fee_rate_cmp(conflict_fee, conflict_vsize, best_fee, best_vsize);
                            cmp == Ordering::Greater
                                || (cmp == Ordering::Equal && *conflict < best_hash)
                        }
                    };
                    if better {
                        highest = Some((conflict_fee, conflict_vsize, *conflict));
                    }
                }
            }

            if let Some((_, _, spent_by)) = highest {
                return Err(MempoolError::Conflict { spent_by });
            }
        }

        let mut replaced = conflicts.clone();
        for conflict in &conflicts {
            self.remove_one(conflict);
        }

        for input in &tx.inputs {
            self.spends.insert(input.output_id(), hash);
        }
        self.transactions.insert(hash, tx);
        replaced.sort();

        Ok(AddOutcome {
            hash,
            fee,
            vsize,
            replaced,
        })
    }

    fn get(&self, tx_hash: &TransactionHash) -> Option<Cow<'_, Transaction>> {
        self.transactions.get(tx_hash).map(Cow::Borrowed)
    }

    fn spender(&self, output_id: &OutputId) -> Option<TransactionHash> {
        self.spends.get(output_id).copied()
    }

    fn get_transactions(&'_ self) -> impl Iterator<Item = Cow<'_, Transaction>> {
        self.transactions.values().map(Cow::Borrowed)
    }

    fn remove_transactions(&mut self, tx_hashes: impl IntoIterator<Item = TransactionHash>) {
        for hash in tx_hashes {
            self.remove_one(&hash);
        }
    }

    fn remove_spending(
        &mut self,
        inputs: impl IntoIterator<Item = OutputId>,
    ) -> Vec<TransactionHash> {
        let mut removed = Vec::new();
        for input in inputs {
            if let Some(hash) = self.spends.get(&input).copied() {
                if self.remove_one(&hash).is_some() {
                    removed.push(hash);
                }
            }
        }
        removed.sort();
        removed.dedup();
        removed
    }

    fn prune_invalid<L: Indexer>(
        &mut self,
        indexer: &L,
        profile: &NetworkProfile,
    ) -> Vec<TransactionHash> {
        let invalid: Vec<TransactionHash> = self
            .transactions
            .iter()
            .filter(|(_, tx)| tx.verify(indexer, profile).is_err())
            .map(|(hash, _)| *hash)
            .collect();
        for hash in &invalid {
            self.remove_one(hash);
        }
        invalid
    }

    fn clear(&mut self) {
        self.transactions.clear();
        self.spends.clear();
    }

    fn min_relay_fee_rate(&self) -> f64 {
        self.config.min_relay_fee_rate
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_core::{
        Block, BlockError, CumulativeWork, Hash, Input, Output, Transaction, Version, keypair,
        ledger::{BlockMetadata, Indexer, OutputEntry, Query},
        sighash,
    };
    use std::borrow::Cow;

    #[derive(Default)]
    struct TestIndexer {
        utxos: HashMap<OutputId, Output>,
        tip: Option<Hash>,
        metadata: Option<BlockMetadata>,
    }

    impl TestIndexer {
        fn add_utxo(&mut self, id: OutputId, output: Output) {
            self.utxos.insert(id, output);
        }

        fn with_utxos(entries: impl IntoIterator<Item = (OutputId, Output)>) -> Self {
            let mut indexer = Self::default();
            for (id, output) in entries {
                indexer.add_utxo(id, output);
            }
            indexer.tip = Some([9; 32]);
            indexer.metadata = Some(BlockMetadata {
                version: Version::ONE,
                hash: [9; 32],
                prev_block_hash: [0; 32],
                height: 1,
                available_supply: 0,
                outside_pool: 0,
                lead_output: OutputId::new([9; 32], 0),
                cumulative_work: CumulativeWork::from(1u64),
                work_credit: CumulativeWork::ZERO,
                solved_difficulty: 0,
                announced_difficulty: 0,
                locked_supply: 0,
                historical_available_supply: 0,
                net_issuance: 0,
                net_replenishment: 0,
                fees: 0,
                ordinary_mining_inputs: 0,
                merkle_root: [0; 32],
                cursor: None,
            });
            indexer
        }
    }

    impl Indexer for TestIndexer {
        fn add_block(&mut self, _block: &Block) -> Result<(), BlockError> {
            unimplemented!()
        }
        fn get_block_metadata(&'_ self, _hash: &Hash) -> Option<Cow<'_, BlockMetadata>> {
            self.metadata.as_ref().map(Cow::Borrowed)
        }
        fn get_tip(&'_ self) -> Option<Hash> {
            self.tip
        }
        fn get_output(&self, output_id: &OutputId) -> Option<Output> {
            self.utxos.get(output_id).copied()
        }
        fn query_outputs(&self, _query: &Query) -> Vec<OutputEntry> {
            Vec::new()
        }
        fn get_block_from_output(&self, _output_id: &OutputId) -> Option<Hash> {
            None
        }
    }

    fn funding(id: OutputId, amount: u64) -> (OutputId, Output) {
        let public = keypair(&[7; 32]).verifying_key().to_bytes();
        (id, Output::new_v1(amount, &public, &[0; 32]))
    }

    fn spend_to(id: OutputId, amount: u64, tag: u8) -> Transaction {
        let outputs = vec![Output::to_address(
            Version::ONE,
            amount,
            &[tag; 32],
            &[0; 32],
        )];
        let digest = sighash([&id], &outputs);
        let input = Input::builder()
            .with_output_id(id)
            .sign(&[7; 32], digest)
            .build()
            .unwrap();
        Transaction::new(vec![input], outputs)
    }

    fn spend(id: OutputId, amount: u64) -> Transaction {
        spend_to(id, amount, 2)
    }

    fn spend_many(ids: &[OutputId], amount: u64, tag: u8) -> Transaction {
        let outputs = vec![Output::to_address(
            Version::ONE,
            amount,
            &[tag; 32],
            &[0; 32],
        )];
        let digest = sighash(ids.iter(), &outputs);
        let inputs = ids
            .iter()
            .map(|id| {
                Input::builder()
                    .with_output_id(*id)
                    .sign(&[7; 32], digest)
                    .build()
                    .unwrap()
            })
            .collect();
        Transaction::new(inputs, outputs)
    }

    #[test]
    fn rejects_empty_transaction() {
        let indexer = TestIndexer::default();
        let mut mempool = SimpleMempool::default();
        let err = mempool
            .add(
                Transaction::new(vec![], vec![]),
                &indexer,
                &NetworkProfile::pilot(),
            )
            .unwrap_err();
        assert!(matches!(err, MempoolError::FailedVerification(_)));
    }

    #[test]
    fn rejects_duplicate() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 10)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let tx = spend(id, 10);
        mempool
            .add(tx.clone(), &indexer, &NetworkProfile::pilot())
            .unwrap();
        assert!(matches!(
            mempool.add(tx, &indexer, &NetworkProfile::pilot()),
            Err(MempoolError::Duplicate { .. })
        ));
    }

    #[test]
    fn rejects_a_transaction_that_spends_the_same_output_twice() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 10)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let tx = spend_many(&[id, id], 10, 2);

        let err = mempool
            .add(tx, &indexer, &NetworkProfile::pilot())
            .unwrap_err();
        match err {
            MempoolError::FailedVerification(message) => assert!(
                message.contains("spent more than once"),
                "unexpected error: {message}"
            ),
            other => panic!("expected verification failure, got {other:?}"),
        }
        assert_eq!(mempool.get_transactions().count(), 0);
    }

    #[test]
    fn rejects_below_relay_floor() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 10)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.5,
        });
        let err = mempool
            .add(spend(id, 10), &indexer, &NetworkProfile::pilot())
            .unwrap_err();
        assert!(matches!(err, MempoolError::FeeTooLow { .. }));
    }

    #[test]
    fn higher_fee_rate_replaces_conflict() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 1_000)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let old = spend(id, 900);
        let old_hash = old.hash();
        mempool
            .add(old, &indexer, &NetworkProfile::pilot())
            .unwrap();

        let new = spend(id, 100);
        let outcome = mempool
            .add(new.clone(), &indexer, &NetworkProfile::pilot())
            .unwrap();
        assert_eq!(outcome.replaced, vec![old_hash]);
        assert_eq!(mempool.get(&new.hash()).unwrap().hash(), new.hash());
        assert!(mempool.get(&old_hash).is_none());
    }

    #[test]
    fn multi_conflict_replacement_is_sorted() {
        let first = OutputId::new([1; 32], 0);
        let second = OutputId::new([2; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(first, 1_000), funding(second, 1_000)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });

        let old_first = spend_to(first, 900, 2);
        let old_second = spend_to(second, 950, 3);
        let mut expected = vec![old_first.hash(), old_second.hash()];
        expected.sort();
        mempool
            .add(old_first, &indexer, &NetworkProfile::pilot())
            .unwrap();
        mempool
            .add(old_second, &indexer, &NetworkProfile::pilot())
            .unwrap();

        let replacement = spend_many(&[first, second], 1_000, 4);
        let outcome = mempool
            .add(replacement.clone(), &indexer, &NetworkProfile::pilot())
            .unwrap();
        assert_eq!(outcome.replaced, expected);
        assert!(mempool.get(&replacement.hash()).is_some());
        assert_eq!(mempool.get_transactions().count(), 1);
    }

    #[test]
    fn equal_or_lower_fee_rate_is_rejected() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 1_000)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let old = spend_to(id, 100, 2);
        mempool
            .add(old, &indexer, &NetworkProfile::pilot())
            .unwrap();

        // Same fee, different output: equal rate is rejected.
        let same = spend_to(id, 100, 3);
        assert!(matches!(
            mempool.add(same, &indexer, &NetworkProfile::pilot()),
            Err(MempoolError::Conflict { .. })
        ));

        // Larger output means a lower fee: rejected.
        let lower = spend_to(id, 200, 4);
        assert!(matches!(
            mempool.add(lower, &indexer, &NetworkProfile::pilot()),
            Err(MempoolError::Conflict { .. })
        ));
    }

    #[test]
    fn remove_spending_removes_the_spender() {
        let id = OutputId::new([1; 32], 0);
        let indexer = TestIndexer::with_utxos([funding(id, 10)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let tx = spend(id, 10);
        let hash = tx.hash();
        mempool.add(tx, &indexer, &NetworkProfile::pilot()).unwrap();
        assert_eq!(mempool.remove_spending([id]), vec![hash]);
        assert!(mempool.get(&hash).is_none());
        assert!(mempool.spender(&id).is_none());
    }

    #[test]
    fn rejects_version_zero_spend_even_when_it_matches_tip_lead_output() {
        let id = OutputId::new([1; 32], 0);
        let mut indexer = TestIndexer::with_utxos([(id, Output::new_v0(100, &[0; 32], &[0; 32]))]);
        indexer.metadata.as_mut().unwrap().lead_output = id;

        let outputs = vec![Output::new_v1(100, &[0; 32], &[0; 32])];
        let input = Input::builder()
            .with_output_id(id)
            .with_public_key([1; 32])
            .build()
            .unwrap();
        let tx = Transaction::new(vec![input], outputs);

        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let err = mempool
            .add(tx, &indexer, &NetworkProfile::pilot())
            .unwrap_err();
        match err {
            MempoolError::FailedVerification(message) => {
                assert!(message.contains("Version 0"), "unexpected error: {message}")
            }
            other => panic!("expected verification failure, got {other:?}"),
        }
        assert_eq!(mempool.get_transactions().count(), 0);
    }

    #[test]
    fn prune_invalid_uses_ordinary_validation() {
        let id = OutputId::new([1; 32], 0);
        let mut indexer = TestIndexer::with_utxos([funding(id, 10)]);
        let mut mempool = SimpleMempool::new(MempoolConfig {
            min_relay_fee_rate: 0.0,
        });
        let tx = spend(id, 10);
        let hash = tx.hash();
        mempool.add(tx, &indexer, &NetworkProfile::pilot()).unwrap();

        indexer.utxos.remove(&id);
        assert_eq!(
            mempool.prune_invalid(&indexer, &NetworkProfile::pilot()),
            vec![hash]
        );
        assert!(mempool.get(&hash).is_none());
        assert!(mempool.spender(&id).is_none());
    }

    #[test]
    fn fee_rate_cmp_is_exact() {
        // 1/3 vs 3/9 are equal; 1/3 vs 2/9 is greater.
        assert_eq!(fee_rate_cmp(1, 3, 3, 9), Ordering::Equal);
        assert_eq!(fee_rate_cmp(1, 3, 2, 9), Ordering::Greater);
    }
}
