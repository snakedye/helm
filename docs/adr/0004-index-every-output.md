# Index every output in the node address index

The node's **Address Index** must contain every **Output**, not only outputs that pay the node's own key. The previous scanner matched version 1 outputs whose **Commitment** was derived from the node's **Public Key**, so `/outputs/search` could not find outputs belonging to other keys, and `send-to` only worked for the node's key. Indexing every output makes address queries authoritative for all wallets, including those holding **Script Outputs** such as multisig policies.

## Status

accepted

The wallet-side multisig workflow that motivated part of this decision was
later removed from `helm-core`; wallets find their own UTXOs through
`/outputs/search`. The decision to index every output stands.

## Considered options

- **Index every Output.** Chosen. It fixes multisig planning and `send-to` for arbitrary keys with one rule, and keeps the address query contract simple: an address lookup returns the **UTXOs** for that address. The cost is that the address index grows with the whole **UTXO Set**, roughly duplicating the UTXO table's keys.
- **Index only multisig policy Outputs.** Fixes `multisig sign` and `multisig spend`, but leaves `send-to` limited to the node's own key and requires the node to recognize policy output shapes. Rejected because the narrower rule does not solve the general wallet lookup problem.
- **Look up pinned inputs with `get_output` in `prepare`.** Fixes only spends that pin every input; unpinned spends still query the address index and find nothing. Rejected as a partial workaround rather than a fix.
- **Make the scanner configurable.** Would preserve a "wallet-only" mode for operators who want a smaller index, but adds configuration and still leaves the default broken for clients. Deferred; not needed to fix the bug.

## Consequences

- Wallets can select their **UTXOs** with `Query::Addresses` against a default node, including **Script Outputs** such as `OP_CHECKMULTISIG` policies.
- `send-to` works for any key whose **UTXOs** the node has seen; the node no longer needs a special relationship with the wallet.
- The address index is no longer a wallet-only cache. Storage grows with the **UTXO Set**, and index maintenance costs one multimap insert per output. Operators who need a smaller index can add a retention or filtering policy later.
- Changing the scanner does not backfill an existing database. A node upgraded with the old address index must resync or reindex before old policy outputs and third-party **UTXOs** become visible.
- Applications should not assume `/outputs/search` omits addresses unrelated to the node. Privacy of address ownership is not provided by the index; it never was once any address could be queried.
