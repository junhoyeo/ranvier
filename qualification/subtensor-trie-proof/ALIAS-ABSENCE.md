<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Alias absence: offline trie check, not finality

`alias_absence ROOT_H256 VAULT_H160 RPC_PROOF_JSON` derives the exact
`HashedAccounts.EvmAliases` key as twox128 of each name followed by
Blake2_128Concat over the 20-byte H160, and checks the RPC proof nodes against
the supplied root with the pinned SDK's LayoutV1/Blake2Hasher. `None` from
`read_trie_value` means proven absence; missing nodes or malformed proofs are
errors, not absence. A present value fails. The tests use synthetic tries only.

**This command does not authenticate the root, finality, runtime, address,
block identity, deployment, or source-to-Wasm correspondence. It is not a
full qualification. Never treat an RPC result or a root supplied to it as
finalized evidence.** Independently verify GRANDPA finality from a trusted
authority set and bind the header and state root, and verify the vault address
and its exact pre-deployment and deployment blocks. Query and archive
`state_getStorage` and `state_getReadProof` at both authenticated blocks;
verify both proofs and retain their exact evidence. Separately verify the
required mapping equality and runtime behavior before funding. The existing
`subtensor-grandpa-finality` verifier is restricted to its own private fixture,
not a generic finality verifier for arbitrary networks.

Source references are the separately pinned [runtime pallet name](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/lib.rs#L1760)
and [EvmAliases definition](https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/pallets/hashed-accounts/src/lib.rs#L193-L195).
Source-to-Wasm identity and live metadata remain to be independently qualified.
