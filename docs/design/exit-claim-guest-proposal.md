# Frozen-state exit claim guest: draft design

Status: design only. There is no implemented guest, accepted proof, qualified verification key, payout, or production security claim. This document does not authorize funding or deployment.

## Boundary

An independently compiled SP1 guest verifies Aptos sparse Merkle witnesses against one frozen state root. For each eligible account, it resolves that account’s TaoCoin balance and its authorized native exit recipient from authenticated state. It emits a commitment to the resulting claims. The vault verifies a proof using an immutable verification key, binds its public values to its own instance and frozen state, and pays a proven claim once per account. The guest does not execute Move or decide whether a frozen root is valid. A prior qualified settlement and the vault’s freeze rules must establish that root.

The guest must bind at least the protocol and statement version, instance, frozen root and version, asset and execution-profile identity, claim count, claim Merkle root, and total claimed amount. The final byte encodings and hash domains must be agreed with the vault implementation and covered by cross-language known-answer vectors. A zero-claim batch must be rejected or explicitly specified; do not improvise an empty tree convention. A checked sum is required.

Claim leaves bind at least the instance, frozen root and version, canonical account address, fixed native recipient, and amount. They must also bind position, or use an explicitly positional tree whose verifier binds index and count. Batch inputs must be in strictly increasing canonical account-address byte order. Reject duplicate accounts and zero amounts; build the tree deterministically. One account nullifier must cover all batches for the frozen instance, not merely one leaf position or proof. Without this, a user can present the same frozen balance in separately valid proofs.

Only a recipient recorded in the frozen root may receive funds. Anyone may relay a claim. There is no default, including #198: absent registration cannot exit. A registration after freeze is not present in the frozen root and cannot authorize a claim.

## Proposed guest–vault codec

The guest and vault workstreams agree on the following draft v1 codec, subject to review and exact cross-language test vectors:

- Public values: ASCII `ranvier/escape-batch/v1`, zero byte, instance (32 bytes), frozen root (32 bytes), frozen version (u64 big endian), claim root (32 bytes), count (u64 big endian), total (u128 big endian). The instance must uniquely bind the vault and chain.
- Leaf: SHA-256 of ASCII `ranvier/escape-leaf/v1`, zero byte, index (u64 big endian), account (32 bytes), registered native AccountId32 recipient (32 bytes), amount (u64 big endian). Amount is positive.
- Empty leaf: SHA-256 of ASCII `ranvier/escape-empty/v1` followed by a zero byte. Internal node: SHA-256 of ASCII `ranvier/escape-node/v1`, zero byte, left hash (32 bytes), right hash (32 bytes). Pad the ordered leaves to the next power of two. Count is positive; a single leaf is its own root. Membership requires index less than count and exactly `ceil(log2(count))` siblings.

The guest sorts or requires strictly increasing account bytes and rejects duplicates. The vault nullifies accounts across all batches. A batch total is not a cumulative supply bound. The native transfer and rollback must be qualified for the exact v3 payout path.

## Authenticated state reads

Use upstream Aptos `StateKey` physical encoding, `CryptoHash`, `StateValue` persisted encoding including metadata, and `SparseMerkleProof` at the pinned execution revision. Inclusion must match the expected key and value. Absence must use a real verified empty-subtree or conflicting-leaf proof. A witness cannot choose the key, root, type, or interpretation. Require canonical persisted value serialization, including normalization of metadata. Independently construct resource and table keys from the account and fixed profile.

The existing `crates/ranvier-aptos-executor/src/wire/chain184_sparse_alpha.rs` balance resolver is a useful reference, not a proof that a new guest is correct. It resolves legacy `CoinStore<TaoCoin>` plus the paired primary fungible store, using the conversion map, derived object address, and object resource group. The value of `ConcurrentFungibleBalance` is used where the inline balance is zero. Derived-balance dispatch must be rejected unless specifically qualified. The full profile, mapping, metadata, and any relevant dispatch state must be authenticated or cryptographically pinned as part of the immutable execution profile. Apply checked arithmetic and match the exact Move balance semantics.

Contracts and objects may opt in by registering through their own signer; there is no inferred human-versus-contract classification. An address or witness alone does not authorize a recipient. Contract balances without registration, fee holdings, and refundable storage must not be reassigned to unrelated users. The resulting unclaimable collateral is not a surplus.

`proofs/pinned-state-row` already demonstrates upstream-compatible persisted table-row inclusion, including metadata, but does not establish resource-group reads, all absence cases, ownership, this claim statement, an exit proof, or an EVM verifier. Reuse its exact source pins and native fixtures where appropriate; avoid a second hand-written interpretation of Aptos hashing or proof paths.

## Vault and accounting integration requirements

The accepted root and version must be frozen atomically with disabling subsequent state transitions that could spend the same supply. Define exactly how pre-freeze outbox withdrawals, unconsumed deposits and refunds are handled. The vault must bind proof public values and leaf data to the frozen instance, verify the proof using the exact immutable exit verification key, validate claim membership, and atomically set the per-account nullifier before the native transfer. Existing withdrawal and refund nullifiers and totals remain separately enforced. Failed payouts must roll back all nullifiers and accounting.

Escape payouts draw down frozen supply backing. Coverage must include all successful escape payouts alongside paid withdrawals and refunds; cumulative escapes must not exceed frozen supply. Retain the separately funded existential-deposit reserve. Proving one batch’s sum is not by itself a bound across multiple batches: nullifiers and the global paid counter are required. Never distribute unregistered holdings to unrelated users. Underlying runtime changes can still affect an immutable vault and precompiles.

## Recipient resource proposal for review

The owner selected a genesis-pinned `ranvier::exit_recipient::ExitRecipient { l1: vector<u8> }`, requiring exactly 32 bytes, and `set_exit_recipient(&signer, vector<u8>)` for the signer’s own resource. The guest must derive the key from the account and pinned module/type and authenticate the resource at the frozen root. This permits contract and object signers to opt in; it does not infer whether an account is a person. No default exists.

The resource is not yet deployed or implemented here. Its Move vector BCS is `0x20` followed by the 32 raw AccountId32 bytes; the exact module address and compiled code remain to be pinned and independently qualified. Use the existing native outbox payout encoding, but separately qualify the exact v3 transfer and rollback path. Until the module and codec are fixed, recipient resolution remains unimplemented and exits fail closed.

## Required decisions before implementation

1. Implement and pin the selected Move recipient module and its exact address, key, BCS layout and authorization, and qualify native destination transfer and rollback on the exact v3 path.
2. Agree the byte-level public statement, claim leaf and Merkle tree formats with the v3 vault, including tree padding, limits, count and index.
3. Pin a qualified execution profile, genesis, TaoCoin metadata and framework; decide whether balance dispatch state is pinned or proven.
4. Define freeze timing, outstanding deposit/refund handling, and the vault’s shared coverage invariant.
5. Coordinate execution slots and obtain immutable proof/vkey artifacts. The code is not qualified until native differential vectors, guest execution and genuine Groth16 verification on the exact target pass.

## Validation plan

Generate native Aptos fixtures for legacy CoinStore only, paired primary only, combined balances, inline and concurrent balance, missing resource/group/member, and metadata variants. Include valid and invalid inclusion and both non-inclusion forms, wrong root/key/value, noncanonical metadata, wrong type, dispatch, and arithmetic failure. Differentially compare guest results with the pinned native Move balance view and upstream proof verifier. Test required registered recipients, absent and malformed resources, and contract or object signer opt-in against the eventual Move implementation.

Test deterministic ordering and total, duplicate accounts inside and across batches, forged count/index/path, wrong recipient, cross-instance and stale-root replay, and failed payout rollback. Run real SP1 execution and a genuine Groth16 proof only after resource coordination; test the exact immutable verifier and target runtime separately. No mock proof is evidence of accepted proof or safe redemption.
