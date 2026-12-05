# Frozen-state exit claim guest: draft design

Status: design only. There is no implemented guest, accepted proof, qualified verification key, payout, or production security claim. This document does not authorize funding or deployment.

## Boundary

An independently compiled SP1 guest verifies Aptos sparse Merkle witnesses against one frozen state root. For each eligible account, it resolves that account’s TaoCoin balance and its authorized native exit recipient from authenticated state. It emits a commitment to the resulting claims. The vault verifies a proof using an immutable verification key, binds its public values to its own instance and frozen state, and pays a proven claim once per account. The guest does not execute Move or decide whether a frozen root is valid. A prior qualified settlement and the vault’s freeze rules must establish that root.

The guest must bind at least the protocol and statement version, instance, frozen root and version, asset and execution-profile identity, claim count, claim Merkle root, and total claimed amount. The final byte encodings and hash domains must be agreed with the vault implementation and covered by cross-language known-answer vectors. A zero-claim batch must be rejected or explicitly specified; do not improvise an empty tree convention. A checked sum is required.

Claim leaves bind at least the instance, frozen root and version, canonical account address, fixed native recipient, and amount. They must also bind position, or use an explicitly positional tree whose verifier binds index and count. Batch inputs must be in strictly increasing canonical account-address byte order. Reject duplicate accounts and zero amounts; build the tree deterministically. One account nullifier must cover all batches for the frozen instance, not merely one leaf position or proof. Without this, a user can present the same frozen balance in separately valid proofs.

Only the previously recorded recipient may receive funds. Anyone may relay a claim. Registration after freeze is not allowed. The default recipient, if any, must use the separately specified #198 derivation and its exact eligibility conditions; absence of an arbitrary registration alone is not sufficient. The guest must authenticate both presence and absence where the rules require them. Proof verification cannot substitute for an undefined ownership rule.

## Authenticated state reads

Use upstream Aptos `StateKey` physical encoding, `CryptoHash`, `StateValue` persisted encoding including metadata, and `SparseMerkleProof` at the pinned execution revision. Inclusion must match the expected key and value. Absence must use a real verified empty-subtree or conflicting-leaf proof. A witness cannot choose the key, root, type, or interpretation. Require canonical persisted value serialization, including normalization of metadata. Independently construct resource and table keys from the account and fixed profile.

The existing `crates/ranvier-aptos-executor/src/wire/chain184_sparse_alpha.rs` balance resolver is a useful reference, not a proof that a new guest is correct. It resolves legacy `CoinStore<TaoCoin>` plus the paired primary fungible store, using the conversion map, derived object address, and object resource group. The value of `ConcurrentFungibleBalance` is used where the inline balance is zero. Derived-balance dispatch must be rejected unless specifically qualified. The full profile, mapping, metadata, and any relevant dispatch state must be authenticated or cryptographically pinned as part of the immutable execution profile. Apply checked arithmetic and match the exact Move balance semantics.

Exclude contract-held balances. Do not treat an arbitrary account address or possession of a witness as proof of an externally owned account. The registration and eligibility rule must define how user-controlled accounts are distinguished from resource accounts, objects, vaults, and other contract-controlled addresses, including rotated and abstract authenticators. Contract balances, fee holdings, and refundable storage must not be reassigned to unrelated users. The resulting unclaimable collateral is not a surplus.

`proofs/pinned-state-row` already demonstrates upstream-compatible persisted table-row inclusion, including metadata, but does not establish resource-group reads, all absence cases, ownership, this claim statement, an exit proof, or an EVM verifier. Reuse its exact source pins and native fixtures where appropriate; avoid a second hand-written interpretation of Aptos hashing or proof paths.

## Vault and accounting integration requirements

The accepted root and version must be frozen atomically with disabling subsequent state transitions that could spend the same supply. Define exactly how pre-freeze outbox withdrawals, unconsumed deposits and refunds are handled. The vault must bind proof public values and leaf data to the frozen instance, verify the proof using the exact immutable exit verification key, validate claim membership, and atomically set the per-account nullifier before the native transfer. Existing withdrawal and refund nullifiers and totals remain separately enforced. Failed payouts must roll back all nullifiers and accounting.

Escape payouts draw down frozen supply backing. Coverage must include all successful escape payouts alongside paid withdrawals and refunds; cumulative escapes must not exceed frozen supply. Retain the separately funded existential-deposit reserve. Proving one batch’s sum is not by itself a bound across multiple batches: nullifiers and the global paid counter are required. Never count excluded contract holdings as claimable or distribute them. Underlying runtime changes can still affect an immutable vault and precompiles.

## Recipient resource proposal for review

A new immutable, profile-pinned framework module could define an account-scoped `ExitRecipient` resource with a 32-byte native `AccountId32`. A Move entry function accepting `&signer` for that same account would create or replace it before freeze. The guest would derive the resource key from the proven account and the fixed module/type, then authenticate the entire resource value at the frozen root. After freeze, later L2 registration is irrelevant because the root is fixed. A zero or vault-self native destination should be rejected according to the vault's exact payout rules. This is a proposal, not a deployed layout or an authorization audit.

A Move signer may be created or held through contract capabilities; this design proves signer authority, not that a person controls the balance. Therefore a signer-only policy does not by itself meet an exclusion of all contract-held balances. The product must either specify and enforce a provable narrower account type, or explicitly accept the risk and change that exclusion. Until then all such claims remain disabled. An absent resource does not imply the #198 default; default derivation and its eligibility proof require a separate agreed specification.

## Required decisions before implementation

1. Specify and implement the Move resource or other authenticated source for recorded recipient and account eligibility, including exact address, resource key, BCS layout, authorization, and #198 default derivation. No such layout is assumed here.
2. Agree the byte-level public statement, claim leaf and Merkle tree formats with the v3 vault, including tree padding, limits, count and index.
3. Pin a qualified execution profile, genesis, TaoCoin metadata and framework; decide whether balance dispatch state is pinned or proven.
4. Define freeze timing, outstanding deposit/refund handling, and the vault’s shared coverage invariant.
5. Coordinate execution slots and obtain immutable proof/vkey artifacts. The code is not qualified until native differential vectors, guest execution and genuine Groth16 verification on the exact target pass.

## Validation plan

Generate native Aptos fixtures for legacy CoinStore only, paired primary only, combined balances, inline and concurrent balance, missing resource/group/member, and metadata variants. Include valid and invalid inclusion and both non-inclusion forms, wrong root/key/value, noncanonical metadata, wrong type, dispatch, and arithmetic failure. Differentially compare guest results with the pinned native Move balance view and upstream proof verifier. Test registered and approved default recipients and all excluded account forms against the eventual Move implementation.

Test deterministic ordering and total, duplicate accounts inside and across batches, forged count/index/path, wrong recipient, cross-instance and stale-root replay, and failed payout rollback. Run real SP1 execution and a genuine Groth16 proof only after resource coordination; test the exact immutable verifier and target runtime separately. No mock proof is evidence of accepted proof or safe redemption.
