# Runtime compatibility: v498 cannot authorize a funded instance

**Decision:** keep public execution unfunded. Restrict native experiments to disposable positions on a private runtime. A successful read of `:code` by an RPC client is not a check a vault can perform before accepting a deposit or paying a claim. Neither a monitor nor an administrator can grant an exception.

## What the EVM can see

Inspected Subtensor tag `v498`, commit `24df82f16984c684f0380344c27c3715995cb1dd`. The runtime [installs this precompile set][set]. The relevant interfaces are:

| Address | Actual interface at the pin | What it establishes |
|---|---|---|
| `0x0812` [RuntimeConfiguration][config] | `getEvmChainId()`, `getTransactionRateLimit()`, getters for Subtensor economic/subnet/consensus/registration/delegation/rate-limit/protocol constants, system accounts, Balances, Proxy, Scheduler, Drand, Crowdloan, Swap, Timestamp and Admin constants (18 public selectors) | Configuration values, not the executing Wasm digest or runtime spec version. Distinct runtimes can return the same values. |
| `0x0807` [StorageQuery][storage] | No ABI selector. Raw input must begin with a 16-byte `twox_128` prefix for SubtensorModule, Swap, Balances, Proxy, Scheduler, Drand, Crowdloan, Sudo, Multisig or Timestamp. | Neither the five-byte key `:code` (`0x3a636f6465`) nor the System pallet prefix qualifies. |
| `0x0813` [Registry][registry] | `getPrecompileStatus(address,bytes4)`; v498 ignores `_selector` and consults the known precompile's enable bit. | Not evidence that a particular selector implements qualified semantics. |

**Local conformance:** at a single canonical EVM block on a private, network-isolated node, `getEvmChainId()` returned **42**, but a raw `:code` call to `0x0807` returned **`Invalid key`**. The node's separate `state_getStorageHash` at Substrate genesis returned the published v498 Wasm digest. [Exact pins, block hashes, calls and responses](../evidence/alpha-runtime-identity-private-v498.json). This matched an artifact to the loaded code, not a reproducible source-to-Wasm build. No runtime was replaced in this test. The earlier [497](../evidence/alpha-runtime-2026-12-02.json) and [498](../evidence/alpha-settlement-runtime-2026-12-03.json) Testnet records are observations at different heights of the same chain, not a private upgrade rehearsal or finality proofs.

**Could a checkpoint work?** In this [runtime][runtime], `BLOCKHASH` uses Frontier's Ethereum header hash, not the Substrate block hash. The [Ethereum pallet][frontier] puts an intermediate Substrate storage root in its Ethereum header. One could investigate authenticating a *past* Ethereum header against a recent `BLOCKHASH` and verifying a Substrate trie proof under that **exact** intermediate root. A normal end-of-block `state_getReadProof` is not automatically a witness for that root. Even a valid historical proof for `:code` would need a consensus-backed bridge from that state to the code **executing this operation**, including same-block upgrades and activation boundaries. Header age limits alone are insufficient. Neither this derivation nor an atomic checkpoint-to-dispatch binding is implemented or qualified here. Do not use a recent RPC report, claimed finalized header, proxy `EXTCODEHASH`, matching chain ID or a successful selector call instead.

## Operations without that guarantee

In the table, “unavailable” includes an unknown/changed runtime, missing or malformed identity, or absence of any qualified guard, even if the recorded hash matches. This is a proposed settlement policy, **not protection deployed by AlphaStake**. Terminal activation must not even read a native precompile.

| Operation | Action when compatibility is unavailable |
|---|---|
| New backed deposit, adapter top-up or migration | Refuse before native dispatch. Do not pull, enqueue, mint, transfer to a new instance or consume an allowance. Unsolicited reserve is not a deposit or a new right. |
| Normal **or forced** proof finalization | Refuse to advance the head, consume even an existing deposit, change represented supply, or issue new outbox leaves. This global hold differs from one recipient failing to meet an ordinary payout condition. Local unbacked VM replay remains available; it cannot advance an accepted head. |
| Old claim: withdrawal, refund, provider payout or burn | No dispatch, nullifier write or paid increment. Keep each original leaf, amount and beneficiary. Proof of membership alone does not permit a payout. |
| Recovery registration, reconstruction and activation | Permit non-spending records and reconstruction against existing immutable history. Do not require an off-chain operator, guarded native view, advancing execution proof or external monitor for an objective terminal deadline. Registering interest does not change the owner, amount or deadline. If the underlying chain stops executing the EVM, even these on-chain actions cannot progress. |
| Terminal state | Permanently stop new deposits and execution proofs. Fix the last accepted head, outboxes and consumed prefix. Keep existing spent markers/paid amounts; preserve unspent outbox claims, refund identities for the **unconsumed suffix only**, and separate free and locked entitlements. Do not auto-refund or pay. No terminal free exit, app unwind with an outflow, or burn while compatibility is unavailable. Locked assets never become free merely because time passed. |

A monitor may alert or prevent an operator's **local** private test from starting. It cannot stop other callers, establish fresh identity inside a transaction, trigger terminal mode early, or authorize a transfer. An unfunded service must not promise redemption. There is no custodian, allowlist edit, signature fallback, emergency sweep, or reinitialization of the old instance.

Run `python3 docs/design/check_runtime_compatibility.py -v`. The local state-transition tests start with unequal deposits, one unconsumed deposit, a paid and an unpaid leaf, and free and locked balances. They exercise refusal, recovery registration, the terminal deadline, preservation by ID/owner/amount, and rejection of repeat activation. The model uses no compatibility boolean, verifier or native adapter. It does **not** demonstrate on-chain detection of an upgrade, validation of rights by a proof, or eventual payment.

## Dependency for a future funded design

An immutable instance must bind its network genesis, EVM chain ID, qualified executing-runtime digest, adapter/verifier ABI and exact position/incarnation. Require a consensus-supported interface that returns the digest of the **currently executing** runtime, with documented activation semantics, in the same EVM transaction. Alternatively a native operation could accept the expected digest and atomically reject mismatches before any side effects; native-only guards still leave proof finalization needing an authenticated current identity. A registry operated by the vault owner is not such an interface. Runtime identity is necessary but insufficient: verifier identity, proof authorization, asset incarnation, enablement, locks, exact debit/credit, coverage and rollback checks remain mandatory. This trusts the base chain to implement its contract; it cannot defend a contract against governance that arbitrarily rewrites EVM state or lies about the executing code.

Before funding, run a private **real upgrade** with outstanding rights on both sides of the activation boundary. Show refusal of every value-bearing operation, unchanged native and accepted state, and permissionless terminal activation. In terminal mode, paid markers may advance **only** with an authorized exact payout and only if the original immutable compatibility predicate is again satisfied. Never resume an advancing head. An unqualified upgrade may leave old rights recorded but permanently unpayable. A new deployment under a new pinned runtime does not acquire old collateral or cancel old rights.

[set]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/lib.rs
[config]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/runtime_configuration.rs
[storage]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/storage_query.rs#L10-L110
[registry]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/registry.rs#L65-L98
[runtime]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/lib.rs#L1358-L1399
[frontier]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/frame/ethereum/src/lib.rs#L478-L504
