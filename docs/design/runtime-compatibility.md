# Runtime compatibility: v498 cannot authorize a funded instance

> **Status: decision record with implemented local checks.** The policy model (`docs/design/check_runtime_compatibility.py`), the private upgrade harness (`contracts/alpha/qualification/upgrade/`) and the recorded evidence JSON are on main (PR #59, merged 2026-12-03). The guarded funded design in the last section is a proposal and is not implemented. Last verified against commit `63def1e` (2026-12-06).

**In short.** This document asks whether a contract on Subtensor's EVM can tell, inside a transaction, which runtime is executing it, because a funded vault would need that to stay safe across runtime upgrades. On runtime v498 it cannot: none of the inspected precompiles exposes the executing Wasm digest, and a raw `:code` read was rejected with `Invalid key`. The decision is to keep public execution unfunded and to refuse every value-bearing operation while compatibility cannot be established. A real private v497 to v498 upgrade showed three synthetic rights surviving byte-identical, which demonstrates the refusal policy, not detection of the upgrade.

**Needed but not in this repository:** the published v497 and v498 `subtensor.wasm` release assets, solc 0.8.30, the localnet Docker image named in the report, a local Docker daemon and `uv`.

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

## A real private upgrade with synthetic rights

A second experiment executed a **real v497 → v498 upgrade**. A deliberately unfunded [EVM fixture](../../contracts/alpha/qualification/upgrade/UnfundedRights.sol) had three stored records: an unconsumed deposit (`A1`, 7 units), an unpaid claim (`B2`, 3 units), and a represented balance (`A1`, 5 units). These are initialized storage records, not stake, minted balances, or a proof-accepted head.

| Private block | Measured result |
|---|---|
| 1, v497 | The signed deployment succeeded. Read all four raw storage slots, contract code and owner/amount getters at its canonical EVM hash. `deposit()`, `finalize()` and `claim()` each returned `NoAuthenticatedGuard` under `eth_call`; the freeze deadline had not elapsed. |
| 2, upgrade | The genesis `Sudo.Key` matched public dev `//Alice`. Its signed `Sudo.sudo(System.set_code(v498))` was included. The same extrinsic emitted `System.CodeUpdated` and `Sudo.Sudid(Ok)`; the code storage digest changed to the pinned v498 digest. |
| 3, child of the upgrade block | The successor ran on the upgraded parent. The owner/amount and frozen slots, code hash, and three refusal results matched block 1. The deadline for permissionless freeze was now due. |
| 4, v498 | A signed, zero-value `freeze()` succeeded. All three rights stayed byte-identical; only the frozen slot changed to one. `eth_call` refused a second freeze. |

[Measured calls, events, receipts, release digests and block hashes](../evidence/alpha-runtime-upgrade-private-497-498.json). The three denials are intentionally **unconditional on both releases**. They demonstrate the unfunded policy, **not** detection of the runtime change from Solidity, a funded automatic pause, or redemption. Host checks trust this isolated node and do not establish public finality. No native staking operation ran in this test.

**Reproduce locally:** use the published `subtensor.wasm` from releases [v497](https://github.com/RaoFoundation/subtensor/releases/tag/v497) and [v498](https://github.com/RaoFoundation/subtensor/releases/tag/v498), solc 0.8.30, and the already-cached ARM64 image named in the report. The harness never pulls an image; it starts and removes its own `--network none` container and never accepts an RPC URL or an operator key. The public dev gas and sudo key belong only to that ephemeral chain.

```sh
uv run --script contracts/alpha/qualification/upgrade/rehearse.py \
  --wasm497 /path/to/v497/subtensor.wasm --wasm498 /path/to/v498/subtensor.wasm \
  --solc /path/to/solc-0.8.30 --output /tmp/ranvier-upgrade-run.json
```

## Dependency for a future funded design

An immutable instance must bind its network genesis, EVM chain ID, qualified executing-runtime digest, adapter/verifier ABI and exact position/incarnation. Require a consensus-supported interface that returns the digest of the **currently executing** runtime, with documented activation semantics, in the same EVM transaction. Alternatively a native operation could accept the expected digest and atomically reject mismatches before any side effects; native-only guards still leave proof finalization needing an authenticated current identity. A registry operated by the vault owner is not such an interface. Runtime identity is necessary but insufficient: verifier identity, proof authorization, asset incarnation, enablement, locks, exact debit/credit, coverage and rollback checks remain mandatory. This trusts the base chain to implement its contract; it cannot defend a contract against governance that arbitrarily rewrites EVM state or lies about the executing code.

Before funding, repeat the private upgrade with an actual authenticated guard and proof-bound outstanding rights on both sides of the activation boundary. Show refusal of every value-bearing operation, unchanged native and accepted state, and permissionless terminal activation. In terminal mode, paid markers may advance **only** with an authorized exact payout and only if the original immutable compatibility predicate is again satisfied. Never resume an advancing head. An unqualified upgrade may leave old rights recorded but permanently unpayable. A new deployment under a new pinned runtime does not acquire old collateral or cancel old rights.

[set]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/lib.rs
[config]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/runtime_configuration.rs
[storage]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/storage_query.rs#L10-L110
[registry]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/precompiles/src/registry.rs#L65-L98
[runtime]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/runtime/src/lib.rs#L1358-L1399
[frontier]: https://github.com/RaoFoundation/subtensor/blob/24df82f16984c684f0380344c27c3715995cb1dd/vendor/frontier/frame/ethereum/src/lib.rs#L478-L504
