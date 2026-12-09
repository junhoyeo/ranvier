<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Runtime design references

Retrieved 2026-12-10. These are primary documentation and upstream source
references for [the proposed runtime](PLAN.md), not dependencies or evidence that
Ranvier implements those systems. Mutable documentation URLs are dated; source
observations are pinned to commits. Local protocol rules override analogies.

## OP Stack: derivation, execution and finality boundaries

| Primary source | Relevant evidence | Ranvier use |
| --- | --- | --- |
| [Node architecture](https://docs.optimism.io/node-operators/reference/architecture.md) | Rollup derivation/control and execution client have separate responsibilities | Narrow shared executor boundary; coordinator owns L1 input derivation |
| [Normative derivation specification](https://specs.optimism.io/protocol/derivation.html) | L1 origins, parent/sequence checks, engine queue and pipeline reset | Preserve anchor/hash provenance and explicit reconciliation |
| [Transaction finality](https://docs.optimism.io/op-stack/transactions/transaction-finality.md) | Unsafe/safe/finalized distinctions; pre-finality reorg effects | Expose local execution, proof, L1 inclusion and authenticated finality separately |
| [Transaction flow](https://docs.optimism.io/op-stack/transactions/transaction-flow.md) | Sequencing and DA publication are distinct stages | Sealed execution and durable submission have separate lifecycle records |

Do not transfer OP's challenge period, fault-proof security, Engine API, bridge
withdrawal semantics or the word `safe` as a synonym for validity-proven.
Non-final heads can move backward on reconciliation. Ranvier's first runtime
keeps these as modules with one database owner; the reference does not require
separate microservices or an Ethereum execution client.

## ZKsync: durable batches, proof jobs and transaction manager

| Primary documentation | Relevant evidence |
| --- | --- |
| [Protocol overview](https://docs.zksync.io/zksync-protocol/rollup) | Operator, prover, circuit and L1 contract responsibilities |
| [Transaction lifecycle](https://docs.zksync.io/zksync-protocol/era-vm/transactions/transaction-lifecycle) | Sequencer/prover/L1 stages have distinct user-visible status |
| [Blocks and batches](https://docs.zksync.io/zksync-protocol/era-vm/transactions/blocks) | Proof batches seal on multiple capacity/timeout criteria; a non-fitting transaction is excluded before sealing |

Source pin: `matter-labs/zksync-era` at
`438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8`.

| Pinned source | Pattern adopted |
| --- | --- |
| [State keeper](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/core/node/state_keeper/src/lib.rs) | Separate execution, persistence and sealing responsibilities |
| [Job picker](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/prover/crates/lib/witness_generator_service/src/job_picker.rs) and [saver](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/prover/crates/lib/witness_generator_service/src/job_saver.rs) | Durable job metadata; complete artifacts before marking success |
| [Job DAL](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/prover/crates/lib/prover_dal/src/fri_witness_generator_dal/basic.rs) and [requeuer](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/prover/crates/bin/prover_job_monitor/src/job_requeuer/witness_generator_job_requeuer.rs) | Atomic claim, persisted attempts, bounded stale-job recovery |
| [L1 transaction manager](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/core/node/eth_sender/src/eth_tx_manager.rs) and [sender DAL](https://github.com/matter-labs/zksync-era/blob/438a5e2fda4e53b2c7fb3809e6a88b4b6aef86c8/core/lib/dal/src/eth_sender_dal.rs) | Persist signed attempts, reconcile old hashes, preserve fee-replacement history |

Adopt the guarantees, not EraVM, Boojum, the bootloader, PostgreSQL, object-store
infrastructure or ZKsync's commit/prove/execute contract sequence. Ranvier uses
SQLite `BEGIN IMMEDIATE` plus conditional updates, not `SKIP LOCKED`. Its L1
contract admits the aggregate with the DA envelopes in the same transaction.
SP1 child compression and aggregate Groth16 costs remain Ranvier-specific.

## Polygon zkEVM: historical supplemental example

`0xPolygonHermez/zkevm-node` is archived; use it only as an implementation
reference. Pin: `4a2a00835db89f699c08fb35e6e769ece8f087e4`.

- [Aggregator](https://github.com/0xPolygonHermez/zkevm-node/blob/4a2a00835db89f699c08fb35e6e769ece8f087e4/aggregator/aggregator.go)
  and [final proof selection](https://github.com/0xPolygonHermez/zkevm-node/blob/4a2a00835db89f699c08fb35e6e769ece8f087e4/aggregator/final.go):
  contiguous proof range selection and pending monitored-transaction recovery.
- [Component description](https://github.com/0xPolygonHermez/zkevm-node/blob/4a2a00835db89f699c08fb35e6e769ece8f087e4/docs/components/aggregator.md):
  synchronization and L1 submission are explicit dependencies of aggregation.

This is not a recommendation to adopt the archived node, its prover or its
contracts. Ranvier's common-anchor, per-child DA and forced-checkpoint rules
must still be enforced exactly.

## GRANDPA: evidence and authority-set history

Upstream implementation pin: `paritytech/polkadot-sdk` at
`249ed3e8c5aec8e542dd8915de57a1897d39d254`.

- [Justification verification](https://github.com/paritytech/polkadot-sdk/blob/249ed3e8c5aec8e542dd8915de57a1897d39d254/substrate/client/consensus/grandpa/src/justification.rs):
  target commit, voter set, threshold/signatures and ancestry.
- [Authority history](https://github.com/paritytech/polkadot-sdk/blob/249ed3e8c5aec8e542dd8915de57a1897d39d254/substrate/client/consensus/grandpa/src/authorities.rs):
  set IDs and pending standard/forced authority changes.

These sources describe the upstream mechanism, not capabilities already present
in Ranvier. The [current private verifier](../../../qualification/subtensor-grandpa-finality/README.md)
has a fixed genesis/authority set and rejects authority changes. It authenticates
stored finality, not an RPC `finalized` label. General authority transitions and
runtime/Frontier compatibility remain separate public-network work.

## Ranvier-specific authority

The [local proof evidence](../../evidence/recursive-aggregation-326-local.md),
[aggregate design](../RECURSIVE-AGGREGATION-V3.md),
[aggregate rules](../../../crates/ranvier-core/src/v3_aggregate.rs),
[admission](../../../contracts/v3-settlement/src/AggregateAdmissionV3.sol),
[native vault](../../../contracts/v3-settlement/src/AggregateNativeAtomicVaultV3.sol),
and [runtime-compatibility limits](../runtime-compatibility.md) determine what
the runtime may actually do. External references do not qualify a new guest,
make RPC evidence final, enable a general inactivity exit or authorize funding.
