# Ranvier architecture

An end-to-end map for a new engineer. It describes `main` at `0fdcb30`
(December 6, 2026) and says, for every stage, whether it runs on `main`, exists
only in an open pull request, or has not been built. For measurements and
day-to-day progress see [STATUS.md](STATUS.md); for every other document see the
[docs index](README.md).

**Read this first.** Ranvier is a prototype. Nothing here is deployed on a
public chain, no proof has ever advanced an L1 head, and no withdrawal has been
paid. Do not deposit TAO or subnet alpha.

## What Ranvier is trying to be

A validity rollup that runs the Aptos Move VM on top of Bittensor's Subtensor:

1. Users send signed Aptos-format transactions. A coordinator orders them, and
   the pinned Aptos VM (with Block-STM) executes them off-chain.
2. The same VM runs again inside an SP1 RV64 guest over a sparse state witness.
   The result is wrapped into a Groth16 proof.
3. A vault contract on Subtensor's EVM verifies the proof, advances its accepted
   head, and pays TAO withdrawals. TAO deposits enter through an inbox contract
   and are minted as `0x1::tao_coin::TaoCoin` on the Move side.

Today these three parts exist as separate, locally tested pieces. **They are not
connected into one running pipeline.** The node that orders and executes
transactions never produces a witness, a proof, or an L1 transaction: nothing in
`crates/ranvier-node/src` references the settlement, deposit, or witness
modules.

The project began as a Bittensor subnet reference model (miner and validator
scored on latency). That model is still in the tree; see
[the legacy model](#the-legacy-reference-subnet-model).

## Data flow

Solid boxes run on `main`. The arrows marked `(not wired)` are steps a person or
a one-off script performs today, on fixed local fixtures.

```
                       L2 (off-chain, local loopback)
 client --signed batch--> coordinator --parent snapshot + batch--> miner (Block-STM)
 (ranvier-native-http)        |      \--parent snapshot + batch--> validator (1 worker)
                              |  compares miner, validator, local VM output bytes
                              v
                        SQLite ledger  (state, windows, head)        "confirmed"
                              :
                              : (not wired) fixture export
                              v
        sparse witness capture  (ranvier-aptos-executor examples)
                              |  witness + envelope + context
                              v
        SP1 RV64 guest  (proofs/chain184-settlement-draft)  -> 873 public bytes
                              |
                              v
        SP1 Groth16 prover (local CPU, one recorded run)    -> 356-byte proof
                              :
                              : (not wired) never submitted to a vault
                              v
                       L1 (Subtensor EVM, runtime spec 498)
 depositor --TAO--> NativePublicationInbox --forward--> NativePublicationRedemption
                      | deposit prefix, publications      (settlement + vault)
                      +--------- read by ---------------> submitPublication:
                                                           admission checks
                                                           -> SP1 verifier
                                                           -> advance head      "finalized"
                                                          claim(leaf, siblings)
                                                           -> transferKeepAlive (payout)
```

Sizes in the diagram: 873 public bytes and the 356-byte proof are from
[evidence/payment-groth16-1d71844.md](evidence/payment-groth16-1d71844.md).

## Component map

### Rust crates (`crates/`)

| Crate | What it does | Connects to |
| --- | --- | --- |
| `ranvier-core` | Dependency-free protocol core. Reference executor and canonical JSON/SHA-256 models for the legacy subnet (`executor.rs`, `models.rs`, `state.rs`). Also the byte-exact settlement codecs: `tao_statement.rs` (statement, boundary, outbox, admission), `tao_deposits.rs` (deposit prefix fold), `tao_reserves.rs`, `settlement.rs` (v1 announcements), `settlement_v2.rs` (draft). | Mirrored byte-for-byte by the Solidity in `contracts/`; used by every other crate. |
| `ranvier-aptos-executor` | Adapter around the pinned Aptos VM and Block-STM (`aptos-core` `e33e3c1`, see its `Cargo.toml`). Executes signed transactions, applies outputs, computes the Aptos sparse Merkle root. Also holds the settlement-side host code: sparse authenticated state (`authenticated_state.rs`), deposit system dispatch (`tao_system_dispatch.rs`), withdrawal-to-outbox projection (`withdrawal_effects.rs`), fee accounting experiments, and the fixture-specific `wire/chain83_*` and `wire/chain184_*` modules. Excluded from the workspace; build it from its own directory. | Optional backend of `ranvier-node` (`--features aptos-backend`); compiled into the SP1 guests in `proofs/`. |
| `ranvier-node` | Two things. (a) The native service: `ranvier-native-http` and `ranvier-native-ledger` binaries, backed by `native_ledger.rs` (SQLite). (b) The legacy reference node: `coordinator.rs`, `miner.rs`, `validator.rs`, `hint.rs`, `transport.rs`, `subtensor.rs` (unsigned SCALE encoders and a read-only client). | Calls `ranvier-aptos-executor` for native execution and `ranvier-core` for the reference model. |
| `ranvier-worker` | Small binary exposing the reference executor over JSON-RPC on stdio. | Driven by the Python package for Rust/Python parity tests. |
| `ranvier-module-metadata-cache` | Bounded memoization of Move module metadata, added to cut guest steps. | Used by the executor adapter inside the guest. |

### Everything else

| Path | What it holds |
| --- | --- |
| `contracts/tao-proof/` | The L1 settlement path. `TaoProofStatement.sol` (codec), `TaoProofSettlement.sol` (admission checks, then verifier, then head advance), `NativePublicationInbox.sol` (deposits and publications), `NativePublicationSettlement.sol` (publication-bound submit), `NativePublicationRedemption.sol` (the vault: `claim`). `upstream/` vendors SP1 Groth16 verifiers v6.0.0, v6.1.0, and a v6.1.0 port for spec 498. |
| `contracts/tao-local/` | Disposable TAO fixtures run on a private spec-498 chain: ordered and forwarded inboxes, native transfer and rollback observations, abstract claim logic. |
| `contracts/rollup/`, `contracts/rollup-v2/` | `BatchAnnouncements.sol` (publishes unverified batch bytes to a log) and `DraftV2.sol` (wire-encoding draft). Neither verifies a proof or holds assets. |
| `contracts/alpha/` | `AlphaStake.sol`, an internal library for staked subnet alpha. Not a vault. |
| `move/` | The application: `payment_vault.move` (bounded-spend grants) and `agent_pay.move`. |
| `move-profiles/` | Framework overlays and small Move packages that define local genesis variants: test TaoCoin (chain 79), zero-supply candidates (chain 80, 81), the combined deposit/withdraw/fee experiment (chain 83), the `tao_withdraw` prototypes, and DeFi/typed-action fixtures. |
| `move-packages/`, `move-vendor/` | Draft CLMM AMM port and an incomplete local Aave port. Neither is audited. |
| `proofs/` | SP1 6.10.0 guests and hosts. Most are narrow diagnostics (one native, one read, one prologue). The two that matter for settlement are `chain184-settlement-draft` (fixed two-transaction payment window, 873-byte public values) and `chain184-batch-draft` (N-transaction measurement guest). |
| `patches/` | Local copies of dependencies patched for the guest: `move-vm-runtime` and `aptos-block-executor-verify-once` (verify-once cache), `keccak`/`tiny-keccak`, `ed25519-dalek`/`ed25519-verify`, `bcs`. Wired in through `crates/ranvier-aptos-executor/Cargo.toml`. |
| `qualification/` | Standalone checks: SP1 Groth16 on spec 498, Subtensor trie proofs, GRANDPA finality capture, the forced-ordering model, batch prototype drivers. |
| `python/` | Reference implementation of the legacy subnet roles, plus the manual Testnet checkpoint tooling (`testnet.py`). |
| `tools/` | Fixture generators, framework materializers, benchmark and acceptance drivers. |
| `fixtures/` | Committed test vectors and small pinned inputs. |

The [#271](https://github.com/junhoyeo/ranvier/pull/271)
`move-bytecode-verifier` overlay is merged for native/workspace use. Its generic
guest binding and guest qualification are not on `main`.

Directory guides are available within individual packages under `proofs/`,
`contracts/`, and `tools/`.

## Transaction lifecycle

| # | Step | Status | Where | What is true today |
| --- | --- | --- | --- | --- |
| 1 | Submit | On `main` | `crates/ranvier-node/src/bin/native_http.rs` | One configured client key signs `(key, expected head, ordered batch)` and posts it over plaintext loopback. There is no public endpoint, mempool, or fee market. |
| 2 | Ordering | On `main` | same, plus `native_ledger.rs` | The submitter supplies an already ordered batch. The single coordinator decides the head with a compare-and-swap on the full parent head. |
| 3 | Execute and compare | On `main` | [NATIVE_HTTP.md](../crates/ranvier-node/NATIVE_HTTP.md) | The coordinator sends the full parent snapshot to a Block-STM miner and a one-worker validator, runs the VM itself, and compares output bytes, digests, and the state root. |
| 4 | Ledger commit | On `main` | [NATIVE_LEDGER.md](../crates/ranvier-node/NATIVE_LEDGER.md) | State, inputs, outputs, receipt, and head commit in one SQLite transaction. Exact retries return the stored receipt after a restart. |
| 5 | Witness | Partly on `main` | `crates/ranvier-aptos-executor/examples/chain184_*_capture.rs`, `chain184_batch_replay.rs` | Sparse witnesses are captured by host examples for pinned chain184 fixtures only. Capture from the coordinator's ledger is draft [#216](https://github.com/junhoyeo/ranvier/pull/216). |
| 6 | Guest execution | Partly on `main` | `proofs/chain184-settlement-draft`, `proofs/chain184-batch-draft` | The payment guest handles one fixed two-transaction window and no deposits or withdrawals. The batch guest is a measurement program with its own 256-byte output, not the settlement format ([BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md)). |
| 7 | Groth16 proof | One local run | [evidence/payment-groth16-1d71844.md](evidence/payment-groth16-1d71844.md) | One proof of the payment guest was produced on a local CPU. Its publication and predecessor are synthetic. There is no prover service and no batch proof. |
| 8 | L1 verify | Contracts on `main`, never exercised end to end | `contracts/tao-proof/src/NativePublicationSettlement.sol` | The verifier alone accepted that proof on an isolated spec-498 chain (`contracts/tao-proof/qualification/evidence/positive-v61-498.json`, noted there as "verifier-only ... no settlement or payout"). No proof has advanced a vault head. Nothing is deployed publicly. |
| 9 | Withdrawal payout | Code on `main`, never executed positively | `NativePublicationRedemption.sol` `claim` | Tests are negative controls only, because no accepted head exists ([NATIVE-PUBLICATION-REDEMPTION.md](../contracts/tao-proof/NATIVE-PUBLICATION-REDEMPTION.md)). The 40,000-rao withdrawal in [#31](https://github.com/junhoyeo/ranvier/issues/31) is unpaid. |

Steps 1 to 4 run on the legacy-AptosCoin fixture or the chain-79 test TaoCoin
profile. Steps 5 to 7 run on a different, chain-184 fixture. No single
transaction has travelled from step 1 to step 9.

One inconsistency to be aware of: `proofs/chain184-settlement-draft/README.md`
still opens with "Unbuilt and untested", while STATUS.md and the evidence files
record builds, executions, and one proof of that guest at commit `1d71844`. This
document follows the evidence files.

## Deposits and withdrawals

**Deposit (L1 to L2).**
`NativePublicationInbox.append` accepts TAO from one configured driver address,
forwards it to the vault, requires the vault's native free balance to rise by
exactly that amount, and appends to an ordered **deposit prefix**: a running
SHA-256 digest (domain `ranvier/tao-deposit/v1`) plus a cumulative total. The
same fold exists in Rust (`crates/ranvier-core/src/tao_deposits.rs`).

On the Move side, a private function `0x1::tao_deposit::consume` mints TaoCoin to
the recorded receiver and advances a cursor. It has no public entry point; a host
calls it as a system transaction
(`crates/ranvier-aptos-executor/src/tao_system_dispatch.rs`). The module is
installed only by experimental genesis overlays
(`move-profiles/taocoin-private-deposit-probe`,
`move-profiles/taocoin-combined-experiment`). Minting has been run natively and
in RV64 diagnostics (`proofs/system-deposit`, `proofs/sparse-system-deposit`).
It is not part of the node, and the payment guest rejects deposits.

**Withdrawal (L2 to L1).**
`0x1::tao_withdraw::withdraw` (prototype in `move-profiles/tao-withdraw-prototype`)
burns TaoCoin and emits an event naming a native `AccountId32` beneficiary.
`withdrawal_effects.rs` turns such events into **obligation leaves**; the leaves
of one accepted height form the **outbox**, a Merkle tree whose root and count
are in the statement. After a statement is accepted, `claim` checks a leaf's
inclusion, marks two nullifiers, and calls the Subtensor balance-transfer
precompile. The batch prototype admits exactly one withdrawal, as the last
transaction of a range.

**The vault's accounting rule.** At every accepted boundary: consumed deposits =
minted supply + issued refunds + issued withdrawals. The vault also keeps a
separately funded existential-deposit reserve that no claim can draw.

## Two finality tiers

Proposed in [BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md); not a deployed
protocol.

- **Confirmed.** The sequencer has executed the transaction. This is sequencer
  trust. Steps 1 to 4 above are the closest thing on `main`.
- **Finalized.** A proof covering a range of transactions has been accepted by
  the L1 vault. Only L1 payouts wait for this tier. Not reached on `main`.

The design says deposits are credited only after GRANDPA finality. The inbox on
`main` instead uses a block-count `maturity` on EVM block numbers
(`NativePublicationInbox.publish`). The document for the earlier publication
experiment, [LOCAL-PUBLICATION.md](../contracts/tao-proof/LOCAL-PUBLICATION.md),
says of the same block-number approach "This is not GRANDPA finality".
`qualification/subtensor-grandpa-finality` only captures justifications on a
private chain; nothing on `main` feeds them to the inbox.

## Trust assumptions today

- **Single coordinator.** One process chooses the head. Miner and validator
  check its data, not its freshness. No consensus, no validator set.
- **Verify-once parent assumption.** The guest skips re-verifying Move modules
  that are already in the parent state. That is sound only if the genesis and
  every later module write were verified under one fixed verifier configuration.
  `main` treats this as an assumption: the vault constructor accepts a
  caller-supplied genesis root, and the guest rejects all module writes instead
  of proving publishes ([VERIFY-ONCE.md](design/VERIFY-ONCE.md)).
- **Synthetic fixtures.** The one Groth16 proof uses a synthetic publication and
  predecessor. Genesis states are locally built and not independently audited.
  All assets are unbacked test values.
- **No data availability.** A publication stores a digest of the ordered inputs,
  not the bytes. `BatchAnnouncements.sol` can log bytes but is not connected to
  the vault. Draft work: [#215](https://github.com/junhoyeo/ranvier/pull/215),
  [#217](https://github.com/junhoyeo/ranvier/pull/217).
- **No forced inclusion and no escape hatch.** The statement has a `mode` byte
  (0 normal, 1 forced), but the inbox and settlement both reject anything except
  0. A model lives in `qualification/ordering`; draft contracts are in
  [#219](https://github.com/junhoyeo/ranvier/pull/219) and
  [#221](https://github.com/junhoyeo/ranvier/pull/221).
- **Permissioned intake.** Deposits are gated to one driver address and EVM
  chain ID 42 (a private development chain).
- **Runtime identity.** A contract cannot check which Subtensor runtime is
  executing it ([runtime-compatibility.md](design/runtime-compatibility.md)).
- **Open audit items.** The guest logs an insecure-RNG warning. Some
  historical guest builds used machine-local dependency overlays. [#204](https://github.com/junhoyeo/ranvier/pull/204)
  reconstructs the chain184 overlays from pinned sources for a later build; that
  build is not authenticated by the original proof and is not proof qualification.
  Remaining reproducibility and audit work is tracked in [#197](https://github.com/junhoyeo/ranvier/issues/197).

## The legacy reference subnet model

The original design is a Bittensor subnet: a coordinator fixes order, a miner
executes and signs a receipt plus an execution **hint** (read/write sets grouped
into conflict-free **waves**), and a validator replays the batch, compares every
field, and scores the miner with `u = C * D * (tau / (tau + L))` using latency it
measured itself. The root [README](../README.md) documents it in full.

It lives in `ranvier-core` (reference executor), the `ranvier-node` roles,
`ranvier-worker`, and `python/`. It uses a JSON protocol and a simplified
executor, not the Aptos VM. It shares the role names with the native service but
not the wire format, the state model, or any proof. Its Subtensor code only
encodes unsigned calls and reads state; it cannot submit a transaction. The
[Testnet procedure](testnet-operator.md) for publishing a checkpoint is manual
and, per that document, had not been run with a funded wallet.

How it relates to the rollup: the miner/validator comparison in the native
service is the same idea applied to real Aptos output bytes. In a validity
rollup the proof replaces that comparison for L1 purposes. Whether the subnet
scoring survives as an incentive layer for provers or sequencers is not decided
in any document on `main`.

## Status at a glance

Selected PRs checked on December 6, 2026; the table is not an exhaustive list.

| Area | On `main` | Open PRs | Not started |
| --- | --- | --- | --- |
| Native execution and ledger | Coordinator, miner, validator, SQLite ledger, restart recovery | [#231](https://github.com/junhoyeo/ranvier/pull/231) overlap of preparation; [#214](https://github.com/junhoyeo/ranvier/pull/214) DeFi publish over HTTP | Public networking, multi-coordinator consensus |
| Execution spec and genesis | Chain-79 test TaoCoin profile and execution-spec ID ([taocoin-execution-identity.md](taocoin-execution-identity.md)) | [#230](https://github.com/junhoyeo/ranvier/pull/230) canonical spec v1; [#210](https://github.com/junhoyeo/ranvier/pull/210) reproducible chain-184 genesis | Independent genesis audit |
| Witness capture | Host examples for pinned fixtures | [#216](https://github.com/junhoyeo/ranvier/pull/216) general capture; [#229](https://github.com/junhoyeo/ranvier/pull/229) shared batch entry | Capture inside the running coordinator |
| Guest | Fixed two-transaction payment guest; batch measurement guest; scoped verify-once assumption | [#205](https://github.com/junhoyeo/ranvier/pull/205) publication + withdrawal guest; [#223](https://github.com/junhoyeo/ranvier/pull/223) general output checks; [#224](https://github.com/junhoyeo/ranvier/pull/224), [#236](https://github.com/junhoyeo/ranvier/pull/236) module publishing | A guest for arbitrary transactions; deposits and payments in one proven stream |
| Proving | One local Groth16 proof | [#218](https://github.com/junhoyeo/ranvier/pull/218) provisional v4 proving-work diagnostic and accounting proposal, not active metering | Prover service, batch proofs, recursive aggregation |
| L1 settlement | Statement codec, inbox, settlement, redemption vault; verifier-only acceptance on a private spec-498 chain; proposed 906-byte v3 Rust/Solidity codec ([#270](https://github.com/junhoyeo/ranvier/pull/270)) without guest or proof authority | [#269](https://github.com/junhoyeo/ranvier/pull/269) v3 integration specification; [#272](https://github.com/junhoyeo/ranvier/pull/272) private atomic settlement (both WIP) | A proof-advanced head; any public deployment |
| Deposits | L1 inbox; Move mint prototype; native and RV64 diagnostics | none specific | GRANDPA-anchored deposit finality; permissionless intake |
| Withdrawals | Move burn prototype, outbox derivation, `claim` | #205 above; [#222](https://github.com/junhoyeo/ranvier/pull/222) exit recipients | A paid withdrawal |
| DA, forced inclusion, exits | Ordering model; unverified `BatchAnnouncements` | #215, #217, #219, #221; [#220](https://github.com/junhoyeo/ranvier/pull/220), [#226](https://github.com/junhoyeo/ranvier/pull/226), [#227](https://github.com/junhoyeo/ranvier/pull/227) exit proofs; [#228](https://github.com/junhoyeo/ranvier/pull/228) replay | Integrated escape path |
| DeFi and wallets | Draft CLMM, partial Aave port, typed-action prototype | [#208](https://github.com/junhoyeo/ranvier/pull/208), [#324](https://github.com/junhoyeo/ranvier/pull/324), [archived lab work and active follow-ups (#329)](https://github.com/junhoyeo/ranvier/issues/329) | Audit, deployment, proof-cost qualification |
| Legacy subnet | Reference node, Python package, unsigned Subtensor encoders | none | Live subnet registration, on-chain weights |

Tracking issue for opening the rollup to general use:
[#225](https://github.com/junhoyeo/ranvier/issues/225).

## Glossary

| Term | Meaning in this repository |
| --- | --- |
| rao | Smallest TAO unit. One raw TaoCoin unit is one rao; TaoCoin has nine decimals ([taocoin-execution-identity.md](taocoin-execution-identity.md)). |
| TaoCoin | `0x1::tao_coin::TaoCoin`, the Move gas asset. In every profile on `main` it is an unbacked test asset. |
| Alpha | Subnet alpha, intended as the service-payment asset. On `main` only a local fixture token. |
| 498 (spec 498) | Subtensor runtime spec version 498, the runtime the contracts are tested against, always on a private, network-isolated node ([tao-local-498.md](tao-local-498.md)). "497" is the previous version. |
| chain 42 | EVM chain ID of that private Subtensor development chain. |
| chain79 | Aptos chain ID 79: the local test TaoCoin profile the native ledger accepts (`TEST_TAO_CHAIN_ID` in `crates/ranvier-aptos-executor/src/profile.rs`). |
| chain80, chain81 | Zero-supply genesis boot experiments (`move-profiles/taocoin-zero-candidate`, `taocoin-private-deposit-probe`). |
| chain83 | Aptos chain ID 83: the combined local experiment with deposit mint, withdraw burn, and fee holding (`move-profiles/taocoin-combined-experiment`). |
| chain184 | Aptos chain ID 184: a separate local fixture lineage used by the settlement guests. Its features config has Aptos feature 36 (`AGGREGATOR_V2_DELAYED_FIELDS`) disabled, which the adapter requires (`crates/ranvier-aptos-executor/src/wire/chain184_alpha.rs`). The evidence docs call it "not chain83 relabeled"; this overview did not find one document listing every difference from chain83. Not a deployed network. |
| v7 -> v9 window | Aptos ledger versions of the fixture parent and post state for the two-transaction payment window. |
| window | One committed batch in the native ledger; also the fixed transaction range a guest proves. |
| envelope | Canonical BCS batch: an 8-byte tag (`RVABAT01`, `RVRBAT01`, `RVQBAT01`), build or execution-spec identity, chain ID, parent version, parent root, and the ordered signed transactions. Its SHA3-256 is the statement's `ordered_inputs`. |
| parent (`RVAPAR01`) | A fully materialized state snapshot used as execution input. |
| witness | Usually the **sparse witness**: state rows (key, value, Aptos sparse Merkle proof, sibling preimages) authenticated against the parent root, so the guest needs only the state it touches. A separate **deposit witness** carries deposit records (`crates/ranvier-core/src/tao_deposit_witness.rs`). |
| statement | The 808-byte canonical record a proof commits to: identities, predecessor, counts, pre/post roots, old/new boundary, outbox ([tao-proof-binding.md](design/tao-proof-binding.md)). |
| boundary (`TaoBoundary`) | Reserve accounting at a state: consumed-deposit cursor, TaoCoin supply, cumulative issued withdrawals and refunds, fee and escrow counters. |
| publication | A record written on L1 by `NativePublicationInbox.publish` before proving. It freezes the ordered-input digest, predecessor head, epoch, deposit counts, block, timestamp, and cutoff. Its hash is the publication ID. |
| publication-v2 public values | The 873 bytes the verifier checks: a domain tag, the publication ID, and the statement. |
| accepted head / predecessor | The digest of the last statement the vault accepted; each new statement must name it. |
| instance | A 32-byte identifier binding a statement to one vault deployment. |
| vkey | The SP1 program verification key the vault pins. Changing the guest changes it. |
| execution spec, fee policy | 32-byte identifiers of the exact VM configuration and fee rules a proof claims to have used. |
| outbox | Merkle tree of obligation leaves (withdrawals, deposit refunds) issued at one accepted height. |
| obligation leaf | One payable entry: kind, amount, native beneficiary, intent ID. |
| nullifier | Mark that a leaf position or intent has been paid, to prevent a second claim. |
| verify-once | Verifying a Move module's bytecode once and trusting that result in later executions, instead of re-verifying inside every proof. See trust assumptions. |
| warm / cold | With / without the verify-once cache pre-filled. |
| kept abort | A transaction that fails in Move but is still recorded: it pays gas and advances the version. A `Discard` is not recorded and invalidates a batch. |
| RV64 steps | Instructions the SP1 executor ran for a guest. Not proof time. |
| PGU | SP1 "proving gas units": the SDK's normalized gas estimate from local execution (`report.gas()`), described in [BATCH-PROFILE.md](design/BATCH-PROFILE.md). Not proof time or cost. |
| Groth16 | The final, small proof format the EVM verifier checks. |
| born-pinned pair | The vault deploys its own inbox in its constructor and each pins the other's address and code hash. |
| ED reserve | Existential-deposit reserve: a small balance the vault's native account must keep to stay alive. |
| manual seal | A private chain that produces blocks on command. It has no consensus finality. |
| GRANDPA | Subtensor's finality gadget. |
| qualification | A local experiment that checks one narrow property. In this repository it never means "approved for funds". |
| value-free | Uses no real assets. |
| strict-zero genesis | A genesis in which TaoCoin supply starts at zero, so supply can only come from deposits. |
| hint, wave | Legacy model: the miner's read/write sets and the conflict-free groups a validator replays in parallel. |
| confirmed, finalized | The two tiers above. |

Additional terminology and unresolved references:

- **v3** has a proposed 906-byte transition codec on `main` ([#270](https://github.com/junhoyeo/ranvier/pull/270)). The codec alone does not authorize a guest, verifier, vault, or proof. The broader integration remains work in progress in #269 and #272; other uses such as "v3 forced queue" are proposals.
- **"#182 payment execution spec"**. The guest README names an execution-spec
  hash by PR number; this document did not find a description of what that spec
  contains beyond the hash.
- Document titles and PR numbers are used across the tree as names for fixtures
  (for example "#133 retained chain"). Where a doc cites one, follow the link to
  that PR; this overview does not resolve them all.
