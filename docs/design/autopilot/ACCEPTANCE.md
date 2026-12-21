<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Ranvier Autopilot acceptance and release evidence

[Plan](README.md) · [Transactions](TRANSACTIONS.md) · [Deployment](DEPLOYMENT.md)

This is the verification contract for the complete product: a wallet owner signs
a bounded mandate, a relayer transports actions without gaining custody, Move
enforces the mandate and owns the strategy assets, the v3 pipeline proves the
result, Subtensor EVM admits the proof, and the owner can recover value without
the agent or operator. Passing one layer never relabels the next layer as passed.
There is no calendar deadline; release advances only when its evidence is
reproducible.

## Claims and fixed first scenario

The first qualified market is a laboratory tUSDC/tBTC route: tUSDC has 6
decimals, tBTC has 8, the reference price is 80,000 tUSDC per tBTC, the mandate
budget is 1,000 tUSDC, the per-action cap is 100 tUSDC, and maximum slippage is
50 basis points. A 100 tUSDC exact-input request has gross reference output
125,000 sats and therefore a wallet-visible, integer-rounded minimum output
`ceil(125000 * 9950 / 10000) = 124375` sats. Acceptance checks
`actual_output >= 124375`; it does not assume an exact fill. A prompt-injected
500 tUSDC request must be rejected by Move because it exceeds the 100 tUSDC cap.

The owner signature is a scoped EIP-712 mandate or action permit. It is
independent of the Ed25519 transaction signature used by a sponsor/relayer to
transport the Move transaction. Existing typed actions already bind the wallet,
Move account, instance, chain, pool, asset, gas limit, expiry and Aptos digest
([`eip712.rs`](../../../crates/ranvier-core/src/eip712.rs#L106)); the successor
schema must additionally bind the complete policy, mandate ID, replay domain,
package/profile identity and exit authority. The agent, relayer, prover, subnet
miner and operator have no withdrawal or exit authority.

## Deterministic component gates

### Authorization and policy

Golden vectors must be reproduced independently in TypeScript, Rust and Move.
Each field mutation—wallet, chain, vault, agent, package hash, protocol, pool,
asset, amount, min-output, budget, cap, expiry, nonce, fee sponsor and exit
recipient—must reject. Tests cover high-`s`, malformed `v`, wrong domain,
cross-instance replay, consumed permit, reordered bytes, exact-expiry equality
and concurrent attempts to consume the same nonce. A relayer may change only
fields explicitly excluded from the owner's signed intent; otherwise the vault
rejects.

Property tests generate action sequences and assert:

- total authorized spend never exceeds the 1,000 tUSDC budget;
- each successful action is at most 100 tUSDC and updates one replay cell;
- revoke prevents every later agent action but preserves owner exit;
- expiry uses authenticated rollup time, never host wall time;
- unsupported protocol/function/asset combinations cannot obtain a vault signer;
- an abort produces no success receipt or policy accounting mutation.

A kept Move abort may still charge the outer transaction sender's gas. Tests
therefore assert unchanged vault assets, mandate usage and success-event count,
while separately accounting for a possible sponsor fee. “Balance unchanged”
must never mean that the transport account necessarily paid zero.

### Strategy-vault and market invariants

Move unit and model tests cover vault creation, funding, owner-only exit,
grant/revoke, the 100 tUSDC swap, the blocked 500 tUSDC request, min-output,
deadline, malformed pool identity, frozen/dispatchable assets, balance
conservation and rollback after failures at every external-call boundary.
Existing CLMM code already enforces a price limit, full fill and output limit
before returning ([`pool.move`](../../../move-packages/ranvier-clmm/sources/pool.move#L264));
the vault tests prove the owner-signed policy is the source of those arguments.

The first integration publishes fresh test assets and packages, creates a pool
at the intended identity and price, funds one isolated vault, and executes
ordinary signed calls through the durable ledger. It compares all transaction
outputs, final state and receipts with independent native execution. Reuse the
existing acceptance shape. First generate the fresh signed CLMM export using the [CI recipe](../../../.github/workflows/verify.yml#L297) with Rust 1.97.1 and Aptos CLI 7.11.1. Then, for the baseline with the default Cargo target directory:

```sh
cargo +1.97.1 build --locked -p ranvier-node --features aptos-backend --bins
python3 tools/native_defi_acceptance.py target/debug/ranvier-native-http /absolute/path/to/new-export
```

That gate is only local native execution, as its own design states
([`native-defi-publication-test.md`](../native-defi-publication-test.md#L15)).
The successor suite adds the strategy vault, clock/prologue, EIP-712 permit,
blocked action, revoke and exit transactions. Aave gates follow only after real
reserve, aToken/debt-token, interest, oracle freshness/confidence, liquidation
and unwind tests replace the coordinator mock.

## Proof, settlement and custody gates

Keep the existing v3 fixture byte-for-byte as a regression baseline: native and
RV64 child public values remain 906 bytes, and aggregate public values remain
1041 bytes ([`issues-283-296-integration.md`](../../evidence/issues-283-296-integration.md#L174)).
Do not mutate that fixture to make Autopilot pass. Create and qualify a successor
profile that explicitly commits its authenticated clock, EIP-712 verifier,
strategy packages, asset registry, accounting, proving-cost rules and exit
layout.

For each admitted success and kept-abort vector, compare full native execution, sparse
replay and RV64 public bytes. Then generate a real compressed child and Groth16
aggregate, verify with the pinned SDK and deployed verifier, and reject altered
proof, public byte, VK, envelope, child order, predecessor, output root and DA
bytes. The normal API must atomically persist the state transition, exact
witness/input and proof job; kill/restart tests at every commit boundary prove
that none can exist without the others. Existing runtime phases R1–R8 supply the
baseline fault matrix ([`runtime-v3/PLAN.md`](../runtime-v3/PLAN.md#L769)).

The private-chain end-to-end gate starts with browser wallet signing and ends
with independently authenticated withdrawal:

1. Deposit backed test assets, submit the mandate, and execute the 100 tUSDC
   swap through the normal API.
2. Produce and aggregate the exact child proof; submit it once through the
   journaled signer lane.
3. Authenticate inclusion and finality with the stored GRANDPA justification,
   Frontier receipt and required storage proofs.
4. Build a permissionless owner claim/exit package, stop every Ranvier service,
   and recover the correct assets using public data and owner authority alone. Repeat with no prebuilt package: restore from public data on a clean machine after operator loss. Independently trigger forced inclusion, then test overdue-queue and successor inactivity escape.

The current contract only covers native TAO custody and a narrow direct-exit
layout ([`v3-settlement/README.md`](../../../contracts/v3-settlement/README.md#L29)).
Require distinct release evidence for every [profile](README.md#release-by-recoverable-position-type). **SWAP_FREE** needs backing, redemption, frozen user and sole maker recovery, and negative tests for every route that could create LP, debt or share rights outside its fixed seed. It does not wait for Aave. **CLMM_LP** must recover open liquidity and fees. **LENDING_SUPPLY** must settle indexed claims with borrowing disabled. **LENDING_BORROW** must additionally net collateral/debt through price failure and insolvency. **COMPOSED** must prove the union without duplicate underlying claims. Every profile must handle paused protocols, stale oracles, insufficient backing, failed payouts, duplicate claims and operator disappearance. A proof that funds exist is not proof that they are transferable.

Additional promotion tests: create the SWAP_FREE bootstrap position exactly once. Prove transfer, unsolicited expansion, direct collection and public modify paths cannot grant additional claims. Submit the old permit, transaction and proof to every successor and cross-profile deployment; all must reject. Interrupt migration before and after each debit, claim and credit. The old right survives until irrevocably reconciled, with no point where the same unit is redeemable twice.

## Subnet, performance and economic acceptance

Subnet jobs bind profile/VK, exact input head, witness/output/proof commitments,
deadline, price and miner identity. Invalid output or proof scores zero.
Validators reproduce deterministic sampling, verify artifacts and compare
native/RV64 results before latency or cost affects score. Localnet and public
testnet gates cover miner replacement, validator disagreement, commit/reveal
weight scheduling, replay, withholding, corrupted artifacts and version skew.
Subnet weights never authorize custody or settlement.

Measure 1- and 10-trade batches and concurrent 2/8/32/64-vault workloads. Report p50/p95/p99
ingress-to-executed, proof latency, finality lag, witness bytes, peak RSS,
proving units, settlement gas, availability and cost per finalized action.
Shared-pool conflicts are reported separately from isolated-vault state. There
is no throughput claim until repeated cold and warm runs publish raw evidence.

Strategy evaluation reports net return after swap impact, LP loss, lending
interest, liquidations, gas, proving, relayer and subnet fees against a
predeclared passive benchmark over identical prices and deposits. A profitable
fixture is not an investment-performance claim.

## UI, observability and release decision

Browser automation covers connect, typed-data review, grant, normal trade,
three injected attacks, receipt verification, revoke, relayer outage and
permissionless exit in English and Korean at desktop/mobile widths. The UI must
label local simulation, native execution, proven, included, finalized and paid
as distinct states; failed or stale evidence cannot display a green proof.

Every accepted action has correlated mandate, transaction, execution, proof,
aggregate, L1 and finality IDs. Metrics and alerts cover queue age, proof lease,
anchor expiry, root divergence, invalid miner results, backing/reserve deficits,
oracle staleness, finality lag and claim failures. Logs never contain private
keys, full signatures or unredacted user secrets.

Release evidence is a signed manifest containing source/toolchain/deployment
digests, reproducible genesis and package bytes, contract addresses/code hashes,
ELF/VKs, test reports, raw benchmark data, finality bundles, custody
reconciliation, disaster-recovery transcript and independent audit findings.
Run the existing baseline suites first:

```sh
cargo test --locked --workspace
forge test --root contracts/v3-settlement
python3 tools/generate_v3_aggregate_vectors.py --check
```

The future funded-release gate additionally requires zero unresolved critical
or high audit findings, reproducible deployments, independent validators, a
successful operator-offline exit rehearsal, 100% asset/liability reconciliation
and no false-positive finalized/paid status under the full fault suite. A
release stops at the highest layer whose evidence passed; no lower-layer success
waives the next gate.
