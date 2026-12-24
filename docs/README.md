# Ranvier documentation index

One line per document. Almost every document below describes a local experiment
or a proposal; none describes a public deployment. Each one states its own
limits in its first paragraph, and those limits take precedence over the
summaries here.

## Start here

| Document | What it is |
| --- | --- |
| [Root README](../README.md) | Project summary, the legacy subnet model, and how to run the native payment check. |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Historical December 6 component and transaction-lifecycle map, PR states and glossary. |
| [Proof subnet](../python/ranvier/subnet/README.md) | How miners prove the market's batches, how they are paid, and how to rehearse it on a local Bittensor chain. |
| [STATUS.md](STATUS.md) | Later private-chain settlement records, followed by the December 6 measurements and draft status. |
| [Proposed DeFi audit scope](audit/DEFI-REVIEW-BASELINE.md) | Pinned application, execution and settlement inputs for owner review; not a commissioned audit. |

## Architecture and design

Proposals and specifications. "Design" here means not deployed.

| Document | What it is |
| --- | --- |
| [design/tao-proof-binding.md](design/tao-proof-binding.md) | The frozen 808-byte statement, boundary, outbox leaf, and the admission checks the L1 contract runs. |
| [design/BATCHED-SETTLEMENT.md](design/BATCHED-SETTLEMENT.md) | Confirmed and finalized tiers, proving a range of transactions in one proof, and batch guest step counts. |
| [design/BATCH-PROFILE.md](design/BATCH-PROFILE.md) | Where the batch guest spends its RV64 steps, and what PGU means. |
| [design/VERIFY-ONCE.md](design/VERIFY-ONCE.md) | What must hold before Move modules can be verified once instead of in every proof. |
| [design/native-alpha-settlement.md](design/native-alpha-settlement.md) | Early plan for settling subnet alpha natively; sets the workstreams the repository followed. |
| [design/qualification-v2.md](design/qualification-v2.md) | Draft v2 wire encoding and a small owner-liability model. |
| [design/runtime-v3/PLAN.md](design/runtime-v3/PLAN.md) | Proposed normal-node v3 execution, proof scheduling, settlement, finality and restart architecture; includes [component status/adapters](design/runtime-v3/COMPONENTS.md), SQL sketch and upstream references. |
| [design/runtime-compatibility.md](design/runtime-compatibility.md) | Why a contract cannot check the Subtensor runtime it runs on, and the resulting restrictions. |
| [design/tao-fee-reconciliation.md](design/tao-fee-reconciliation.md) | Offline accounting experiment for gas fees and storage deposits. |
| [design/tao-local-system-dispatch.md](design/tao-local-system-dispatch.md) | Minting deposits through a Move system call, run locally. |
| [design/defi-local-publish-profile.md](design/defi-local-publish-profile.md) | Transaction size and gas when publishing a large Move package in chunks. |
| [design/ETHEREUM-TYPED-ACTIONS.md](design/ETHEREUM-TYPED-ACTIONS.md) | Proposal for authorizing Move actions with an Ethereum wallet (EIP-712). |
| [alpha-custody.md](alpha-custody.md) | What the `AlphaStake` library can and cannot do with staked alpha. |
| [taocoin-execution-identity.md](taocoin-execution-identity.md) | How the test TaoCoin profile is identified: execution spec, framework digest, fee policy. |
| [taocoin-source-audit.md](taocoin-source-audit.md) | Where the Aptos code assumes AptosCoin, and what the TaoCoin profile changes. |
| [bittensor-payment-comparison.md](bittensor-payment-comparison.md) | Ranvier compared with Gamma and x402 as ways to pay for Bittensor services. |
| [clean-room/clmm-tick-math-interface.md](clean-room/clmm-tick-math-interface.md) | Interface specification used for the independent CLMM tick-math implementation. |
| [../CLEAN-ROOM.md](../CLEAN-ROOM.md) | Licensing and provenance note for that tick-math implementation. |
| [../contracts/tao-proof/README.md](../contracts/tao-proof/README.md) | Layout of the L1 settlement contracts and what blocks funded activation. |
| [../contracts/tao-proof/NATIVE-PUBLICATION-REDEMPTION.md](../contracts/tao-proof/NATIVE-PUBLICATION-REDEMPTION.md) | The vault: inbox pairing, reserves, the `claim` path. |
| [../contracts/tao-proof/NATIVE-PUBLICATION-SETTLEMENT.md](../contracts/tao-proof/NATIVE-PUBLICATION-SETTLEMENT.md) | How a stored publication is bound to proof admission. |
| [../contracts/tao-proof/LOCAL-PUBLICATION.md](../contracts/tao-proof/LOCAL-PUBLICATION.md) | The publication ID encoding and the earlier historical-prefix experiment. |
| [../contracts/tao-proof/SP1-VERSION-CONTROL.md](../contracts/tao-proof/SP1-VERSION-CONTROL.md) | Which SP1 verifier versions are pinned and how the pins are checked. |
| [../contracts/rollup/README.md](../contracts/rollup/README.md) | `BatchAnnouncements`: the v1 wire format for unverified batch announcements. |

Two scripts sit beside the design documents:
[design/check_normal_liabilities.py](design/check_normal_liabilities.py) and
[design/check_runtime_compatibility.py](design/check_runtime_compatibility.py).
They are bounded model checks for `native-alpha-settlement.md` and
`runtime-compatibility.md`.

## Operator guides

How to run something yourself. All of these are local unless stated.

| Document | What it is |
| --- | --- |
| [../crates/ranvier-node/NATIVE_HTTP.md](../crates/ranvier-node/NATIVE_HTTP.md) | Run the coordinator, miner, and validator as three loopback processes. |
| [../crates/ranvier-node/NATIVE_LEDGER.md](../crates/ranvier-node/NATIVE_LEDGER.md) | Initialize, inspect, and recover the SQLite ledger. |
| [../crates/ranvier-node/NATIVE_EXECUTION.md](../crates/ranvier-node/NATIVE_EXECUTION.md) | Execute and benchmark a signed batch without a ledger. |
| [testnet-operator.md](testnet-operator.md) | Manual procedure for publishing a legacy checkpoint on Bittensor Testnet. |
| [tao-local-498.md](tao-local-498.md) | Run the TAO precision and custody fixture on a private spec-498 node. |
| [../move/README.md](../move/README.md) | Compile and test the payment vault and the `agent_pay` script. |
| [../python/EXECUTE-AUTH.md](../python/EXECUTE-AUTH.md) | Request signing for the legacy miner's `/v1/execute` endpoint. |
| [../contracts/tao-proof/qualification/README.md](../contracts/tao-proof/qualification/README.md) | Capture a publication on a private spec-498 chain. |
| [../contracts/tao-proof/qualification/PAIRED-HISTORY.md](../contracts/tao-proof/qualification/PAIRED-HISTORY.md) | Deploy the inbox and vault pair on a private chain and drive one deposit history through it. |

## Measurements and evidence

Recorded results. Each is tied to a commit and a fixture; later changes may
supersede it.

### Benchmarks

| Document | What it is |
| --- | --- |
| [benchmarks/aptos-node.md](benchmarks/aptos-node.md) | Sequential versus Block-STM execution in memory ([raw data](benchmarks/aptos-node-m1-max.json)). |
| [benchmarks/durable-native-ledger/README.md](benchmarks/durable-native-ledger/README.md) | Payments through the SQLite ledger and the three signed services. |

### Proofs and guests

| Document | What it is |
| --- | --- |
| [evidence/payment-groth16-1d71844.md](evidence/payment-groth16-1d71844.md) | The one local Groth16 proof of the chain184 payment guest. |
| [evidence/payment-core-proof-1d71844.md](evidence/payment-core-proof-1d71844.md) | The earlier core (uncompressed) proof of the same guest. |
| [evidence/sp1-guest-dependency.md](evidence/sp1-guest-dependency.md) | Early finding on which dependencies blocked building the VM for SP1 RV64. |
| [evidence/native-delayed-field-exchange/README.md](evidence/native-delayed-field-exchange/README.md) | Native traces of Aptos delayed-field exchange across two runs. |
| [evidence/concurrent-supply-renaming/README.md](evidence/concurrent-supply-renaming/README.md) | Conditional argument that renaming delayed-field IDs preserves a supply transition. |

### chain184 and chain83 fixtures

| Document | What it is |
| --- | --- |
| [evidence/chain184-sparse-signed-native.md](evidence/chain184-sparse-signed-native.md) | The two-transaction chain184 block replayed over a sparse witness. |
| [evidence/chain184-alpha-native-projection.md](evidence/chain184-alpha-native-projection.md) | Fees, storage, and Alpha effects observed in that chain184 window. |
| [evidence/chain83-local-envelope.md](evidence/chain83-local-envelope.md) | The `RVQBAT01` envelope and execution-spec identity for chain83. |
| [evidence/chain83-alpha-envelope-binding.md](evidence/chain83-alpha-envelope-binding.md) | Binding chain83 Alpha execution to that envelope. |
| [evidence/chain83-alpha-native-bridge.md](evidence/chain83-alpha-native-bridge.md) | Native execution of the chain83 payment window. |
| [evidence/chain83-deposit-witness.md](evidence/chain83-deposit-witness.md) | The deposit witness vector and its native differential. |
| [evidence/chain83-sparse-deposit.md](evidence/chain83-sparse-deposit.md) | Deposit minting over sparse state, with the sparse-proof caveats. |
| [combined-alpha-qualification.md](combined-alpha-qualification.md) | Record of the combined deposit and sponsored-payment run on chain 83. |
| [evidence/alpha-effects-fixture.md](evidence/alpha-effects-fixture.md) | Candidate encoding for the statement's `alpha_effects` field. |

### Subtensor runtime (spec 497 and 498)

JSON records of runs against Subtensor runtimes. The `tao-*-498.json` files come
from private, network-isolated nodes.

| File | What it records |
| --- | --- |
| [evidence/tao-local-498.json](evidence/tao-local-498.json) | The run described in `tao-local-498.md`. |
| [evidence/tao-ordered-inbox-498.json](evidence/tao-ordered-inbox-498.json), [evidence/tao-forwarded-inbox-498.json](evidence/tao-forwarded-inbox-498.json) | Ordered and forwarded inbox fixtures. |
| [evidence/tao-loop-deposits-498.json](evidence/tao-loop-deposits-498.json), [evidence/tao-loop-live-498.json](evidence/tao-loop-live-498.json), [evidence/tao-loop-live-readback-498.json](evidence/tao-loop-live-readback-498.json) | Two deposits on a retained private chain and their independent readback. |
| [evidence/tao-native-account-success-498.json](evidence/tao-native-account-success-498.json), [evidence/tao-native-account-fraction-498.json](evidence/tao-native-account-fraction-498.json), [evidence/tao-native-account-rollback-498.json](evidence/tao-native-account-rollback-498.json) | Native `AccountId32` transfer cases. |
| [evidence/tao-native-subcall-rollback-498.json](evidence/tao-native-subcall-rollback-498.json) | Rollback of a native transfer inside a reverted subcall. |
| [evidence/tao-live-vault-claim-reject-498.json](evidence/tao-live-vault-claim-reject-498.json) | A claim attempt against a fixture vault on a private chain, with balances before and after. |
| [evidence/alpha-runtime-2026-12-02.json](evidence/alpha-runtime-2026-12-02.json), [evidence/alpha-settlement-runtime-2026-12-03.json](evidence/alpha-settlement-runtime-2026-12-03.json) | Read-only Testnet observations at spec 497 and 498. |
| [evidence/alpha-runtime-identity-private-v498.json](evidence/alpha-runtime-identity-private-v498.json), [evidence/alpha-runtime-upgrade-private-497-498.json](evidence/alpha-runtime-upgrade-private-497-498.json) | Runtime identity and upgrade checks on a private node. |

The contract-side explanations of these runs are in `contracts/tao-local/`:
[ORDERED-INBOX](../contracts/tao-local/ORDERED-INBOX.md),
[FORWARDED-INBOX](../contracts/tao-local/FORWARDED-INBOX.md),
[LOOP-DEPOSITS](../contracts/tao-local/LOOP-DEPOSITS.md),
[NATIVE-ACCOUNT-TRANSPORT](../contracts/tao-local/NATIVE-ACCOUNT-TRANSPORT.md),
[NATIVE-SUBCALL-ROLLBACK](../contracts/tao-local/NATIVE-SUBCALL-ROLLBACK.md),
[ABSTRACT-CLAIMS](../contracts/tao-local/ABSTRACT-CLAIMS.md). Verifier and
publication captures are under
[contracts/tao-proof/qualification/evidence](../contracts/tao-proof/qualification/evidence/README.md).

### DeFi

| Document | What it is |
| --- | --- |
| [evidence/clmm-execution-profile/README.md](evidence/clmm-execution-profile/README.md) | Gas and execution profile of the draft CLMM on a local VM. |
| [evidence/clmm-tick-comparison/README.md](evidence/clmm-tick-comparison/README.md) | Black-box comparison of two tick-math implementations. |

## Per-directory guides

| Directory | Guide | Covers |
| --- | --- | --- |
| `crates/ranvier-node` | [NATIVE_HTTP](../crates/ranvier-node/NATIVE_HTTP.md), [NATIVE_LEDGER](../crates/ranvier-node/NATIVE_LEDGER.md), [NATIVE_EXECUTION](../crates/ranvier-node/NATIVE_EXECUTION.md) | The native service, its ledger, and offline execution. |
| `crates/ranvier-aptos-executor` | [README](../crates/ranvier-aptos-executor/README.md), [DIRECT_EXECUTION](../crates/ranvier-aptos-executor/DIRECT_EXECUTION.md) | Building the Aptos VM adapter; why direct VM execution differs from the block executor. |
| `proofs/` | Per-guest READMEs | SP1 guests and hosts. Most subdirectories also have a README. |
| `contracts/` | Per-package READMEs | Solidity packages. See also the `tao-proof` and `rollup` documents above. |
| `tools/` | Per-tool documentation | Fixture generators, materializers, and acceptance drivers. |
| `move/` | [README](../move/README.md) | The payment vault package. |
| `move-profiles/` | one README per profile, for example [taocoin-local-test](../move-profiles/taocoin-local-test/README.md) and [taocoin-combined-experiment](../move-profiles/taocoin-combined-experiment/README.md) | Local genesis variants and prototype Move modules. |
| `move-packages/ranvier-clmm` | [README](../move-packages/ranvier-clmm/README.md) | Draft concentrated-liquidity AMM. |
| `move-vendor/aave` | [README](../move-vendor/aave/README.md) | Incomplete local Aave port. |
| `qualification/` | [sp1-groth16](../qualification/sp1-groth16/README.md), [subtensor-trie-proof](../qualification/subtensor-trie-proof/README.md), [subtensor-grandpa-finality](../qualification/subtensor-grandpa-finality/README.md), [ordering](../qualification/ordering/README.md), [chain184-batch](../qualification/chain184-batch/README.md) | Standalone checks of one property each. |
| `fixtures/` | READMEs in [chain184-payment-envelope](../fixtures/chain184-payment-envelope/README.md), [chain83-local-envelope](../fixtures/chain83-local-envelope/README.md), [chain83-deposit-witness](../fixtures/chain83-deposit-witness/README.md), [tao-sponsored](../fixtures/tao-sponsored/README.md), [tao-sponsored-vectors](../fixtures/tao-sponsored-vectors/README.md), [tao-withdraw-linear](../fixtures/tao-withdraw-linear/README.md) | Committed vectors and how to verify them. |
| `examples/typed-actions` | [README](../examples/typed-actions/README.md) | Offline EIP-712 typed-action vector. |

## Licensing

[LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).
