# Ranvier

Ranvier executes signed Move payments under scoped spending grants. Its local native service runs a coordinator with a durable SQLite ledger, a Block-STM miner, and an independent serial validator. The Rust and Python reference models remain available for protocol and incentive experiments. A local receipt is not a Bittensor settlement or a withdrawal claim. **Do not deposit TAO or subnet alpha into this prototype.**

To run the real payment flow, start with the [native process guide](crates/ranvier-node/NATIVE_HTTP.md). The [ledger guide](crates/ranvier-node/NATIVE_LEDGER.md) covers initialization, receipt history, and recovery. The [native execution guide](crates/ranvier-node/NATIVE_EXECUTION.md) describes standalone VM execution without a canonical ledger.

## Gas and service assets

Ranvier's new local framework profile separates two balances. **Test TaoCoin** (`0x1::tao_coin::TaoCoin`) is gas: 9 decimals, one raw unit per test rao. Represented Alpha is the service-payment denomination in the design; a local fixture token is not a claim on native subnet stake. A gas payer can sponsor an agent without receiving control over its service-payment grant.

The test profile and legacy AptosCoin fixture are different native genesis states, not display aliases. See [execution identity](docs/taocoin-execution-identity.md) and [framework build and custody limits](move-profiles/taocoin-local-test/README.md). The checked-in older measurements still describe test AptosCoin, not TaoCoin performance. No local balance is redeemable TAO or Alpha on Subtensor.

## Implementation status

See [current status and draft work](docs/STATUS.md) for settlement measurements, DeFi proposals, verification limits, and open settlement items.

| Component | What the implementation does | What this does not establish |
| --- | --- | --- |
| Native ledger and services | The native build executes signed Aptos transactions in process. The coordinator compares miner, validator, and local VM results before it commits state, receipt, ordered batch and head in one SQLite transaction. | The configured local coordinator chooses the head. There is no public consensus or L1 validity proof. |
| Worker and Python | `ranvier-worker` exposes the reference executor over JSON-RPC on stdio. The Python package also provides orchestration and reference execution. | Agreement on shared fixtures tests the model. It is not a proof of VM equivalence. |
| Move and Aptos | The vault and payment script compile against the pinned Aptos framework. Signed calls have been compared at one and multiple VM workers, including kept aborts. | Default reference builds do not exercise Block-STM. Use `--features aptos-backend` for the native path. |
| Subtensor | The Rust node archives actual local checkpoints. Its read-only HTTP client cannot submit transactions. Unsigned encoders are tested against [finalized Testnet metadata](https://github.com/junhoyeo/ranvier/issues/4#issuecomment-7351588663). | Local checkpoints and submission hashes do not prove inclusion or finality. A live result requires a network, NetUID, finalized block and storage readback. |
| Custody and exits | The Move source defines spending controls for assets in an Aptos vault. | It provides no TAO escrow, enforceable withdrawal claim, forced inclusion or terminal exit on Subtensor. |

## Architecture

**Native service:** a signed submitter sends an ordered batch to the coordinator. The coordinator supplies its authenticated parent snapshot to the miner and validator. Only the coordinator writes the ledger. A retry with the original key, parent and signed bytes returns the original receipt after a restart. This service uses separate processes, real loopback HTTP and local test assets; it does not connect to a public chain.

**Reference service:** the four roles and diagram below describe the JSON reference protocol, not the native BCS/SQLite protocol.

    +----------------------------------------------------------------------+
    |                          ranvier-node                                |
    |                                                                      |
    |  coordinator  ------>  miner  ------>  validator  ------>  archive   |
    |  ordering              execution       replay and          content    |
    |  canonical head        attestation     scoring             addressed  |
    |        |                    |               |                          |
    |        |          signed HTTP transport     |                          |
    |        +--------------------+---------------+                          |
    |                             |                                          |
    |                    Unsigned Subtensor call encoding                   |
    +----------------------------------------------------------------------+
                                  |
                                  v
                     Local checkpoint archive

The execution boundary is a trait. `ExecutionBackend` takes a manifest, a state
snapshot, and a mode, and returns an execution outcome. `InProcessBackend`
implements it by calling `ranvier-core` directly through an `Arc`, so a batch never
crosses a process boundary and never pays for JSON serialization between the
coordinator and the executor. The default backend runs reference algorithms. The `parallel_only` execution mode and the validator's threaded hinted replay are distinct paths; neither invokes Aptos Block-STM.

Each role uses a local archive. A party with the manifest, parent snapshot and receipt can replay a batch. Posting a digest does not make those bytes available to other parties. The miner signs the manifest and result digests. This attestation is distinct from a user's transaction signature, subnet registration or L1 proof.

### Roles

- The coordinator fixes transaction order, compiles the immutable manifest, owns the
  canonical head, and runs the serial baseline. It is the only writer.
- The miner executes the manifest, signs an attestation over the input digest and the
  output digest, publishes an execution hint, and serves the signed receipt.
- The validator replays the batch, compares every semantic field, scores the miner
  with the bounded latency utility, and archives the checkpoint without submitting a transaction.
- The benchmark measures the same batch through every path in one process.

## Parallel hinted replay

A receipt says what a batch produced. A hint says how the batch can be rebuilt
without replaying it one transaction at a time.

The miner executes the batch with a traced pass and publishes an `ExecutionHint`
next to the receipt. The hint carries the read and write key set of every
transaction and a partition of the transaction indices into waves. For each
transaction the wave number is one more than the highest wave of any earlier
transaction it conflicts with, where a conflict is a read against a write, a write
against a read, or two writes of the same key. That rule gives two properties at
once: every wave is internally conflict free, and every dependency points from an
earlier wave to a later one.

A validator that replays in parallel checks the hint three ways:

1. Structurally, before spending replay work. The hint must cover every index
   exactly once, it must be bound to the receipt digests, and its own key sets must
   agree with its waves.
2. Empirically, while replaying. Each wave member executes against the wave input
   state and reports the keys it actually read and wrote, and the validator refuses
   a wave whose observed sets conflict.
3. Semantically, after replaying. The reconstructed receipt must match the miner
   receipt on status, abort code, state writes, events, gas, sequence numbers, total
   gas, and the final state root.

Waves can run across worker threads with one state update per wave. A narrow wave runs on the calling thread. Comparing a hinted replay against an independent serial execution tests whether the schedule preserved transaction order. A check for conflicts within a wave alone does not establish that property.

Parallel replay pays off where the schedule has width. With the current workload
generator the width is bounded by the number of distinct senders, because two
transactions from one account always conflict on the sequence key. The benchmark
reports the measured result per profile, including the profiles where serial replay
is still faster.

## Measured latency and rewards

A receipt carries the latency the miner claims. The validator never uses that claim.

The validator measures the exchange itself, from handing the batch to the miner to
receiving the verified receipt, and scores with that measurement. The claimed value
is copied into the score for audit and never enters the utility. A miner that
reports an implausibly small latency gains nothing.

Utility follows the proposal:

    u = C * D * (tau / (tau + L))

where `C` is exact correctness, `D` is deadline compliance, `L` is the latency the
validator measured in milliseconds, and `tau` is the latency at which a correct
miner earns half of the maximum utility. A timeout counts as a deadline failure, so
dropping a hard batch never improves a score.

## Bounded spend payment vault

The Move module `ranvier::payment_vault` holds custody in a `Vault<CoinType>`
resource owned by the depositor. An owner issues a `SpendCapability` to an agent with
five controls.

- A recipient allowlist checked on every payment.
- A cumulative budget that is deducted from a shared state, so a batch of payments
  cannot exceed the total.
- An expiration timestamp compared against the chain clock.
- A nonce window with a per capability nonce table, so each nonce is used once and a
  replayed script aborts with `E_NONCE_REPLAY`.
- A revocation flag that takes effect immediately.

`move/scripts/agent_pay.move` calls `execute_payment`, which checks the grant and transfers funds to the recipient inside the module. The script bytecode is reusable; the nonce belongs to the grant. A grant limits what the signer can spend from this vault. It does not determine whether an allowed payment matches the owner’s intent.

The module emits `PaymentExecuted` with `event::emit`. This removes the shared publisher event handle. It does not imply that payments from independent vaults have disjoint VM write sets.

The funding API has two forms. `fund_vault_coin` accepts an already withdrawn
`Coin<CoinType>` and merges it into the named vault, which composes with swaps and
coin splits. `fund_vault` withdraws from the signer balance and funds the named
vault in one call, which lets an operational account top up a treasury vault.

`renew_capability` replaces the terms of an existing capability after expiration,
revocation, or budget exhaustion. The owner assigns a fresh capability ID to the same agent,
resets the spent budget and grants a new nonce window. Payments naming the old ID are rejected. Renewal is an
explicit owner action and it is the only path that clears a revocation, so an agent
cannot recover its own access.

The Rust and Python reference executors model bounded spending with documented
abort codes. A successful self-payment leaves the final balance unchanged;
the sender’s sequence still advances. Withdrawing unspent assets from the Move
vault does not redeem TAO or subnet alpha on Subtensor.

## Correctness work in this milestone

Each item below has a regression test in Rust and, where the Python layer shares the
rule, in Python as well.

1. Self transfer conservation. Balance deltas are accumulated per account before any
   write is emitted, so a transfer from an account to itself leaves the balance
   unchanged and produces one sequence write. The same fix applies to a vault
   payment whose recipient is the vault.
2. Gas limit enforcement. A transaction that would consume more than
   `max_gas_per_tx` becomes an out of gas abort with no writes and no events, charged
   at the limit. A limit equal to the cost leaves the transaction unchanged.
3. Coordinator concurrency and recovery. The commit path runs under a single writer
   lock and compares the manifest parent root with the head, so exactly one of two
   batches authored against the same parent root can commit. A crash between the head
   write and the idempotency write is repaired from the head on retry, which returns
   the stored receipt instead of a stale error.
4. Validator measured latency and request authentication. The validator scores with
   a latency it measured, and the signed receipt claim is recorded only for audit. A
   signed HTTP request, when the miner has a caller allowlist, binds the receiver hotkey, the request key, the input digest,
   a timestamp, and a nonce, and the server refuses stale timestamps, repeated
   nonces, requests signed for another miner, and callers outside its allowlist.
5. Move vault events, funding, and renewal, as described in the section above.

## Repository layout

    move/
      Move.toml                       package manifest with framework pins
      sources/payment_vault.move      vault, capability, renewal, execution, tests
      scripts/agent_pay.move          reusable agent payment script with grant-scoped nonces
    crates/
      ranvier-core/                   canonical encoding, models, state, executor, trace
      ranvier-node/                   coordinator, miner, validator, transport, Subtensor
      ranvier-worker/                 worker binary speaking JSON-RPC on stdio
      ranvier-aptos-executor/         standalone adapter with pinned aptos-core dependencies
    python/
      pyproject.toml
      ranvier/                        models, archive, state, worker, coordinator,
                                      miner, validator, benchmark
      tests/                          pytest suite and compiled-worker integration tests
    fixtures/parity_batch.json        cross language parity fixture
    tools/generate_parity_fixture.py  fixture generator
    LICENSE
    THIRD_PARTY_NOTICES.md

The node crate is organized as follows.

- `execution.rs` holds the backend trait, the in process implementation, and the
  traced execution entry points.
- `hint.rs` builds, encodes, and checks execution hints.
- `keys.rs` holds Ed25519 and Sr25519 hotkeys, SS58 addresses, and the attestation
  messages for receipts and requests.
- `transport.rs` holds the signed HTTP server and client, the idempotency store, and
  the request authentication path.
- `coordinator.rs` holds the head, manifest compilation, the commit protocol, and the
  recovery path.
- `miner.rs` holds receipt construction and attestation.
- `validator.rs` holds serial and parallel replay, the field comparison, scoring,
  weight commitments, and local checkpoint archival.
- `subtensor.rs` holds unsigned SCALE call encoders, a read-only HTTP client, and
  conformance tests against public runtime metadata. It has no extrinsic writer.
- `archive.rs` holds the content addressed store and the atomic head write.
- `scale.rs` holds the SCALE primitives.
- `benchmark.rs` holds the four way harness.
- `cli.rs` holds the command surface.

## Getting started

### Run the native payment and restart check

From the repository root, use Rust 1.90.0 and Aptos CLI 7.11.1. This example publishes the actual vault on local test genesis, signs transactions, and runs three loopback processes with fresh keys. No public chain endpoint or funded wallet is required.

```sh
RUN=$(mktemp -d)
aptos move compile --package-dir move --save-metadata
cargo +1.90.0 run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml \
  --example vault_smoke -- move/build/Ranvier --export "$RUN/fixtures"
cargo +1.90.0 build --locked --features aptos-backend -p ranvier-node --bins
python3 tools/native_http_acceptance.py "${CARGO_TARGET_DIR:-target}/debug/ranvier-native-http" "$RUN/fixtures"
```

The check commits payment batch A, restarts the processes, commits B from A’s state, and compares the native outputs and final snapshot against uninterrupted execution. It also checks historical retries and competing submissions. For a ledger that stays on disk after the test exits, follow [persistent loopback setup](crates/ranvier-node/NATIVE_HTTP.md).

### Run the reference node

From the repository root, build and test the Rust workspace without the optional native backend. The standalone Aptos adapter has separate gates.

    cargo test --workspace
    cargo build --release

Install the Python package and run the suite.

    cd python
    python3 -m pip install -e ".[dev]"
    python3 -m pytest

Run a miner for validator requests and a separate local coordinator for commits.

    ./target/release/ranvier-node miner --data ./data/miner --listen 127.0.0.1:8090
    ./target/release/ranvier-node coordinator --data ./data/coordinator \
        --listen 127.0.0.1:8091

Run validation rounds against that miner. The validator measures the exchange, so
the latency it scores is its own measurement.

    ./target/release/ranvier-node validator --data ./data/validator \
        --miner http://127.0.0.1:8090 --rounds 3 --size 16 --replay parallel

Run the four way benchmark. Every path is measured on the same batches.

    ./target/release/ranvier-node benchmark --rounds 3 --size 256 --output benchmark

Compile and test the Move package with the Aptos CLI.

    cd move
    aptos move test

## Configuration

- `--data DIR` selects the archive root. Every role keeps its own archive unless two
  roles are intentionally pointed at the same one.
- `--listen ADDR` selects the address a server role binds.
- `--hotkey-seed HEX` and `--scheme ed25519|sr25519` select the node hotkey. A fresh
  key is generated when no seed is given.
- `--mode sequential_only|parallel_only|both_comparison` selects the execution mode
  the miner runs. The default is `sequential_only`.
- `--no-hint` stops the miner from publishing execution hints. A validator that is
  asked for a parallel replay then refuses the receipt instead of guessing.
- `--miner URL` points the validator at a miner. A miner receipt is not a coordinator
  commit. The coordinator rejects `--miner`; its `/v1/submit` executes in process
  and returns a submission only after the coordinator commits. This endpoint is
  unsigned and binds only to loopback. Use it on a trusted local host; do not
  expose it through a proxy or port forwarding.
- `--callers HEXLIST` makes a miner require signed requests from the listed caller
  public keys.
- `--caller-seed HEX` lets the validator sign its requests with a known hotkey.
- `--replay serial|parallel` and `--workers N` select the validator replay mode.
- `--subtensor-rpc offline` (the default) archives the checkpoint locally. The
  validator reports `checkpoint_status: archived_locally`; it produces no
  submission record or transaction hash. Network endpoints are rejected before
  loading a hotkey. Do not interpret legacy journal entries as inclusion.
- `--netuid N`, `--tau-ms N`, and `--deadline-ms N` set the subnet id and the scoring
  parameters.

## Tests

Every pull request runs two GitHub Actions jobs. **Rust / Python parity** checks the committed goldens without updating them, executes both language suites, and fails on any mismatch in the tested corpus. A passing job is not proof of equivalence for untested inputs. **Signed Move payments survive restart** compiles the pinned Move package, exports signed batches and a sequential oracle, and runs the coordinator, miner and validator on loopback. After the restart and historical retry, it compares the entire state exported from SQLite with the oracle.

Both jobs use disposable GitHub-hosted runners and read-only repository permissions. Setup downloads toolchains and pinned upstream sources; the build and test steps then run in a separate Linux network namespace with only loopback enabled. CI does not use wallet secrets, a faucet, a Subtensor RPC endpoint or a public chain.

The Rust suite covers the canonical encoding, the state machine, the executor, the
trace, the hint scheduler including conflicting schedules, the transport including
header tampering, idempotent retries, conflicts, request freshness, request nonces,
and receiver binding, the coordinator including concurrent submissions and crash
recovery, unsigned Subtensor call encoding, and the full coordinator to miner
to validator to checkpoint flow.

The Python suite covers the same protocol rules in the reference implementation,
including the self transfer and gas limit regressions, and it builds `ranvier-worker` with Cargo and compares the Rust binary’s receipts
with Python over the real subprocess protocol.

## Benchmark

For signed Move payments with SQLite durability and all three native processes, see the [durable payment measurements and raw samples](docs/benchmarks/durable-native-ledger/README.md). The [native VM-only benchmark](docs/benchmarks/aptos-node.md) measures a different interval. Neither measures a public network or Subtensor finality.

### Historical reference-model benchmark

The following are historical measurements from the Rust reference node benchmark with 256
transactions per batch over three rounds, one batch per profile per round, fifteen
batches in total. Every batch was accepted by both replay modes.

| Interval | Mean | Median |
| --- | --- | --- |
| Node execution | 3.532 ms | 3.499 ms |
| Serial replay | 6.796 ms | 6.516 ms |
| Parallel replay | 7.455 ms | 6.934 ms |
| Coordinator only baseline | 5.615 ms | 5.731 ms |
| Checkpoint publication (offline) | 270.218 ms | 237.222 ms |

These times do not measure Aptos execution, Subtensor inclusion or L1 finality. The Python benchmark measures local checkpoint archival. It does not submit chain transactions or report inclusion or finality intervals.

The miner call, which includes receipt signing and the durable archive write,
averaged 93.762 ms in that run. The archive write dominates that figure, and
the in process execution above is the number to compare with the baseline.

Per profile, parallel replay is faster on read heavy queries and on policy traps,
where waves are wide, and slower on shared budget contention and hot object updates,
where waves are narrow because the transactions contend on the same keys.

The harness reports four intervals per batch so a reader can see where the time
goes. The baseline is the coordinator only serial execution of the same batch, and it
is the comparison point for the whole protocol rather than a competing
implementation. The parallel replay column isolates the effect of the hint, because
serial and parallel replay both verify the same receipt.

## Remaining work

- Measure with larger native states and real service workloads before treating local timings as capacity. The native ledger currently materializes a full parent snapshot; the database commit, peer validation, and VM intervals are different costs.
- Public deployment would require authenticated canonical-state distribution, network and identity policy beyond trusted loopback peers, and enforceable custody, proof and exit rules. Publishing a checkpoint is not a substitute for these.
- The [manual SDK Testnet acceptance procedure](docs/testnet-operator.md) covers a finalized checkpoint and weight readback on an owned subnet. Real Ranvier receipts still require verified wallet recovery, funding, an eligible UID and separate owner approval for each transaction. Native Rust writes remain disabled.
- Widen the workload generator so the benchmark can show the batch shapes where
  hinted replay has more width, and keep the narrow shapes as the honest lower bound.

## License

Copyright (C) 2026 Junho Yeo. Original Ranvier code is licensed under the GNU
Affero General Public License, version 3 or (at your option) any later version
(AGPL-3.0-or-later). See [LICENSE](LICENSE). Section 13 applies to modified
versions offered for interaction over a network. Third-party components retain
their own licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
