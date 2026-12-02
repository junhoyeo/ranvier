# Ranvier

Ranvier is a verifiable off-chain execution subnet for autonomous AI agents on
Bittensor. It pairs the Move virtual machine with the Block-STM optimistic parallel
execution engine, verifies every state transition through deterministic validator
replay, and simulates Subtensor checkpoint commitments locally. Agents get deterministic, low latency settlement for API micropayments
and treasury operations while asset custody stays behind a capability scoped Move
policy that a compromised agent cannot escape.

This repository contains the Move payment vault, the protocol core, a single Rust
node that runs the coordinator, the miner, the validator, and the benchmark, the
Python reference implementation and orchestration layer, the content addressed
archive, the Subtensor client, and the test suites that cover all of it.

## Status

Verified in this repository:

- 177 Rust tests pass with `cargo test --workspace`, covering the SHA-256 vectors,
  the canonical JSON profile, the models, the state machine, the reference executor,
  traced execution, the execution hint scheduler, the coordinator including crash
  recovery, the signed HTTP transport including request authentication, parallel
  hinted replay, the Subtensor call and extrinsic encoding, the JSON-RPC worker, and
  cross language parity with the Python engine.
- 131 Python tests pass with `pytest`, covering canonical encoding, the archive, the
  coordinator, the miner transport, validator replay, weight commitments,
  checkpoints, the benchmark harness, and the end to end pipeline.
- The compiled Rust node and the Python coordinator produce identical receipt
  commitments over the same batch, and the parity fixture pins that agreement.
- The single Rust binary runs all four roles against the real archive, the real
  signed transport, and an offline Subtensor transport that records simulated
  extrinsics under a synthetic genesis hash.

Not verified in this container:

- The `crates/ranvier-aptos-executor` backend has not been compiled. The integration
  container has no C toolchain and cannot materialize cargo git checkouts on its
  network filesystem, while the pinned revision needs a C toolchain, cmake, and
  roughly 3 GB of build artifacts. The crate carries the exact dependency pins and
  the parity harness, and it is the first item of the remaining work below.
- The Move module has not been compiled with the Aptos CLI for the same reason. The
  module follows the framework APIs of the pinned revision `e33e3c1`, including
  module events, `coin::withdraw`, and `timestamp::set_time_has_started_for_testing`.
- The Rust Subtensor client does not submit to a live chain. It rejects all network
  endpoints for signing. Unsigned SDK vectors from [finalized testnet block
  8573787](https://github.com/junhoyeo/ranvier/issues/4#issuecomment-7351588663)
  check two v4 calls and the signing payload only. They do not prove inclusion,
  successful dispatch, finality, or a change in chain storage.

## Architecture

One binary, one process, one commitment encoder:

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
    |                    Subtensor client (SCALE extrinsics)                 |
    +----------------------------------------------------------------------+
                                  |
                                  v
                     Offline submission journal

The execution boundary is a trait. `ExecutionBackend` takes a manifest, a state
snapshot, and a mode, and returns an execution outcome. `InProcessBackend`
implements it by calling `ranvier-core` directly through an `Arc`, so a batch never
crosses a process boundary and never pays for JSON serialization between the
coordinator and the executor. The Move Block-STM backend implements the same trait,
which is the only change a production backend needs.

All roles share one archive. Every manifest, state snapshot, receipt, checkpoint,
and simulated extrinsic is stored under the SHA-256 digest of its canonical
encoding, and every read re-hashes the bytes before an executor sees them.

### Roles

- The coordinator fixes transaction order, compiles the immutable manifest, owns the
  canonical head, and runs the serial baseline. It is the only writer.
- The miner executes the manifest, signs an attestation over the input digest and the
  output digest, publishes an execution hint, and serves the signed receipt.
- The validator replays the batch, compares every semantic field, scores the miner
  with the bounded latency utility, and simulates weight and checkpoint submissions.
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

Waves are executed across worker threads with one state update per wave. A narrow
wave runs on the calling thread, because thread startup costs more than the work a
handful of transactions needs. A parallel replay therefore accepts a batch only when
it is identical to what serial execution would have produced, and a miner that
publishes a schedule that is not conflict free is rejected instead of trusted.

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

`execute_payment` performs the transfer inside the module boundary and returns an
`ExecutionReceipt` record with no coins. A single use script
`move/scripts/agent_pay.move` calls that function. The transfer happens after every
policy check and inside the module, so a prompt injection that edits the recipient
or the amount is rejected by the module, and the agent never holds a signer with
unrestricted coin access.

The module emits its events with the Aptos Move event attribute and
`event::emit`, so a payment raises `PaymentExecuted` on the module itself. The
earlier handle based design required writable publisher state on every payment,
which both failed the friend visibility rule for the event struct and turned
independent vaults into one shared write hot spot.

Funding has two entry points. `fund_vault_coin` accepts an already withdrawn
`Coin<CoinType>` and merges it into the named vault, which composes with swaps and
coin splits. `fund_vault` withdraws from the signer balance and funds the named
vault in one call, which lets an operational account top up a treasury vault.

`renew_capability` replaces the terms of an existing capability after expiration,
revocation, or budget exhaustion. The owner keeps the capability id and the agent,
resets the spent budget and the nonce table, and grants a new window. Renewal is an
explicit owner action and it is the only path that clears a revocation, so an agent
cannot recover its own access.

The reference executor in Rust and Python models the same rules with documented
abort codes, and a self transfer or a vault payment to the vault itself now nets to
zero instead of crediting the destination without debiting the source.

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
   signed HTTP request binds the receiver hotkey, the request key, the input digest,
   a timestamp, and a nonce, and the server refuses stale timestamps, repeated
   nonces, requests signed for another miner, and callers outside its allowlist.
5. Move vault events, funding, and renewal, as described in the section above.

## Repository layout

    move/
      Move.toml                       package manifest with framework pins
      sources/payment_vault.move      vault, capability, renewal, execution, tests
      scripts/agent_pay.move          single use agent payment script
    crates/
      ranvier-core/                   canonical encoding, models, state, executor, trace
      ranvier-node/                   coordinator, miner, validator, transport, Subtensor
      ranvier-worker/                 worker binary speaking JSON-RPC on stdio
      ranvier-aptos-executor/         Block-STM backend with pinned aptos-core deps
    python/
      pyproject.toml
      ranvier/                        models, archive, state, worker, coordinator,
                                      miner, validator, benchmark
      tests/                          pytest suite and the fake worker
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
  weight commitments, and checkpoint publication.
- `subtensor.rs` holds the SCALE encodings, the signed extension layout, the
  extrinsic builder, and the RPC and offline transports.
- `archive.rs` holds the content addressed store and the atomic head write.
- `scale.rs` holds the SCALE primitives.
- `benchmark.rs` holds the four way harness.
- `cli.rs` holds the command surface.

## Getting started

Build and test the Rust workspace. A standard toolchain with a linker is enough
because the protocol core has no dependencies.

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
- `--subtensor-rpc offline` (the default) simulates submissions in memory and records
  them in the archive journal with `status: simulated`. Network endpoints are
  rejected before signing. Legacy journal entries do not prove chain inclusion.
- `--netuid N`, `--tau-ms N`, and `--deadline-ms N` set the subnet id and the scoring
  parameters.

## Tests

The Rust suite covers the canonical encoding, the state machine, the executor, the
trace, the hint scheduler including conflicting schedules, the transport including
header tampering, idempotent retries, conflicts, request freshness, request nonces,
and receiver binding, the coordinator including concurrent submissions and crash
recovery, the Subtensor encoding and signing path, and the full coordinator to miner
to validator to checkpoint flow.

The Python suite covers the same protocol rules in the reference implementation,
including the self transfer and gas limit regressions, and it drives a fake worker
over the real subprocess protocol.

## Benchmark

The following numbers come from one release build in this container with 256
transactions per batch over three rounds, one batch per profile per round, fifteen
batches in total. Every batch was accepted by both replay modes.

| Interval | Mean | Median |
| --- | --- | --- |
| Node execution | 3.532 ms | 3.499 ms |
| Serial replay | 6.796 ms | 6.516 ms |
| Parallel replay | 7.455 ms | 6.934 ms |
| Coordinator only baseline | 5.615 ms | 5.731 ms |
| Checkpoint publication | 270.218 ms | 237.222 ms |

The miner call, which includes receipt signing and the durable archive write,
averages 93.762 ms on this filesystem. The archive write dominates that figure, and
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

- Compile `crates/ranvier-aptos-executor` with the pinned revision and run the parity
  harness on a host with a C toolchain. The node already routes every execution
  through the backend trait, so the switch is a feature flag and a settings change.
- Compile the Move package with the Aptos CLI and run its unit tests.
- Add a metadata-bound live client before enabling any Subtensor writes. Check
  the intended network genesis, runtime version and full signed extension layout
  at a finalized block, then use the supported SDK signing path. A hash returned
  by `author_submitExtrinsic` means pool acceptance only. Correlate the exact
  extrinsic with successful dispatch in a finalized block and read the expected
  pallet storage at that same block before reporting a verified result.
- Widen the workload generator so the benchmark can show the batch shapes where
  hinted replay has more width, and keep the narrow shapes as the honest lower bound.

## License

Original Ranvier code is licensed under the MIT License. Upstream execution
components keep the Apache License, Version 2.0, pinned to the commit recorded in
THIRD_PARTY_NOTICES.md.
