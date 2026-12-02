# Ranvier

Ranvier is a verifiable off-chain execution subnet for autonomous AI agents on
Bittensor. It pairs the Move virtual machine with the Block-STM optimistic parallel
execution engine, verifies every state transition through deterministic validator
replay, and publishes cryptographic checkpoints to Subtensor through native
commitments. Agents get deterministic, low latency settlement for API micropayments
and treasury operations while asset custody stays behind a capability scoped Move
policy that a compromised agent cannot escape.

This repository is the complete core implementation for Track 1, Build a Subnet. It
contains the Move payment vault, the Rust execution worker, the Python Bittensor
orchestration layer, the content addressed archive, the validator and checkpoint
publisher, a benchmark harness, and the test suites that cover all of it.

## Status

Verified in this repository:

- 122 Python tests pass with pytest, covering canonical encoding, the archive, the
  coordinator, the miner transport, validator replay, weight commitments,
  checkpoints, the benchmark harness, and the end to end pipeline.
- 43 Rust tests pass with cargo, covering SHA-256 vectors, the JSON profile, the
  models, the state machine, the reference executor, the JSON-RPC worker, and cross
  language parity with the Python engine.
- The compiled Rust worker binary and the Python coordinator produce identical
  receipt commitments over the live JSON-RPC transport, checked with a shared batch.

Not verified in this container:

- The aptos-core Block-STM backend in `crates/ranvier-aptos-executor` has not been
  compiled. The integration container has no C toolchain and cannot materialize
  cargo git checkouts on its network filesystem, while the pinned revision needs a C
  toolchain, cmake, and roughly 3 GB of build artifacts. The crate carries the exact
  dependency pins and the parity harness, and it is the first item of the mainnet
  milestone described below.
- The Move module has not been compiled with the Aptos CLI for the same reason. The
  module and its unit tests follow the framework APIs of the pinned revision,
  including the test helpers `aptos_coin::initialize_for_test` and
  `timestamp::set_time_has_started_for_testing`.

## Architecture

Ranvier separates execution, orchestration, verification, and public checkpointing.
The current release keeps the execution core in Rust and the network layer in
Python, connected by a narrow JSON-RPC protocol.

    +---------------------+        JSON-RPC over stdin/stdout        +----------------------+
    |  Python coordinator | <--------------------------------------> |  Rust worker process |
    |  miner, validator   |      manifests, receipts, digests        |  Move VM, Block-STM  |
    +---------------------+                                          +----------------------+
              |                                                                 ^
              | Bittensor v11 signed HTTP and Subtensor extrinsics              |
              v                                                                 |
    +---------------------+                                          +----------------------+
    |  Subtensor chain    |                                          |  Content addressed   |
    |  weights, commits   |                                          |  archive on disk     |
    +---------------------+                                          +----------------------+

### Execution core

The worker is a separate process. It receives an immutable input manifest and a
parent state snapshot, executes the batch, and returns a result receipt. It reuses
the Aptos Block-STM harness so that sequential execution and parallel execution must
produce the same output, and it supports three modes: `sequential_only`,
`parallel_only`, and `both_comparison`. Running execution outside the Python process
keeps memory unsafe bindings out of the orchestration layer, prevents a crash in the
VM from losing coordination state, and lets the coordinator restart a worker without
a session. The protocol core is dependency free, which makes the trusted surface
small and auditable.

### Orchestration layer

The network layer runs in Python for two reasons. The Bittensor v11 SDK, wallet, and
Subtensor interfaces are Python first, so the miner hotkey, weight submission, and
commit reveal paths stay on the supported code path instead of a reimplementation.
The orchestration work is I/O bound, so Python keeps the code compact and easy to
audit while the CPU heavy work stays in Rust. The boundary is deliberately narrow:
one manifest in, one receipt out, both content addressed.

### Identity separation

Ranvier keeps three cryptographic identities apart.

- The agent Move account signs the transaction script and authorizes a transfer
  inside the payment vault policy.
- The miner Bittensor hotkey signs an attestation over the input manifest digest and
  the output receipt digest.
- The validator attests deterministic replay of the receipt and signs the weight
  commitment for the round.

A receipt is bound to both digests, so a signature over one receipt cannot be
recombined with a different receipt, and a validator detects the mismatch before it
spends replay work.

### Data availability and checkpoints

Every manifest, state snapshot, receipt, and checkpoint is stored by the SHA-256
digest of its canonical encoding. Reads re-hash the payload, so bit rot or tampering
is detected before an executor sees the bytes. Checkpoints are published as compact
commitments through the Subtensor native commitments pallet while the full bodies
stay in the archive, so any third party can reproduce every state transition.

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

The function `execute_payment` performs the transfer inside the module boundary and
returns an `ExecutionReceipt` record with no coins. A single use script
`move/scripts/agent_pay.move` calls that function. Because the transfer happens
after every policy check and inside the module, a prompt injection that edits the
recipient or the amount is rejected by the module, and the agent never holds a
signer with unrestricted coin access.

The reference executor in Python and Rust models the same rules with documented
abort codes, so the full pipeline can be tested without the VM.

## Verification and incentives

Validators never trust a miner receipt. A validator rebuilds the receipt from the
manifest and the parent snapshot and compares status, abort code, state writes,
events, gas, sequence numbers, and the final state root. A policy violating
transaction that a miner reports as successful produces a mismatch and a score of
zero.

Scoring uses the bounded latency utility from the proposal.

    u = C * D * (tau / (tau + L))

`C` is exact correctness, `D` is deadline compliance, `L` is the measured latency in
milliseconds, and `tau` is the latency at which a correct miner earns half of the
maximum utility. A timeout counts as a deadline failure, so dropping a hard batch
never improves a score. Weights are committed with a salt and revealed after the
commitment round, and batch seeds rotate from the previous seed, the round number,
and the parent block hash so cached outputs are useless.

## Repository layout

    move/
      Move.toml                       package manifest with framework pins
      sources/payment_vault.move      vault, capability, execution, unit tests
      scripts/agent_pay.move          single use agent payment script
    crates/
      ranvier-core/                   canonical encoding, models, state, executor, RPC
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

## Getting started

Install the Python package and run the suite.

    cd python
    python3 -m pip install -e ".[dev]"
    python3 -m pytest

Build and test the Rust core and the worker. A standard toolchain with a linker is
enough because the core has no dependencies.

    cargo test
    cargo build --release

Run the worker and point the Python layer at it.

    ./target/release/ranvier-worker
    export RANVIER_WORKER_BIN=$PWD/target/release/ranvier-worker

Compile and test the Move package with the Aptos CLI.

    cd move
    aptos move test

## Configuration

- `RANVIER_WORKER_BIN` selects the compiled worker. Without it the Python layer uses
  the in process reference executor.
- `RANVIER_WORKER_MODE` selects `sequential_only`, `parallel_only`, or
  `both_comparison` for the worker client. The default is `both_comparison`.
- Validator scoring parameters `tau_ms` and `deadline_ms` are constructor arguments
  and benchmark flags.

## Tests

The Python suite covers manifest determinism, idempotent retries, conflict
rejection, the content addressed archive with tamper detection, replay mismatch
detection for status, gas, writes, events, sequence numbers, and state roots, policy
abort traps, the latency utility function, weight commitments, checkpoint
publishing, and the full coordinator to miner to validator to checkpoint flow. It
also drives a fake worker over the real subprocess protocol.

The Rust suite covers the SHA-256 vectors, the strict JSON profile, model
invariants, the state machine, the executor including both comparison mode, the
JSON-RPC surface, and the parity fixture generated by the Python engine. Any change
in the canonical encoding, the gas schedule, or the state rules breaks the parity
test.

## Benchmark

    python3 -m ranvier.benchmark --rounds 3 --size 16 --output benchmark

The report writes `benchmark_report.json` and `benchmark_report.md`. Four intervals
are measured for each batch: worker execution, validator replay, checkpoint
publication, and the serial baseline. Layer 1 inclusion and finality values are
simulated network parameters and the report labels them as such.

## Mainnet roadmap: a single Rust node

The current split exists for delivery speed and SDK compatibility. The mainnet node
collapses the coordinator, miner, validator, and Subtensor client into one Rust
binary.

- In process Block-STM execution removes the IPC serialization of manifests and
  receipts and removes Python garbage collection pauses from the latency path.
- The coordinator, the idempotency store, and the canonical head move into a
  single writer with a write ahead log, so a crash restarts into a consistent head.
- The Subtensor client uses `subxt` with sr25519 signing for weight submission,
  commit reveal, and native commitments, which removes the Python runtime from the
  consensus critical path.
- Validator replay runs on a second thread pool against the same archived snapshots,
  so verification and execution share one memory model and one commitment encoder.
- Lightweight client SDKs stay available for agents in Python and TypeScript. Agents
  need script construction, capability inspection, and receipt verification, which
  do not justify the full node.

The protocol core in `crates/ranvier-core` is already dependency free and
deterministic, so the node reuses it as the commitment layer, and the aptos backend
in `crates/ranvier-aptos-executor` supplies the Move VM and Block-STM engine under
the pinned Apache-2.0 baseline.

## License

Original Ranvier code is licensed under the MIT License. Upstream execution
components keep the Apache License, Version 2.0, pinned to the commit recorded in
THIRD_PARTY_NOTICES.md.
