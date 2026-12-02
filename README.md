# Ranvier

Ranvier explores agent payments with scoped spending authority on Bittensor. This
repository currently implements a **local reference execution and replay service**.
It is not a deployed validity rollup. Do not deposit TAO or treat a local receipt
as an L1 settlement confirmation.

## Implementation status

| Component | What you can verify in this repository |
| --- | --- |
| Reference execution | `ranvier-core` executes the payment model; `ranvier-worker` exposes it over JSON-RPC on stdio. `cargo test --workspace` includes Rust/Python fixture parity. |
| Orchestration | The Python package builds manifests, stores snapshots and receipts by digest, requests miner execution, and verifies results by replay. Its HTTP demo signs **responses**; this does not authenticate incoming transactions or establish Bittensor membership. |
| Move package | `move/` contains a payment vault, tests, and an agent script. A Move test is a separate gate from the Python/Rust model tests. |
| Aptos execution | `crates/ranvier-aptos-executor/` is a separate Cargo package pinned to Aptos. The default worker does not call it. Building it and demonstrating actual Move transactions in the upstream comparison harness are separate gates: see [issue #1](https://github.com/junhoyeo/ranvier/issues/1). |
| Subtensor integration | The validator has a client interface and a mock. The benchmark uses the mock; it does not measure block inclusion or finality. A live result needs a network, NetUID and finalized extrinsic evidence. |
| Full proposal | A proof guest and L1 verifier, committee ordering, on-chain batch data, TAO custody, withdrawal claims, forced inclusion and terminal exits are **design requirements**, not guarantees of the reference implementation. |

## Architecture

```text
Agent payment model → coordinator → Python reference executor or Rust worker
                         ↓                              ↓
                  archived manifest              result + state writes
                         └──────── validator replay ────┘
                                          ↓
                              local checkpoint / mock client
```

`sequential_only`, `parallel_only`, and `both_comparison` in the default Rust
worker select reference algorithms. The optimistic path computes provisional
results against a snapshot and repairs conflicts in transaction order. Its mode
name does not imply multicore speedup or an invocation of Aptos Block-STM.
Comparing those modes tests consistency; it does not benchmark the upstream VM.

### Identity separation

The local miner signs a message binding the manifest and result digests. Validator
replay checks the returned computation. This is distinct from a user's Move
transaction signature, a subnet registration check, and an L1 validity proof.

### Data availability and checkpoints

The local archive stores manifests, snapshots, receipts and checkpoints by digest
and checks hashes on read. This supports replay by a party with the archive. A
published digest alone does not make those bytes available to other parties.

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

`execute_payment` checks the grant and transfers funds to the recipient inside
the module. `move/scripts/agent_pay.move` calls that function. The bytecode is
reusable; the vault's nonce check limits replay for a particular grant. A grant
limits what an agent can spend, not whether an allowed payment matches user intent.

The reference executor in Python and Rust models the same rules with documented
abort codes, so the full pipeline can be tested without the VM.

## Verification and incentives

Validators never trust a miner receipt. A validator rebuilds the receipt from the
manifest and the parent snapshot and compares status, abort code, state writes,
events, gas, sequence numbers, and the final state root. A policy violating
transaction that a miner reports as successful produces a mismatch and a score of
zero.

The prototype computes bounded latency utility as `C * D * tau / (tau + L)`,
where `C` denotes correctness and `D` deadline compliance. For incentive use,
`L` must come from a validator-side timer. The local weight commitment/reveal
model is not evidence of successful on-chain weight submission.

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

The proposed node would bring coordination, VM execution and Subtensor submission
into one service. A production rollup also needs the settlement and recovery
components listed above. Moving services into one binary does not establish any
of those guarantees.

## License

Original Ranvier code is licensed under the MIT License. Upstream execution
components keep the Apache License, Version 2.0, pinned to the commit recorded in
THIRD_PARTY_NOTICES.md.
