# Local SP1 v3 recursive-aggregation runner

`recursive-aggregation-runner` is a local, CPU-only SP1 6.10.0 runner for the real proving sequence:

1. derive and review a generic child ELF identity;
2. execute its witness and compare exact native public values;
3. create a real **Compressed** proof for each child; and
4. prove only the recursively verified aggregate as **Groth16**, then export its Solidity inputs.

It is intentionally not an authorization surface. The sole eligible child is fixed in source by [`../settlement-aggregator/child_identity.rs`](../settlement-aggregator/child_identity.rs). It pins the generic serial Move guest and its embedded execution profile. A different ELF or derived machine key is rejected before proving. `--setup` emits a candidate for review; it cannot enable the runner and it never writes the source pin.

The host uses the pinned local SDK with `default-features = false` and `features = ["blocking", "native-gnark"]`. Thus it selects SP1's blocking local CPU prover and its native Gnark FFI for the Groth16 wrap; it does not enable the SDK network prover, CUDA, mock prover, experimental behavior, or Docker FFI.

## Build

From the repository root, use the locked offline cache and a separate reusable target directory:

```sh
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/aggregation-326-target/settlement-aggregator-host
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo build --offline --locked --manifest-path proofs/settlement-aggregator-host/Cargo.toml \
  --bin recursive-aggregation-runner -j 2
```

The binary is `$CARGO_TARGET_DIR/debug/recursive-aggregation-runner` (or `release/` after a release build).

## CLI contract

Every output destination must be new. Every input record is one raw `SP1Stdin::write_vec` frame; no hidden serialization is added.

```text
recursive-aggregation-runner --setup CHILD_ELF AGGREGATOR_ELF NEW_OUTPUT_DIR

recursive-aggregation-runner --execute-only \
  CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_SDK_PUBLIC_VALUES INPUT...

recursive-aggregation-runner --compressed-child \
  CHILD_ELF EXPECTED_NATIVE_PUBLIC_VALUES NEW_CHILD_BUNDLE_DIR INPUT...

recursive-aggregation-runner --aggregate-groth16 \
  CHILD_ELF AGGREGATOR_ELF NEW_AGGREGATE_BUNDLE_DIR CHILD_BUNDLE_DIR...
```

`EXPECTED_NATIVE_PUBLIC_VALUES` must come from an independent, native execution of the generic child with the same witness, not from a prior SP1 run. It must be exactly the child’s canonical 906-byte v3 transition. The runner executes the child first and requires byte-for-byte equality before it begins compressed proof generation.

`--setup` derives both supplied machine keys via `LightProver`, records both ELF checksums and keys, and writes `source-pin-candidate.rs`. It is a review artifact only: changing the accepted program requires reviewing the provenance and updating `child_identity.rs`, followed by rebuilding both host and aggregator.

`--compressed-child` additionally requires exact equality between the supplied child ELF SHA-256 and the source pin, exact equality between its freshly derived syscall `hash_u32()` key and the source pin, a canonical transition statement, an actual `Compressed` proof, and local SDK verification of that proof. It never requests Groth16.

`--aggregate-groth16` rederives the child key from the supplied ELF with `LightProver`, rechecks the source pin, revalidates and local-SDK-verifies every compressed child proof, rejects malformed/non-compressed/substituted bundles, and uses the host adapter to construct the only legal recursive stdin. It independently calls `ranvier_core::v3_aggregate::compose` over the input transitions, rejecting reordered, missing, non-contiguous, or incompatible children before proving. The aggregate run leaves SP1 deferred proof verification at its secure default; it does **not** call `deferred_proof_verification(false)`. It requires the proof to be a nonempty Groth16 proof, verifies it through the SDK, and requires its raw public values to equal the independent composition result.

The first run may contain one child for bootstrap. A qualified integration must use two or more real consecutive compressed children; this runner deliberately does not treat synthetic fixtures or one child as that qualification evidence.

## Persisted artifacts

A child output directory contains:

- `child.bundle` — bounded bincode envelope containing the compressed proof, raw public values, original stdin frames, exact ELF SHA-256, full machine VK, syscall key words, L1 `bytes32`, checksums, and circuit version.
- `compressed.proof` — SDK-native `SP1ProofWithPublicValues` serialization.
- `public-values.bin`, `machine-vk.bin`, and `stdin-frames.bin` — audit sidecars that must exactly reproduce the sealed envelope.
- `metadata.txt` — human-readable digests and binding values.

The aggregate output directory contains:

- `aggregate.bundle` and `aggregate.proof` — the sealed aggregate statement and SDK-native Groth16 proof.
- `public-values.bin`, `machine-vk.bin`, and `aggregation-stdin-frames.bin` — raw 1041-byte aggregate values, the aggregate guest’s full machine VK, and the exact count-plus-child-public-value frames sent to the guest.
- `solidity-proof.bin` — `SP1ProofWithPublicValues::bytes()`, the ABI bytes accepted by the SP1 Groth16 verifier.
- `solidity-vk.txt` — the aggregate program’s `SP1VerifyingKey::bytes32()` L1 key.
- `machine-vk-hash-u32.txt` — the separate SP1 syscall words for audit only.
- `metadata.txt` — exact ELF, input-artifact, proof, public-value, and Solidity-export commitments.

Do not conflate `hash_u32()` with `bytes32()`: the former is eight canonical KoalaBear words used by the guest deferred-proof syscall; the latter is the BN254 field element needed by the L1 Groth16 verifier.

## Local resource containment

Before it constructs the CPU prover, the runner pins `RAYON_NUM_THREADS=4`, `TOKIO_WORKER_THREADS=4`, `GOMAXPROCS=4`, and every SP1 core/splice/setup/recursion/deferred worker and buffer to one. It also pins `GOPROXY=off` and `GOSUMDB=off`. These reduce worker fanout; they are not a RAM or wall-time guarantee.

Run actual proofs under a separate supervisor that denies network and enforces tree memory, disk, and wall-time limits. The known genuine local Groth16 precedent reached about 40.85 GiB peak footprint, so do not start a proof casually on a shared machine. `SP1_DUMP` is rejected because SP1 exits successfully after dumping inputs rather than proving.

The runner accepts no L1 deposit, publication, RPC, wallet, or timing input. The local-chain/deposit phase must occur separately after proof artifacts exist, using a controlled anchor and blocks.

## Qualification scope

`--execute-only` compares a supplied candidate with independently generated
native bytes and produces no proof. The proof stages require the immutable
source pin. The [integration workflow](../../tools/recursive-integration/README.md)
then checks the exported Groth16 proof through the deployed native verifier,
submits it to the vault, and checks the native payout. Execution receipts,
cryptographic proof receipts, settlement receipts, and stored GRANDPA evidence
must be reported separately. The current execution costs remain provisional.
