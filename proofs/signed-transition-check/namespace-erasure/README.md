# Execute a signed payment with no sequential delayed-field namespace

This is a **local differential, not a proof program**. In an independent chain-184 genesis, the official on-chain `AGGREGATOR_V2_DELAYED_FIELDS` feature (bit 36) is off. This differs from chain 83. Its two provisional deposit records do not establish rights on L1. Do not register this ELF as a verifier or use it to release TAO.

The test runs genuine signed Move transactions with the pinned Aptos VM and upstream sequential block executor. It compares every serialized `TransactionOutput` byte and the complete resulting parent snapshot, including storage metadata, with a pristine native replay. Matching the root alone is not enough. Only after those checks does it print a comparison marker; even then it **panics and commits no public bytes**. The two fixture windows come from separate parents; do not concatenate them as a single history.

| Native comparison under chain 184 | Verified result | RV64 clocks |
|---|---|---:|
| v7 → v9, sponsored Alpha payment then budget rejection | `Keep(Success)`, then kept Move abort 204; both full outputs and the post-state match. | 490,033,733 |
| v2 → v3, signed withdrawal on a separate fork | `Keep(Success)`; complete output (including the withdrawal request and fee statement) and post-state match. | 472,136,938 |

An actual chain-83 parent with feature 36 enabled is rejected. A genuine unrelated output vector cannot replace the payment result, and the starting withdrawal snapshot cannot replace the final state. The [observations](observations.json) record interpreter results and sampled memory for this build. All five runs exit 1, including the two successful comparisons; the harness requires the exact reason, zero public bytes, and absence of a public-output file.

## Why this is different from selecting a seed

In the [pinned sequential implementation](https://github.com/aptos-labs/aptos-core/blob/e33e3c1b9e8c4780b488df66fed58ee990de8b16/aptos-move/block-executor/src/executor.rs#L2184-L2233), each nonempty block normally constructs a random start and a shared counter. `SequentialState` passes them to the run. The two direct readers in `view.rs` are the ID allocator and validator. The overlay removes **both fields**, their constructor arguments and the sampling call from sequential zkVM execution. Allocation and validation are hard failures, not synthetic return values. The parallel RNG entry also hard-fails. Numeric start `0`, a fixed legal prefix and a prover-chosen start are all absent. Native code retains the original variables, RNG, and checks.

The entry verifies canonical input, signature, chain ID, the independently pinned parent root and the presence/decoding of the raw Features resource, not an inferred default. The VM configuration is checked again before sequential execution. The selected concurrency is one and both fallback and failed-block discard are forbidden. The overlay rejects delayed changes before sequential output accounting, nonempty captured delayed reads even when no read summary is requested, and selected exchange paths in ordinary resources, groups and events. The separate Move value overlay fails on typed `DelayedFieldID` construction, reference/copy/cast/visit and native-layout serde paths, including mapping-less deserialization. It does not scan ordinary byte arrays for ID-looking patterns or treat every upstream width-only carrier as a numeric namespace observation.

This is a deliberately restricted set of inputs. Rejections can be stricter than the unmodified host. Removing a private field does **not** by itself establish that every VM value came from an admissible source, that all transitive opaque-ID consumers are covered, or that no other entropy affects consensus. Guard positives for related cases and limitations are documented in [#172](https://github.com/junhoyeo/ranvier/pull/172). The SP1 runtime printed an insecure-RNG warning; this experiment does not qualify general cryptographic randomness. No output authorization, proof timing, fee-policy identity for a funded chain, or signed-payment proof is asserted. In particular the tests do not prove the old chain-83 transactions, which do allocate delayed IDs.

## Reproduce

Use the [single-start preparer](../single-start/README.md) on a fresh [guest graph](../guest-graph/README.md). `prepare.py` reads that prepared graph and stages separate copies of the executor and Move value crates. It removes the single-start choice in its staged executor and replaces the guest entry entirely. It does not edit the input graph, the native checkout, or Cargo's caches. The patch to Move values contains no test-only constructor bypass. Prerequisites: pinned Aptos revision, Rust 3rd-party archives and SP1 environment specified by that graph, Python 3.12 and the local [execution host](../../execute-host). Keep upstream license notices.

From this directory:

```sh
python3.12 prepare.py "$APTOS_CHECKOUT" "$SINGLE_START_STAGE/guest/Cargo.toml" "$NEW_STAGE"
# Use the pinned SP1 RUSTC, RUSTFLAGS and cross CC/AR/RANLIB from ../guest-graph.
cargo +1.97.1 tree --offline --target riscv64im-succinct-zkvm-elf --depth 0 --manifest-path "$NEW_STAGE/guest/Cargo.toml"
cargo +1.97.1 build --locked --release --offline --target riscv64im-succinct-zkvm-elf --manifest-path "$NEW_STAGE/guest/Cargo.toml"
python3.12 verify.py "$RUNNER" "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-no-namespace-replay" \
    "$NATIVE_DIAGNOSTIC_CHECKOUT/qualification/delayed-field-replay/fixtures" "$NEW_RESULTS"
```

The four-file inputs are the public, already-signed diagnostics in #172, not private signing keys. The macOS launcher samples the actual interpreter process, denies network access, and stops at 180 seconds, 4 GiB sampled RSS/footprint, or a 10.5 GiB free-disk threshold. These are sampled limits, not a kernel-enforced memory ceiling.

## Optional measurement: cold framework prefetch

A separate run changed only upstream `module_cache_config.prefetch_framework_code` to `false` in the local RV64 executor. With all the same input bytes, the actual full outputs/poststates still matched for both windows, and all three mismatched-input controls still failed. The payment used 294,715,675 interpreter clocks instead of 490,033,733 (39.9% fewer); the independent withdrawal used 276,582,602 instead of 472,136,938 (41.4% fewer). This does not disable verification of modules used by a transaction. These are clocks on two signed fixtures, not proof sizes or a claim about general execution. The compiled guest still terminates without public values.

To reproduce, use a **separate** fresh single-start graph, apply `local-prefetch-off.patch` in its `adapter/ranvier-aptos-executor` directory with `git apply --no-index`, then follow the preparation/build/verification commands above. Do not modify a graph in use by another build. The [results](prefetch-observations.json) were recorded only after the supervisor observed exit of the actual child and checked the corresponding marker. Two earlier monitor attempts failed to confirm process exit and are excluded.
