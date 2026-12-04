# Exhaustive native sequential-prefix diagnostic

This is a **host-only diagnostic**, not a node, guest, proof, or settlement rule. It covers exactly two fixed signed local chain83 transactions: the committed withdrawal from the version-9 parent and its replay on the post-burn state. There is **no RV64 execution or proof**. No production allocator is changed. A verifier must not trust this host report as an authorization. The test parameter is compiled only into a private copy of the pinned upstream block executor.

For a nonempty sequential block, Aptos pin `e33e3c1b9e8c4780b488df66fed58ee990de8b16` draws `gen_range(1,1000) * 1_000_000`: 999 legal starts. The test overlay demands a decimal prefix in 1..=999 and prints each use. Each new process runs the original sequential execution with that prefix for each of the two separate blocks. The burn's full output and resulting root agree for every prefix, so every replay starts from the same checked state. Each possible replay start is then exercised on that state. This does not cover parallel allocation, other transactions, feature configurations, state, module layouts, or scheduler nondeterminism. Equality here does not prove a general typed-bijection property or prevent ID escape on another path. Hash collision resistance and correctness of the native runtime, instrumentation, local compiler, and state commitment are assumptions of this observation.

The executable checks fixture parent digest/root and framework digest, canonical full BCS output bytes against both committed outputs, success and kept Move abort 4, derived outbox leaf intent, amount and root, and no replay obligation. It prints both postroots and the entire 160-byte success leaf. The coordinator checks two allocator observations for the selected prefix and compares full stdout to the baseline. The corpus verifier requires exactly the complete prefix set and compares the complete recorded stdout strings. Hashes cannot replace in-guest checks. The original parent and signatures remain unchanged.

## Reproduce (macOS, offline native build)

Use Python 3.12+, Rust 1.90.0 and a clean local Aptos git checkout containing the pin. Stage outside all git checkouts. `stage.py` reads the pinned git archive, resolves workspace inheritance using the existing host-partition resolver and patches only the copied `aptos-block-executor`; it never writes the Cargo cache. The test-only prefix environment variable is **not** a product toggle. Set `CARGO_TARGET_DIR` to an existing suitable native target rather than copying a large build tree. Allow sufficient free space; the coordinator refuses to start a case below 10 GiB free.

```sh
python3 proofs/tao-nonce-enumeration/stage.py /path/to/aptos-core /path/to/new-stage
cd /path/to/new-stage
export RUSTUP_TOOLCHAIN=1.90.0 CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR=/path/to/warm-native-target
cargo build --bin nonce-native-diagnostic
cd /path/to/ranvier
python3 proofs/tao-nonce-enumeration/run-prefixes.py "$CARGO_TARGET_DIR/debug/nonce-native-diagnostic" 1 999 /path/to/new-results.jsonl
python3 proofs/tao-nonce-enumeration/verify-results.py /path/to/new-results.jsonl
```

The coordinator uses four one-thread sequential VM processes, each bounded to 120 seconds, with a 30-minute overall timeout. It checkpoints each passing result with fsync. It requires a new output file and stops on failure; a partial file is not a successful sweep. It uses macOS `/usr/bin/time -l` for RSS. The 10 GiB check occurs before each case, not continuously during a running case. Keep the fixture and binary immutable throughout the run.

## Observed run

On the local native macOS run, 999/999 unique starts passed in 391.175 seconds; maximum reported per-process RSS was 41,467,904 bytes. Full stdout was identical across all 999 entries. The burn postroot was `36d7c54df8464b38a0e78a4a22466b89c2f2d74525be161d6be76dd53c613b1b`, the replay postroot was `d4ab47de9c1895c2a0e59d3c542e8929a8536451d3d38a301b47bb653bfcd37c`, and the illustrative outbox root was `f78dec0ddde6eb07791310afbbd45c4a78b84a5415e22484ff33c3b5960dcdbd`. Epoch 0, height 1 and index 0 in that leaf are test context, not an accepted L1 head.

The original complete JSONL SHA-256 was `0824a3381de74e547e15f074f92397b7d69ff6a04d850ffa2a713edb0f25bd2e`; it includes timings and completion order, so a rerun need not have the same file hash. The original binary SHA-256 was `bcfc8e47079de8c572b84fcaf402c3b306820dac69749e71ed3e0f455d2434d3`; a rebuilt binary may differ. This is a local observation, not a cryptographic attestation. The input fixture files are in `fixtures/tao-withdraw-linear`; no private keys or chain access are required.
