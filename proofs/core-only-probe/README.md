# SP1 production-parameter core proof experiment

This is **test and development infrastructure**, not a payment proof, a registered circuit, a Subtensor Groth16 proof, or authority to redeem funds. The SP1 `prove_core` / `SimpleProver` path is explicitly documented by upstream as test-only and extremely inefficient; it buffers execution records and is not an admission or settlement service. The only demonstrated program is checked addition. Do not treat its VK as a transaction verifier. A production caller must separately authenticate the program identity and the entire expected public statement.

The driver uses exact SP1 6.10.0 crates. It takes the canonical `CpuSP1ProverComponents::core_verifier` (core FRI config: log blowup 2, 124 queries, proof-of-work bits 16; stacking height 21, max row log 22), uses that verifier for upstream `CpuShardProver` and `SimpleProver`, then calls upstream `prove_core`. It wraps the shards with independently supplied expected public bytes and the SDK circuit version. The unmodified SDK `LightProver` derives the VK from the ELF and its default verifier checks the proof, success status and public bytes. The driver must also get `InvalidPublicValues` from that verifier after flipping a bundled public byte; only then does it save a proof. The unsafe key extraction matches the upstream sequential test path and drops its concurrency permit; this driver has no concurrent proving jobs.

## Observed offline arithmetic result

On the capped Apple Silicon host: guest input records are little-endian u32 123 and 456; expected public bytes `43020000` are independently computed 579. A deny-network interpreter returned exit 0, 4,845 clocks, and those four bytes. One genuine proof shard was generated and verified by the SDK, which also rejected a modified bundled public byte. A separate `proofs/cpu-core-host` `verify-core` invocation verified the saved proof; it rejected changed expected bytes, and an unrelated Ed25519 guest ELF was rejected by the upstream core verifier (`pc_start != vk.pc_start`). All were local, deny-network runs.

| Artifact | SHA-256 |
| --- | --- |
| ELF, 105,992 bytes | `15fd82a27fa4f677f5af37ac30191091bb02c6c43e957f74464a27a679134f5e` |
| input 123 | `a5dcf5b8418dfafec16079148ec90cf81dfc6276c1cce220017c782ecb7d7aea` |
| input 456 | `4b3a8376b004ee675078a76e38a78bf025f99b54e8dcb0bbae24b8265547b6de` |
| expected output | `de778509e6ef0d59357742561f29cf6c6087d9de78e04c266d77434d443bb779` |
| generated proof, 1,450,115 bytes | `070603aabcfe3d8f1430794f114409aaf8a6859f86c05acecff819d89bd59ad5` |

ELF-derived VK `0x00a1fe0aee1c61e35a372f628176f3b57ef66821a62550201c872e49dd9cbfde`. The local proof and inputs remain in `core-only-experiment` under the handoff directory, not in git. This is one observed artifact, not a promise that other proofs serialize identically.

The macOS process watchdog sampled every 150 ms: 29.466 s elapsed, peak RSS 2,362,327,040 bytes, peak physical footprint 2,351,404,736 bytes. It sent SIGTERM at 6 GiB RSS/footprint, <10.5 GiB free disk or 600 s wall; sampling is not a hard ceiling. Independent verification took 5.461 s, peak RSS 613,236,736 bytes. These measurements are for the tiny guest only, not larger programs. `SP1CoreOpts::default()` was used: 16,777,216 trace chunk memory entries, five slots, 2^24 cycle-estimate shard size, element threshold 402,653,184 and row-height threshold 2^22. These are sizing controls, not guaranteed memory bounds.

## Reproduce on a separately budgeted macOS machine

Use the [SP1 6.10.0 guest compiler and documented RV64 flags](../../docs/evidence/sp1-guest-dependency.md), cached dependencies, Rust 1.98.0 for the host and an existing target where possible. The host compile may be large; do not build concurrently against an unbudgeted shared disk. Set `CARGO_TARGET_DIR` to your chosen host target, `GUEST_TARGET` to the guest target, and set `SP1_RUSTC` to the official SP1 RV64 compiler path. Generate the expected bytes independently:

```sh
python3 -c 'from pathlib import Path; Path("a.bin").write_bytes((123).to_bytes(4,"little")); Path("b.bin").write_bytes((456).to_bytes(4,"little")); Path("expected.bin").write_bytes((579).to_bytes(4,"little"))'
cargo +1.98.0 build --release --offline --locked --manifest-path proofs/core-only-probe/Cargo.toml
RUSTC="$SP1_RUSTC" CARGO_TARGET_DIR="$GUEST_TARGET" \
  RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup' \
  cargo +1.98.0 build --release --offline --locked --target riscv64im-succinct-zkvm-elf --manifest-path proofs/core-only-probe/guest/Cargo.toml
ELF="$GUEST_TARGET/riscv64im-succinct-zkvm-elf/release/sp1-tiny-add-probe"
PROVER="$CARGO_TARGET_DIR/release/sp1-core-only-experiment"
# On macOS: start a deny-network job and immediately attach the sampled guard.
sandbox-exec -p '(version 1)(allow default)(deny network*)' env -i PATH=/usr/bin:/bin HOME="$HOME" TMPDIR=/tmp RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 "$PROVER" "$ELF" expected.bin core.proof a.bin b.bin &
PID=$!
python3 proofs/core-only-probe/watch.py "$PID" "$PROVER" .
wait "$PID"
```

`core.proof` must not exist. Check the child `wait` exit status and the guard log; do not interpret watchdog termination as success. Apply an independently enforced memory/disk budget on other platforms, and use isolated local inputs only. The guard uses macOS `libproc`; it neither restricts compile-time resource use nor guarantees a hard cap. Never enable SP1 mock or experimental verification to make this work.

## Sponsored-authentication precheck: default-sizing attempt, no proof

The separately implemented #121 guest is an authentication precheck, not a payment transition or settlement. For its genuine success fixture, the pinned interpreter returned exit 0 at 3,136,251 clocks and 243 public bytes. The output matched the independently reconstructed expected statement (SHA-256 `83784be6b63d6155ae0421b22bc6b8d3b6efd3bf2fa31e1c7c06b8ee309dcaa9`); ELF SHA-256 `00e5f510fa5ae75b4910979cd12146cbe4dd0892c8ad9edfbbed6e9bf3a00760`. Upstream `generate_records` with default options returned one execution record; peak sampled RSS was 1,604,796,416 bytes and peak physical footprint 1,597,133,888 bytes in 5.344 s. Its postprocessing `estimated_trace_area` was zero, so it is not a usable proof-memory estimate.

A single deny-network proof attempt with the same canonical prover parameters and six actual witness records passed core setup, then exceeded the 6-GiB sampled limit during `proving core`. The guard sent SIGTERM after 105.465 s; the over-limit sample had physical footprint 6,451,590,656 bytes and RSS 5,718,687,744 bytes, while peak sampled RSS was 5,828,444,160 bytes and free disk was 16,818,053,120 bytes. Sampling is not a hard cap. No proof was written and no sponsored proof was verified. Do not interpret the arithmetic proof as proof of this precheck. Logs and fixture references remain in the local `core-only-experiment` and `sponsored-auth-evidence` handoff directories.

On a separately authorized machine with a larger measured resource budget, use the same guarded command above with the independently pinned `check-sponsored` ELF, independently reconstructed expected bytes, and the six input records in this order: `success.root`, `success.signed`, `success.sender.state`, `success.payer.state`, `success.chain`, `success.features.state`. The exact fixture format and semantics are documented in `proofs/signed-account-precheck/SPONSORED.md` from #121. A successful precheck proof still does not authenticate the parent root, perform the VM transition, or establish payment settlement.

## Lower shard thresholds: measured sizing and a genuine sharded precheck proof

The upstream executor reads sharding thresholds in `SP1CoreOpts::default()`, which reads the `ELEMENT_THRESHOLD` and `HEIGHT_THRESHOLD` environment variables (defaults 402,653,184 elements and 4,194,304 rows). These controls only change how execution is partitioned into records: `ShapeChecker::check_shard_limit` splits a shard once its estimated trace area reaches the element threshold, and `SplitOpts::new` derives the per-table deferral thresholds from the same value. They do not change the verifier. The driver still constructs the canonical `CpuSP1ProverComponents::core_verifier` core FRI parameters, and the SDK `LightProver` still checks the ELF-derived verifying key, shard consistency, contiguity, and the expected public bytes. A lower threshold is a sizing experiment, not a weaker proof, and the driver now logs its resolved `SP1CoreOpts` so every guarded log shows which thresholds applied.

The new `src/bin/shard-sweep.rs` probe measures the partitioning without proving anything. It pins an explicit `ShardingThreshold`, mirrors the upstream `SplitOpts::new` fixed-area floor check, runs the same `generate_records` path the driver proves from, and reports record counts, per-record cycle spans and event volumes:

```sh
cargo +1.98.0 build --release --offline --locked --manifest-path proofs/core-only-probe/Cargo.toml
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env -i PATH=/usr/bin:/bin HOME="$HOME" TMPDIR=/tmp RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 \
  "$CARGO_TARGET_DIR/release/shard-sweep" "$ELF" ELEMENT_THRESHOLD HEIGHT_THRESHOLD \
  "$F/success.root" "$F/success.signed" "$F/success.sender.state" \
  "$F/success.payer.state" "$F/success.chain" "$F/success.features.state"
```

For the real `check-sponsored` success witness (ELF SHA-256 `00e5f510fa5ae75b4910979cd12146cbe4dd0892c8ad9edfbbed6e9bf3a00760`, 72,761 instructions, 3,136,251 cycles, 243 expected public bytes), the probe measured a fixed trace-area floor of 2,482,240 elements and this record ladder at the default 4,194,304-row height threshold. Peak sampled RSS stayed at 1.22-1.60 GiB across the ladder; the run at the default threshold is the prior `generate_records` measurement. The witness needs roughly 160 million trace elements in total, so the default 402,653,184-element threshold keeps it in one record while lower thresholds split it into near-uniform execution shards plus a final record that carries the deferred global memory events.

| `ELEMENT_THRESHOLD` | records | execution shards | cpu events per execution shard | deferred-globals record |
| --- | --- | --- | --- | --- |
| 402,653,184 (default) | 1 | 1 | 3,136,251 | packed into last shard |
| 134,217,728 (2^27) | 2 | 2 | 2,661,612 / 474,639 | packed into last shard |
| 67,108,864 (2^26) | 4 | 3 | 1,285,961 / 1,293,073 / 557,217 | separate, 0 cycles |
| 33,554,432 (2^25) | 7 | 6 | about 601,000 each | separate, 0 cycles |
| 16,777,216 (2^24) | 13 | 12 | about 272,000 each | separate, 0 cycles |

### Observed guarded sharded proof

With `ELEMENT_THRESHOLD=33554432` the unmodified #142 driver produced and saved a genuine proof of the real sponsored precheck witness on the shared host, entirely inside the existing guard: deny-network sandbox, sampled 6-GiB RSS/physical-footprint limit, 10.5-GiB free-disk limit, 600-s wall limit, 2 Rayon and 2 Tokio worker threads. The driver generated 7 shards in 3,136,251 cycles (matching the interpreter), the SDK `LightProver` verified the proof against the ELF-derived verifying key and the independently reconstructed 243 public bytes, and it rejected its own flipped-public-byte control before saving. Sampled wall time was 273.623 s, peak sampled RSS 5,463,048,192 bytes, peak sampled physical footprint 5,458,391,808 bytes, and free disk stayed above 16 GiB. The saved proof is 10,055,596 bytes, SHA-256 `d6f17c307bc0fe08d3620cc6e957a510fb191c0dc32bde365ae323b6524c4d33`, with verifying key `0x00762b702bb7f4c952056dc424627d84fbe6f3834ad251627a305cb81a6a3681`.

The #120 `verify-core` verifier built from this tree independently reproduced all three checks on the saved proof: the positive verification printed `Verified local SP1 CPU core proof: vk=0x00762b702bb7f4c952056dc424627d84fbe6f3834ad251627a305cb81a6a3681 public_bytes=243` (7.890 s, peak RSS 651,247,616 bytes), a one-bit-changed expected statement failed with `verified public values differ from expected`, and an unrelated arithmetic ELF failed with `pc_start != vk.pc_start`.

`ELEMENT_THRESHOLD=16777216` (13 executor records) proved the same witness under the identical guard and also succeeded: 304.755 s sampled wall, peak sampled RSS 4,144,103,424 bytes, peak sampled physical footprint 4,063,373,696 bytes, proof 18,738,360 bytes, SHA-256 `45b8fbc4fd39f133cac6d04d88b90f75b35248b250814e2e026a1a7781a582da`, the same verifying key, the same 3,136,251 cycles, and the same three `verify-core` outcomes (positive, wrong-output, wrong-key). The two runs bound the tradeoff on this host: halving the threshold removed about 1.3 GiB of peak sampled memory, cost about 31 s of wall time, and grew the serialized proof by about 8.7 MiB, while the unsharded default-threshold attempt had already exceeded the same 6-GiB guard. Sampling is not a hard cap and these numbers are for this witness and host only, not a promise about other programs.

This is a proof of the #121 sponsored authentication precheck statement only. It is not a payment transition, a Subtensor Groth16 proof, a settlement, or authority to release funds, and it does not authenticate the parent root beyond what the witness fixtures independently establish.

## Streaming size measurement for the deposit-system witness

The `src/bin/stream-size.rs` probe measures sharding for witnesses too large for `generate_records`-style retention. It streams execution chunk by chunk exactly like upstream `generate_records` Phase 1 (`MinimalExecutorRunner::try_execute_chunk`), but drops each trace chunk after replaying it through the public `SplicingVMEnum` splicing loop, which it mirrors from `sp1-core-machine` 6.10.0 `utils/prove.rs` to count the shards each chunk splices into without materializing execution records. The probe never proves anything and hard-bounds the executor child process at 4 GiB with the upstream `memory_limit` option.

```sh
cargo +1.98.0 build --release --offline --locked --manifest-path proofs/core-only-probe/Cargo.toml
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env -i PATH=/usr/bin:/bin HOME="$HOME" TMPDIR=/tmp RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 \
  "$CARGO_TARGET_DIR/release/stream-size" "$ELF" ELEMENT_THRESHOLD HEIGHT_THRESHOLD \
  "$PARENT" "$RECORDS"
```

### Measured on the experimental deposit-system ELF (2026-12-03 baseline)

The baseline ELF (SHA-256 `5809b74953520f8de71cfc820ea35e2d0c05051edf885d637231835c95eed509`, 13,869,288 bytes, 1,480,936 instructions) executes the real private two-deposit Move system call against the frozen parent (`787a29b4caed9c814762f657e027af09f8be5d583b225b317c950349ca62ed20`) and witness record batch (`b9cf973860710a8be8b7836d57e5761b8a6bcc3e5dd93b4bf050f30b071b3d05`), returning 328 public bytes (`47ea9243f523171012e1cb0c767d7f0a3a0a8a6d6e43f5c6e0b17567758cf954`). Every probe run below completed the full program under the standing deny-network guard with the sampled watchdog attached; `runner.global_clk()` returned exactly 247,370,536 on every run, matching the pinned interpreter. The final ELF may differ when additional checks land, so this baseline is experimental.

| `ELEMENT_THRESHOLD` | spliced execution shards | wall | peak sampled RSS | mem-read entries |
| --- | --- | --- | --- | --- |
| 402,653,184 (default) | 34 | 14.798 s | 814,088,192 B | 61,608,323 |
| 134,217,728 (2^27) | 117 | 11.753 s | 817,725,440 B | 61,608,323 |
| 67,108,864 (2^26) | 315 | 15.074 s | 817,266,688 B | 61,608,323 |
| 33,554,432 (2^25) | 2,096 | 9.757 s | 823,017,472 B | 61,608,323 |

Four trace chunks were produced (16,777,216 entries each except the last), execution splices into near-threshold shards, and the fixed trace-area floor for this ELF is 26,421,504 elements, so `ELEMENT_THRESHOLD` below about 26.5 million asserts in upstream `SplitOpts::new`; 2^24 is impossible. The probe counts 6 spliced shards for the sponsored witness at 2^25, matching the six execution records of the verified #153 proof, which validates the counting loop against upstream behavior. The witness needs roughly 13 billion execution trace elements in total.

### Feasibility verdict for a complete guarded core proof of this baseline

From the #153 measurements (per-shard prove memory about 2.35 GiB base plus roughly 99 bytes per trace element, and about 0.31 us per trace element of proving on two threads), this witness cannot produce a complete guarded proof on this host under the standing limits, whatever the memory strategy:

- **generate_records retention is memory-infeasible**: the driver's upstream path buffers all chunks and all execution records; scaling the measured sponsored record volume by the 79x cycle count puts records alone well above the 6-GiB guard.
- **Streaming per-shard generation fixes memory but not time**: a prove-and-drop loop over the public `SplicingVMEnum`, `trace_chunk`, `emit_globals`, `ExecutionRecord::defer`/`split`, and `SimpleProver::prove_shard` APIs can keep peak RSS near 3-3.5 GiB at 2^25-sized shards, and the unmodified SDK `LightProver` can still verify the final `SP1Proof::Core` bundle of all contiguous shards exactly as it did for the 7- and 13-shard #153 proofs. But 2^25 is the only memory-safe threshold (2^26 already projects past 6 GiB and 2^24 is below the fixed-area floor), giving about 2,096 shards.
- **Time is the binding constraint**: roughly 13 billion elements times the measured 0.31 us per element is about 67 minutes of shard proving alone, plus per-shard overheads across about 2,096 shards and a final verification pass, against the 600 s wall limit: about 9-20x over. The 600 s budget affords about 1.9 billion elements of proving work.

No proof attempt was made for this witness; the constraint above is measured, not speculated. A complete proof would need either a separately authorized wall-time budget of roughly 1.5-3 hours at 2^25 with the same memory guard, or the production distributed prover, which is out of scope here. A streaming prover would also have to replicate the upstream deferral orchestration exactly, since `generate_records` is the only upstream entry point and it is not factored for streaming; the probe demonstrates the counting half of that loop against the public APIs.
