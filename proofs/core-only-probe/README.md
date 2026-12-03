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

## Sponsored-authentication precheck: bounded attempt, no proof

The separately implemented #121 guest is an authentication precheck, not a payment transition or settlement. For its genuine success fixture, the pinned interpreter returned exit 0 at 3,136,251 clocks and 243 public bytes. The output matched the independently reconstructed expected statement (SHA-256 `83784be6b63d6155ae0421b22bc6b8d3b6efd3bf2fa31e1c7c06b8ee309dcaa9`); ELF SHA-256 `00e5f510fa5ae75b4910979cd12146cbe4dd0892c8ad9edfbbed6e9bf3a00760`. Upstream `generate_records` with default options returned one execution record; peak sampled RSS was 1,604,796,416 bytes and peak physical footprint 1,597,133,888 bytes in 5.344 s. Its postprocessing `estimated_trace_area` was zero, so it is not a usable proof-memory estimate.

A single deny-network proof attempt with the same canonical prover parameters and six actual witness records passed core setup, then exceeded the 6-GiB sampled limit during `proving core`. The guard sent SIGTERM after 105.465 s; the over-limit sample had physical footprint 6,451,590,656 bytes and RSS 5,718,687,744 bytes, while peak sampled RSS was 5,828,444,160 bytes and free disk was 16,818,053,120 bytes. Sampling is not a hard cap. No proof was written and no sponsored proof was verified. Do not interpret the arithmetic proof as proof of this precheck. Logs and fixture references remain in the local `core-only-experiment` and `sponsored-auth-evidence` handoff directories.

On a separately authorized machine with a larger measured resource budget, use the same guarded command above with the independently pinned `check-sponsored` ELF, independently reconstructed expected bytes, and the six input records in this order: `success.root`, `success.signed`, `success.sender.state`, `success.payer.state`, `success.chain`, `success.features.state`. The exact fixture format and semantics are documented in `proofs/signed-account-precheck/SPONSORED.md` from #121. A successful precheck proof still does not authenticate the parent root, perform the VM transition, or establish payment settlement.

### Smaller execution shards: source assessment only

The pinned `sp1-core-executor` 6.10.0 `vm/shapes.rs::ShapeChecker::check_shard_limit` splits on `SP1CoreOpts.sharding_threshold` trace-element or row-height limits (`ELEMENT_THRESHOLD`, `HEIGHT_THRESHOLD`). `SHARD_SIZE` is an event-allocation estimate, not a guaranteed execution-shard boundary. These options are separate from the production FRI parameters: `sp1-prover/src/components.rs::CoreProver::verifier` fixes the canonical core verifier, and `sp1-prover/src/verify.rs::SP1Verifier::verify` checks the supplied VK, shard consistency, contiguity, and completeness. Therefore smaller execution shards are an **unmeasured hypothesis**, not a different or weakened verifier. They might reduce peak shard proving memory, but no lower-threshold sponsored proof has been generated or checked here.

Arbitrarily lowering a threshold can fail before proving: `SplitOpts::new` requires the threshold to cover the ELF-dependent fixed program, byte and range costs, and `SplicingVM::new` additionally requires `HALT_AREA` and `HALT_HEIGHT`. The test-only `generate_records` retains trace chunks and generated execution records before sequential proving, so more, smaller shards do not guarantee a lower overall peak. A future experiment must measure actual record count, trace shapes, peak RSS/footprint, total disk and completion, then use the unmodified SDK verifier and the same wrong-output/wrong-ELF controls. Do not change verifier FRI settings or assume any particular smaller threshold is safe. No smaller-threshold attempt was run on this host.

### Exact default-sizing sponsored retry on a separate authorized macOS host

First check out #121 and this PR, build the same host and guest from their pinned locks, independently reconstruct and authenticate the expected statement, and set `ELF` to the built #121 `check-sponsored`, `EXPECTED` to the independently reconstructed success public bytes, `F` to #121's `proofs/signed-account-precheck/fixtures/sponsored` directory, `PROVER` to this PR's built driver, and `OUT` to a new proof path. Check the ELF and expected SHA-256 values above before running. The following intentionally leaves the default sizing unchanged; adjust the machine's separate external memory/disk/time guard to its authorized budget rather than reusing this shared host or lowering cryptographic checks:

```sh
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env -i PATH=/usr/bin:/bin HOME="$HOME" TMPDIR=/tmp RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 \
  "$PROVER" "$ELF" "$EXPECTED" "$OUT" \
  "$F/success.root" "$F/success.signed" "$F/success.sender.state" \
  "$F/success.payer.state" "$F/success.chain" "$F/success.features.state" &
PID=$!
# Attach a resource monitor appropriate to the separate host immediately.
wait "$PID"
```

This command does not itself enforce a resource cap. Preserve the log and child exit code; success requires the driver's unmodified SDK verification and modified-public-value rejection before it saves `OUT`. Independently repeat #120's `verify-core` with the trusted ELF/expected statement and wrong-output and wrong-ELF controls. Do not run this as an unguarded shared-host job. Any later smaller-shard test is a separate, explicitly measured proposal, not a claim about this default-sized attempt.
