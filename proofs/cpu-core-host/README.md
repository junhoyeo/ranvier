# Prove a local precheck with SP1 CPU core proofs

This standalone test host takes a trusted RV64 ELF, a file of independently expected public bytes, a new output directory and one or more raw stdin records. It calls the pinned `sp1-sdk` 6.10.0 blocking API: `.cpu()`, program setup, `.core()`, then `verify` with that program's verifying key and the default required success exit code. It requires a nonempty core proof and an exact, nonempty public-value match. As a negative control, SDK verification must reject a flipped public byte. Only then does it write `core.proof` (SDK serialization) and `public.bin`. Use the printed VK **only for the ELF you checked**. This is a local qualification tool, not a verifier for untrusted submissions or a source of trusted program identity.

## Verify a previously generated core proof offline

The `verify-core` binary is a separate verifier. It loads the SDK proof bundle, requires a nonempty core proof, and derives the program VK from a **trusted, independently identified ELF** with `LightProver::setup`. It calls the SDK default verifier with the default required success status, compares the verified public bytes to a **trusted, independently obtained** expected file, and requires the SDK to reject a changed public byte. It does not generate proofs, check state provenance, select an authorized ELF, or submit transactions. A caller-supplied ELF or expected statement is not a trust anchor. Never accept this result as proof of a payment without the complete authenticated payment statement and authorization checks.

With the existing locked host build environment and populated offline cache described below:

```sh
cargo +1.98.0 build --release --offline --locked --manifest-path proofs/cpu-core-host/Cargo.toml --bin verify-core
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  "$CARGO_TARGET_DIR/release/verify-core" "$ELF" "$EXPECTED" "$PROOF"
```

`PROOF` is an SDK `SP1ProofWithPublicValues` file such as `core.proof` from the generator below. Missing, invalid, non-core, wrong-ELF, unsuccessful, or mismatched-output proofs must fail. This is native core verification, not Subtensor Groth16 or settlement. On this host, the release binary was built offline against the cached pinned SDK. Under a deny-network sandbox, missing proof, malformed proof, and empty expected bytes each exited with status 1. No genuine proof was available for a positive test on this host; this path does not demonstrate a successful proof.

## Observed result on the capped Apple Silicon host: **no proof**

Both debug and optimized CPU SDK builds linked with Rust 1.98.0, without network access during build or proving after the locked crates were cached. The official 7,434,488-byte `vk_map.bin` in the prover crate has SHA-256 `24cd296179e3490509cdb770a7af5c09470ee2f9232296c1033aed336565bb12`. The 576-byte fixture passed the native Aptos `verify_signature()` check. Its independently computed expected public bytes were `affb0bc86d53f35707658c3fd174ae7633b801b234e0deb04b2fad12d1523ac4`. These are **not** proof output.

| CPU build | Result of the actual local attempt | Elapsed | Peak sampled RSS |
| --- | --- | ---: | ---: |
| Debug, no debug symbols | SIGXCPU at the 900 CPU-second limit. Last SDK log: `initializing cpu prover`; never reached the program-VK log. | 532.56 s | 3,074,408,448 bytes |
| Release, `opt-level=2`, stripped | The 6-GiB RSS/physical-footprint watchdog sent SIGTERM **during `ProverClient::builder().cpu().build()`**, before `setup(elf)`. | 33.78 s | 7,310,770,176 bytes |

The watchdog sampled every 150 ms; the first over-limit sample in release had physical footprint 7,003,520,640 bytes and 13,106,659,328 bytes of free disk. The threshold is not a hard allocation ceiling. Both runs also had a 600 s wall-time limit and a 10.5-GiB free-disk guard. The release build reused the pinned host runner binary through upstream's `SP1_CORE_RUNNER_OVERRIDE_BINARY` build setting to avoid a redundant nested build. That binary is not invoked by the portable Apple Silicon executor. Runtime used clean environment variables, `nice -n 12`, the worker settings below and a macOS `deny network*` sandbox. Neither process wrote `core.proof` or `public.bin`. No program VK, proof, verified public value, or proof latency is available. The previously published 811,080 emulator clocks belong to an execution-only run, not these proving attempts.

Why setup is expensive: pinned [`SP1ProverEngine::new`](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/prover/engine.rs) constructs its recursion prover before its core prover. [`SP1RecursionProver::new`](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/prover/src/worker/prover/recursion.rs) loads the release VK map and prepares compose, deferred and shrink programs and keys. That initialization is local; it happens before the host requests `.core()`. This explains the work on the builder path, not the exact allocation that crossed the threshold. The Groth16 artifact path is in `run_groth16`, which this host never requests. With the required pinned [CPU builder](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/sdk/src/blocking/cpu/builder.rs) we found no supported way to skip recursion initialization and still prove on the CPU with verification intact. `core_opts` controls execution sizing, not the initialization path. We did not measure guest execution or actual proving memory in the release run. No VK/attestation was substituted. Retry on a separately budgeted local machine; do not treat the earlier emulator differential as proof verification.

## Reproduce the legacy Ed25519 case

Use [the #69 guest and native Aptos exporter](../ed25519-precheck/README.md). No signing key or wallet is needed. `prepare_ed25519.py` calls the native exporter on the checked-in public fixture, checks the legacy BCS layout and Aptos signing domain, and computes the expected digest from the projected bytes with Python's SHA3-256, independently of SP1. No emulator result is used as a proof or an expected value.

From the repo root, with `ELF` and `PROJECTOR` pointing at the trusted programs built as in that README:

```sh
export CARGO_TARGET_DIR=/absolute/path/to/a/host/target
export CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_OPT_LEVEL=2
# Use a populated Cargo registry. Fetch the locked host crates first if necessary.
cargo +1.98.0 build --release --offline --locked --manifest-path proofs/cpu-core-host/Cargo.toml
results=$(mktemp -d)
python3 proofs/cpu-core-host/prepare_ed25519.py "$PROJECTOR" "$results/native"
n="$results/native"
shasum -a 256 "$ELF"  # Recorded ELF: 56d8f22485eb75ee000091cfe6451937eff219a69e9e9a50073f877783d9aff5
mkdir "$results/home" "$results/tmp"
# On macOS, deny all network access (including loopback), start with an empty
# environment, and retain only the explicit resource settings below.
sandbox-exec -p '(version 1)(allow default)(deny network*)' env -i \
  PATH=/usr/bin:/bin HOME="$results/home" TMPDIR="$results/tmp" \
  RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 SP1_WORKER_NUM_CORE_WORKERS=1 \
  SP1_WORKER_NUM_SETUP_WORKERS=1 SP1_WORKER_NUM_SPLICING_WORKERS=1 \
  SP1_WORKER_NUMBER_OF_SEND_SPLICE_WORKERS_PER_SPLICE=1 \
  MINIMAL_TRACE_CHUNK_THRESHOLD=1048576 TRACE_CHUNK_SLOTS=2 RUST_LOG=info \
  "$CARGO_TARGET_DIR/release/ranvier-cpu-core-precheck" "$ELF" "$n/expected.bin" \
  "$results/verified" "$n/raw.bcs" "$n/public-key.bin" "$n/signature.bin"
```

The sizing variables limit worker parallelism and trace buffering, **not total host RSS**. On shared hardware use an external wall-time, disk and memory guard. Never fall back to a different proof mode or turn off VK checks if the run exceeds its limit. All SP1 packages in the lockfile are `6.10.0` ([upstream revision](https://github.com/succinctlabs/sp1/tree/d83ed91f96701209613720708f36ffce0e98ed33)); the prover crate includes its release `vk_map.bin`. The SDK has only `blocking` enabled, not `network`, `cuda`, `native-gnark`, `experimental`, or TEE features. The host does not instantiate mock mode, request a remote attestation, or fetch Groth16 proving circuits.

A successful run proves only this guest's strict signature check over opaque bytes. It does not bind the signing key to current account state, run Move, compute fees, authenticate a ledger transition, or settle anything. For a future complete signed-state guest, reuse the host only after building and independently identifying that ELF and obtaining the exact expected full public statement from native execution. The Ed25519 VK and digest cannot stand in for that evidence.
