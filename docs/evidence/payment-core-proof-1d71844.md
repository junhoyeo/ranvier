# Local chain184 payment core proof at 1d71844

**In short.** This note asks whether the chain184 payment guest built at `1d71844` can actually be proven, not just executed. One SP1 core proof was generated on a local CPU in 1,321.273 seconds over 38,596,533 cycles, and a separate offline verifier accepted it and rejected a flipped public byte. It is a core proof only (19,472,594 bytes, not compressed, not Groth16), and the publication and predecessor in its context are synthetic. The later Groth16 proof of the same ELF is in [payment-groth16-1d71844.md](payment-groth16-1d71844.md).

*Checked at `63def1e` (2026-12-06).* **Every absolute `/Users/...` path in this note is machine-local, unpublished evidence that is not in this repository.** Repository equivalents, where they exist:

| Local item | In the repository |
| --- | --- |
| Witness and envelope inputs | [`crates/ranvier-aptos-executor/fixtures/chain184-payment-pins/`](../../crates/ranvier-aptos-executor/fixtures/chain184-payment-pins/) `witness.bcs` and `envelope.bcs`; their SHA-256 values equal the two pins in the table below (recomputed) |
| Expected 873 public bytes | `contracts/tao-proof/test/vectors/payment-1d71844.public`; SHA-256 equals the pin below (recomputed) |
| Guest source | `proofs/chain184-settlement-draft/` |
| Verifier source (`shard-sweep/proofs/cpu-core-host/src/bin/verify-core.rs`) | `proofs/cpu-core-host/src/bin/verify-core.rs` has the same name and role. That the recorded binary was built from exactly this file was not verified. |
| ELF, proof, context, logs, telemetry, supervisor | not tracked |

The ELF and proof files still present in the local directory hash to the two values in the table below, and `proof-receipt.json` there records `elapsed_s` 1321.273 and a peak of 38,121,515,456 bytes. The `verify-core` binary path under `native-transition-progress-22am9krj/` no longer existed on the originating machine on 2026-12-06.

On 2026-12-05, a single local CPU core proof was generated and independently
verified for commit `1d718441d9a6dfd7f22a929239e83e1e1dca621a`. The
proof is not compressed or Groth16 and was not submitted to or accepted by L1.
The publication and predecessor are synthetic; this is not an authenticated
production settlement or a funded configuration. The input context contains
synthetic values and is not replaced by the derived verification key.

## Pins and results

| Item | Value |
| --- | --- |
| ELF SHA-256 | `50722420fad5438e317ce26d168e7c7351cf2431d9d363580fbee0bb960d659d` |
| Witness SHA-256 | `95b2d1c0b644b3befc554c2535737c1ce8134b91cfbd25392bf5ed70d4de8068` |
| Envelope SHA-256 | `d325ec71ff3f9a193fdd040249ee5c135fb43bbd26a29979c6838d4d8d9283b4` |
| Context SHA-256 | `ae8924eb9424d5dde08b4047b78f48057e4ed29b7fd906842bc5206c392bd236` |
| Expected 873 public bytes SHA-256 | `ead41f43550dfb40a795f8f382f69b1359db5041152329633a66e42b41f7558a` |
| Offline ELF-derived SP1 verification key | `0x00789e57b7f9f702bd2e25d97ba4be72d48023b08c2a03affd4fb1ccea8129a8` |
| Proof SHA-256 | `40e512761c7494e7dabe244926afaf268a0ffed07cc809524752473fcb81bd7c` |
| Serialized proof size | 19,472,594 bytes |
| Cycles / core shards | 38,596,533 / 13 |
| Supervisor elapsed | 1,321.273 seconds |
| Peak sampled tree RSS or physical footprint, 0.25 s monitor | 38,121,515,456 bytes |
| Peak sampled RSS / footprint, 5 s telemetry | 30,089,379,840 / 36,347,485,504 bytes |

The guarded interpreter independently returned exit 0, 38,596,533 clocks,
and the exact 873 expected bytes. The core prover also verified its result.
A separate SP1 6.10 `LightProver` verifier loaded the serialized core proof,
derived the key from the pinned ELF, verified the proof, and required exact
public-byte equality. It then flipped the first public byte and required
`SP1VerificationError::InvalidPublicValues`; the combined control exited 0.
The proof log contains `WARNING: Using insecure random number generator` from
execution; this warning is recorded rather than treated as a production security
qualification.

## Commands and artifacts

The local artifacts and receipts are in
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/payment-proof-1d71844/`.
The input order is witness, envelope, context. The expected output is not a
guest input. `proof-receipt.json` has all input paths, SHA-256 pins, limits,
and the supervisor result; `proof.log`, `telemetry.jsonl`, `verify.log`,
`vkey.log`, `build.log`, and `interpreter/receipt.json` retain raw evidence.
These local files are not committed and may not be available on other machines.

The ELF was built in the clean tracked 1d71844 worktree using the existing warm
`rv64-target`, with locked offline dependencies and the SP1 6.10 toolchain:

```sh
ROOT=/Users/junhoyeo/ranvier-worktrees/perf-chain184-guest-cycles
export RUSTC=/Users/junhoyeo/ranvier-worktrees/alpha-qualification-5ze850zl/guest/rv64/toolchain/bin/rustc
export CARGO_TARGET_DIR="$ROOT/rv64-target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup --cfg tokio_unstable'
export CC_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-gcc CFLAGS_riscv64im_succinct_zkvm_elf='-march=rv64im -mabi=lp64'
export AR=riscv64-unknown-elf-ar RANLIB=riscv64-unknown-elf-ranlib AR_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-ar RANLIB_riscv64im_succinct_zkvm_elf=riscv64-unknown-elf-ranlib
cd "$ROOT/proofs/chain184-settlement-draft"
cargo build --release --offline --locked --target riscv64im-succinct-zkvm-elf
```

The ELF was copied to the artifact directory and hashed. The interpreter was
run with `guarded_interpreter.py positive` and explicit ELF, witness and
envelope hashes, the context and expected bytes. The local offline vkey tool
was run under `(version 1)(allow default)(deny network*)` sandbox policy.

The single proof used the existing streaming prover (binary SHA-256
`49811daf39b02c41aedce2b50a060a40484e74f10805dd24686191f823298c5e`)
and a copy of the existing supervisor changed only from two to four Rayon and
Tokio threads (supervisor SHA-256
`b97325979011d9babe33fe53aa6f1149536eab585014714b264010c9e42026d1`).
The supervisor enforces a 40 GiB sampled tree-memory limit and six-hour wall
limit, checks all file pins, and invokes the prover in a no-network sandbox.
The wrapper-smoke thresholds were element 402,653,184 and height 4,194,304.
The SP1 prover itself reported an internal 24 GiB memory option, distinct from
the supervisor's 40 GiB process-tree limit. No disk threshold was added.
The macOS idle-sleep assertion and persistent process were started as:

```sh
OUT=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/payment-proof-1d71844
caffeinate -i /usr/bin/python3 "$OUT/proof-supervisor.py" "$OUT/config.json" > "$OUT/supervisor.log" 2>&1
```

The independent verifier binary SHA-256 is
`9f32078d0fc0b780e0ec86d208eb44fec9b5ab2acbb6580ff854445761d1f3f0`;
its source is the local `shard-sweep/proofs/cpu-core-host/src/bin/verify-core.rs`.
It ran under the no-network sandbox:

```sh
VERIFY=/Users/junhoyeo/ranvier-worktrees/native-transition-progress-22am9krj/cpu-core-proof/release-target/release/verify-core
EXPECTED=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/fresh-payment-vkey-control-1/expected-public.bin
caffeinate -i /usr/bin/sandbox-exec -p '(version 1)(allow default)(deny network*)' "$VERIFY" "$OUT/payment.elf" "$EXPECTED" "$OUT/payment.proof"
```
