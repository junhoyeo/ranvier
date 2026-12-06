# SP1 guest check: a bytecode verifier ELF, no Move transition proof

> **Historical: describes the repository at `ceaac20` (2026-12-03), and is superseded for the question "can the signed transition build and run on SP1".** Later merged work did build and execute signed-payment guests, using dependency overlays that this note did not have: PR #188 (`proofs/chain184-settlement-draft/`) and the local proofs recorded in [payment-core-proof-1d71844.md](payment-core-proof-1d71844.md) and [payment-groth16-1d71844.md](payment-groth16-1d71844.md). The compiler pins, the `getrandom` findings and the native reference digests below remain valid as a record of that commit. Last checked against commit `63def1e` (2026-12-06).

**In short.** This note asked, at `ceaac20`, whether Ranvier's code links for the SP1 RV64 guest target. A small guest that only runs the Move bytecode verifier did link (a 1,497,728-byte ELF). A guest calling the full signed-transaction adapter did not: it first failed on `getrandom` 0.1.16. At that commit no signed transition had run in SP1 and no proof existed. The note also records native reference outputs for the fixtures a guest would later have to match.

At Ranvier `ceaac20a9f346ac976878023488fe47f12efc34f`, the [static Move bytecode verifier guest](../../proofs/move-bytecode-verifier/src/main.rs) linked on SP1 RV64. A separate guest that calls the full signed-transaction adapter did not: the first target error with the official SP1 entrypoint was `getrandom` **0.1.16**. No signed transition ran in SP1. There is no transition ELF, program key, guest execution trace, committed public output or proof. An upstream proof verification would not change this result.

## Supported RV64 compiler and standalone dependency checks

The [settlement design](../design/native-alpha-settlement.md) suggests SP1 `d83ed91f96701209613720708f36ffce0e98ed33` ([circuit `v6.1.0`](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/SP1_CIRCUIT_VERSION), [workspace package `6.10.0`](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/Cargo.toml)). [The default guest target](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/build/src/lib.rs) is `riscv64im-succinct-zkvm-elf`. The [CLI-selected compiler](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/cli/src/lib.rs) is [`succinct-1.96.0-64bit-v3`](https://github.com/succinctlabs/rust/releases/tag/succinct-1.96.0-64bit-v3), tag commit `b34c6ec6349eea303ee60601229383487d84d775`.

On Apple Silicon the release archive is **313,088,381 bytes**, SHA-256 `a8e9e9695af87d8d1277e7febb8ca238004d634ff489158b32fe04e71fea63b3`. Regular files total **1,053,397,289 bytes** unpacked; allow additional space for Cargo artifacts and dependencies. We used a fresh directory, without linking a global toolchain or installing a prover. The archive has `bin/rustc`, no Cargo. Its compiler reports Rust 1.96.0-dev, commit unknown, LLVM 22.1.2, plus `target_arch="riscv64"` / `target_os="zkvm"`. This meets the adapter's Rust 1.90 minimum. The Aptos pin is `e33e3c1b9e8c4780b488df66fed58ee990de8b16`; the standalone lockfile SHA-256 is `d9595ecb4e4aacd0611bbb604742d32bc1096140ab50c8f45c99a88778da1559`.

Repeat on an Apple Silicon runner with Cargo 1.90.0 and the adapter lockfile's dependencies cached. From the repository root:

```sh
scratch=$(mktemp -d)
archive="$scratch/rust-toolchain.tar.gz"
url=https://github.com/succinctlabs/rust/releases/download/succinct-1.96.0-64bit-v3/rust-toolchain-aarch64-apple-darwin.tar.gz
curl -fLsS --max-filesize 313088381 "$url" -o "$archive" && \
  printf '%s  %s\n' a8e9e9695af87d8d1277e7febb8ca238004d634ff489158b32fe04e71fea63b3 "$archive" | shasum -a 256 -c - && \
  mkdir "$scratch/compiler" && tar -xzf "$archive" -C "$scratch/compiler" || exit 1
export RUSTC="$scratch/compiler/bin/rustc" CARGO_TARGET_DIR="$scratch/target"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_BUILD_JOBS=1
target=riscv64im-succinct-zkvm-elf
```

| Command (from `crates/ranvier-aptos-executor`) | Measured result |
| --- | --- |
| `cargo +1.90.0 build --offline --locked --target "$target" -p move-borrow-graph` | Exit 0, 7.67 s Cargo time; 175,028-byte `.rlib`, SHA-256 `f791bec4103d21ceef02036bc7e5682cbe6b8203cdb1e78e7aad5e28fce042b4`. The archive contains an ELF64 RISC-V **relocatable object**, not an executable guest. |
| `cargo +1.90.0 check --offline --locked --target "$target" -p move-bytecode-verifier` | Exit 101, 37.01 s wall. `getrandom-0.2.17/src/lib.rs:351`: `target is not supported`. |
| `cargo +1.90.0 check --offline --locked --target "$target" --lib` | Exit 101, 3.08 s wall reusing the preceding build cache, same error. Did not reach Move execution. |

For just the first failing dependency, from the repository root run `./tools/check_sp1_guest_dependency.sh "$target"` with the same `RUSTC` and `CARGO_TARGET_DIR`. It uses the unchanged lockfile; Cargo resolves `getrandom` 0.2.17 with `std`. One path is `ranvier-aptos-executor → aptos-crypto → bls12_381 → rand_core → getrandom`. This is a configuration failure at compile time, not an observed request for entropy during payment execution.

## Real SP1 entrypoint: static verifier links; full transition does not

`proofs/move-bytecode-verifier` uses `sp1-zkvm = "=6.10.0"`. The crates.io archive checksum is `4a82fd01010cb37e0a3b1ffdac814641dcb39040f5e4eef86bad5ee1edc9b54d`; `.cargo_vcs_info.json` identifies the exact design revision `d83ed91f96701209613720708f36ffce0e98ed33`. Its [real entrypoint](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/zkvm/entrypoint/Cargo.toml) enables `getrandom` 0.2's `custom` feature. The resolved features of 0.2.17 were `custom,std`, and it compiled. The standalone 0.2.17 failure above is **not** the blocker for this linked guest.

The program reads raw Move script bytes with `sp1_zkvm::io::read_vec`, deserializes a pinned `CompiledScript`, and calls `move_bytecode_verifier::verify_script`. It has **no signed transaction, parent state, state transition, or public commitment**. It is not a settlement verifier; do not register this program's key for settlement.

To reproduce the guest build on the isolated compiler above, run the following from the repository root. Cargo 1.97.1 was used as the host driver. The flags mirror the [pinned SP1 build flags](https://github.com/succinctlabs/sp1/blob/d83ed91f96701209613720708f36ffce0e98ed33/crates/build/src/command/utils.rs), including image base `0x78000000`. Cache the committed guest lockfile's dependencies first (`cargo +1.97.1 fetch --locked --manifest-path proofs/move-bytecode-verifier/Cargo.toml` if needed).

```sh
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
cargo +1.97.1 build --manifest-path proofs/move-bytecode-verifier/Cargo.toml \
  --release --locked --offline --target "$target"
file "$CARGO_TARGET_DIR/$target/release/ranvier-sp1-move-verifier-spike"
```

The measured artifact was a **1,497,728-byte**, statically linked, little-endian RISC-V ELF64 executable, SHA-256 `e25e1d8109d61516f845f000265c4d3fc351efbcad779b73431cc232adad3a26`. This is an observed artifact hash, not a reproducible-build guarantee. No matching host execution tool was installed. The guest was not run on `agent_pay.mv`; no runtime acceptance, cycle count, program key, or proof was measured.

**Full signed-transition check.** In a separate scratch binary we used the same `sp1-zkvm`, the path dependencies `ranvier-aptos-executor` and `ranvier-core`, and the adapter's pinned Merlin patch. We seeded its lockfile from `crates/ranvier-aptos-executor/Cargo.lock` before resolving the SP1 packages. Its guest reads parent and batch bytes via `io::read_vec` and calls `ranvier_aptos_executor::wire::execute(&parent, &batch, ranvier_core::Mode::SequentialOnly, 1)`. With the flags above plus the adapter's `--cfg tokio_unstable`, `cargo +1.97.1 check --release --offline --locked --target riscv64im-succinct-zkvm-elf` failed after **42.96 s**. Both `aptos-block-executor` and `aptos-crypto` depend on `rand` 0.7.3, which pulls `getrandom` **0.1.16** (`std`); that version emits `compile_error!("target is not supported, ...")` at `src/lib.rs:267`. The SP1 entrypoint's support for other `getrandom` versions did not resolve this dependency. No signatures, native functions, or entropy sources were stubbed.

The [target-only entropy partition experiment](../../proofs/signed-transition-check/README.md) removes these two old Rand OS dependencies in scratch and reaches a separate Mio network I/O compile failure. It does not fix the real sequential executor's use of temporary delayed-field IDs.

### Older local toolchain (separate diagnostic)

The existing global `cargo-prove` was [SP1 5.2.2, `bb91c6f`](https://github.com/succinctlabs/sp1/commit/bb91c6f64f8b0b8acd59558541fce8336e967881), guest `rustc 1.88.0-dev`, LLVM 20.1.5. It cannot load the proposed RV64 target. On its RV32 target, the full adapter check stopped at the MSRV gate: the adapter requires Rust 1.90 and `enum-ordinalize`/`enum-ordinalize-derive` 4.4.2 require 1.89. A separate `getrandom` check on RV32 also failed on the unsupported target. These older failures are not the evidence for the supported RV64 result above.

## Signed local reference inputs (native VM only)

The [vault fixture exporter](../../crates/ranvier-aptos-executor/examples/vault_smoke.rs) creates synthetic accounts and signs the actual `agent_pay` bytecode on in-memory genesis. We replayed its existing BCS files using cached native `ranvier-node` and `ranvier-native-ledger` from `7f0811f` (the adapter source and lockfile are unchanged at `ceaac20`). Node SHA-256: `be0c1774af341234442343ff5d88127b0cca1d9dc59f90f5328cf728b60268ce`; ledger SHA-256: `7a851639fcc426476974f6c8250d4b2e836be82ec4b7150486ce6d3584fc62df`. These are not fresh builds at `ceaac20`.

Set `F` to a local `vault_smoke --export` directory and `NODE` / `LEDGER` to the native executables. The single signed payment is `b-alt.bcs`; it needs the snapshot **after** batch A. Materialize it in a new temporary SQLite database (chain ID 4 for the measured fixture):

```sh
D=$(mktemp -d)
"$LEDGER" init "$D/oracle.db" "$F/anchor.json" "$F/parent.bcs"
"$LEDGER" submit "$D/oracle.db" "$F/anchor.json" "$F/genesis-head.json" a "$F/a.bcs" sequential_only 1
"$LEDGER" snapshot "$D/oracle.db" "$F/anchor.json" "$D/after-a.bcs"
"$NODE" execute --backend aptos --mode sequential_only --workers 1 --state "$D/after-a.bcs" --input "$F/b-alt.bcs"
"$NODE" execute --backend aptos --mode both_comparison --workers 2 --state "$D/after-a.bcs" --input "$F/b-alt.bcs"
```

The two modes returned identical full output BCS and final root for each row. `both_comparison` also checks native serial vs. Block-STM outputs. The digest is SHA3-256 of the output BCS. These results are **not** a native-to-guest comparison.

| Parent / signed batch | Statuses in order | Output bytes | Output digest |
| --- | --- | ---: | --- |
| after A / `b-alt.bcs` | success | 2,898 | `9b014a34149755c6c27c4a42ef42242b587f010c88114e61fec08bb5a0add61b` |
| `parent.bcs` / `mixed.bcs` | success, success, `move_abort:205` | 7,354 | `a381d501b0a039768c4b02cd7d4aa80692003e21981bf3bc865ca4696388383f` |
| `final.bcs` / `discard.bcs` | `discard:SEQUENCE_NUMBER_TOO_OLD` twice | 41 | `7d817179cd51c8bbf07a374a9e41d5145dd457f65b7b46cd8d4385c080af56c3` |

For the single payment, the 669-byte batch digest was `1446372db0ecb4fe299ed4f3a902faf4f904cafb8720aafe1609040b23f2aba5`. The parent version was 9 and the native root changed from `cdd3d5ced976e70e6a69d8a0a6523ea3f4e012f0bc306da954fb89868356288a` to `9d6fb9d5d2330d239b743da5cd0fa5e11fe8e055c9a931880048e3cdd554be73`. Both discarded transactions left their parent root unchanged. The native byte counts and digests above are for this export, not proof public inputs.

After the compiler and dependency gates, execute the real signed fixtures in the guest and compare statuses, complete output bytes and computed roots with native execution **before** proving.
