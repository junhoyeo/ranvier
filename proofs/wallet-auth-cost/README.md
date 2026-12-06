# Wallet authentication cost in the SP1 executor

Measurement only. Nothing here is a settlement guest, and the production guest is unchanged. No proof was generated.

## What is measured

`0x1::eip712_account::authenticate` uses two natives per wallet transaction: `aptos_hash::keccak256` (12 calls for a `Transfer`, 13 for a `Supply`) and one `secp256k1::ecdsa_recover`. This guest makes exactly those calls with the crates the pinned Aptos natives use: `libsecp256k1` 0.7.2 (pure Rust, no SP1 patch in `patches/`) and `tiny-keccak` 2.0.2 through `patches/tiny-keccak`, which routes keccak-f to the SP1 precompile. It reads a typed-action vector, recomputes the EIP-712 digest, recovers the key and commits the digest and the 20-byte address. `measure.py` requires both to equal the ethers vector's digest and wallet.

It does **not** run the Move VM. Not included: interpreting the authenticator's bytecode, loading and verifying `eip712_account` and its dependencies, BCS parsing in Move, the AA dispatch, and the extra witness openings. The number below is a floor for what a wallet transaction adds to a guest, not the total.

Three guests share one input format:

| guest | secp256k1 | keccak-f |
|---|---|---|
| `wallet-auth-cost` | `libsecp256k1` 0.7.2, software | SP1 precompile (`patches/tiny-keccak`) |
| `stock/` | `libsecp256k1` 0.7.2, software | crates.io `tiny-keccak`, software |
| `k256/` | `k256` 0.13.4 with Succinct's patch `patch-k256-13.4-sp1-6.10.0` (`cd63f2b5a832e15fa98cedb73df2ce89bb1a032a`) | recovery only; address hash through the precompile |

## Result

SP1 6.10.0 executor (`proofs/execute-host`, `MinimalExecutorRunner`, portable interpreter on Apple Silicon), guest compiler `rustc 1.96.0-dev` for `riscv64im-succinct-zkvm-elf`, default release profile, Cargo 1.97.1. Each figure is `global_clk` minus the same guest's `io_only` run (4,956 cycles; 4,966 for `k256/`). Two runs of every case gave identical clocks.

| vector | keccak256 calls | hashing | recovery + address hash | both |
|---|---:|---:|---:|---:|
| `golden-chain184-transfer.json` (Transfer) | 12 | 19,878 | 1,870,335 | **1,890,213** |
| `golden-chain184.json` (Supply) | 13 | 22,045 | 1,870,802 | 1,892,847 |
| `golden.json` (Supply, `0xcafe`) | 13 | 22,051 | 1,858,393 | 1,880,444 |

One wallet `Transfer` adds 1,890,213 executor cycles for its two natives: 4.9% of a 38.6M-cycle single payment (5.6% of the 33,858,653 cycles recorded for one payment in `docs/design/BATCH-PROFILE.md`). 98.9% of it is the secp256k1 recovery.

Comparisons on the Transfer vector:

| change | cycles | difference |
|---|---:|---:|
| hashing with software keccak-f (`stock/`) | 136,818 | the existing precompile routing already saves 116,940 |
| recovery + address hash through patched `k256` (`k256/`) | 35,073 | 1,835,262 fewer than `libsecp256k1` (98.1%) |
| hashing + patched `k256` recovery | 54,951 | 0.14% of 38.6M |

## What the `k256` row does and does not show

It shows that the same signature recovers to the same address in 35,073 executor cycles when secp256k1 arithmetic goes through SP1's precompiles. It is not a drop-in saving:

- The pinned Aptos native calls `libsecp256k1`, and no SP1 patch for that crate exists in `patches/` or was found under `github.com/sp1-patches` (their secp256k1 patches are for `k256` and for the C-binding `secp256k1` crate). Using the precompile means changing the native to another library, in the guest only or in both builds, and showing the two agree on every input the authenticator can pass, including malformed signatures, high-S and recovery ids 2 and 3.
- The patched `k256` gets field inverses and square roots from host hooks (`sp1_lib::unconstrained!`) and resolves `ecdsa` to Succinct's `sp1-skip-verify-on-recovery` tag. Whether its in-guest checks of those hints are sufficient for this use was not reviewed.
- Executor cycles are not proving cost. Precompile calls move work into separate chips: `proofs/keccak-qualification/RESULTS.md` records a patched run with fewer cycles and a larger, slower proof on a small input. No precompile event counts, trace areas or proofs were taken here.

## Reproduce

From the repository root, with the SP1 guest compiler and dependencies cached:

```sh
export CARGO_TARGET_DIR=/absolute/path/to/target
export SP1_RUSTC=/absolute/path/to/succinct-1.96.0-64bit-v3/bin/rustc
FLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
target=riscv64im-succinct-zkvm-elf
for manifest in proofs/wallet-auth-cost proofs/wallet-auth-cost/stock proofs/wallet-auth-cost/k256; do
  RUSTC="$SP1_RUSTC" RUSTFLAGS="$FLAGS" cargo +1.97.1 build --offline --locked --release \
    --target "$target" --manifest-path "$manifest/Cargo.toml"
done
cargo +1.97.1 build --offline --locked --release --manifest-path proofs/execute-host/Cargo.toml
python3 proofs/wallet-auth-cost/measure.py "$CARGO_TARGET_DIR/release/ranvier-guest-execute" \
  "$CARGO_TARGET_DIR/$target/release/wallet-auth-cost" \
  examples/typed-actions/golden-chain184-transfer.json 1 /new/scratch/dir
```

The fourth argument is the authenticator module address in hex (`1` for the chain-184 profile, `cafe` for the prototype). The `k256/` guest ignores the hash bit of the mode byte, so its `hashing` line is zero. ELF SHA-256 of the measured builds (path-dependent, for the record only): `wallet-auth-cost` `07bc76eccd11da6574f518ac8758b09cf50f994772b9aa2b3d0d03708db38126`, `stock` `cc1ccc53adf809480cca03f84b95c2954b87af33ef1db4f87b4ede528c939132`, `k256` `54938026d5aff3751415cd94cea41a72873f0166beed79cfe66a82162d155aa6`.
