# Verify RSA PKCS#1 v1.5 signatures in the SP1 RV64 interpreter

Offline diagnostic for the `ring` 0.16.20 edge used by the pinned JWT/JWK code. It selects the upstream generic C code for little-endian RV64, not another RSA implementation. The architecture selection is limited to `riscv64`/`zkvm`. The C static size checks remain in effect. On that target, `SystemRandom` returns an error and writes nothing; the guest tests this. No random bytes, simulated keys, successful entropy callback, or skipped signature check are provided. The lint change is target-specific and does not change signature verification. The ordinary Aptos and host `ring` build are untouched. Upstream notices remain in the copied crate; see [RING-LICENSE](RING-LICENSE).

The guest reads a DER public key, message and signature. It calls `ring::signature::RSA_PKCS1_2048_8192_SHA256` and commits SHA-256 of the message only after verification. The three upstream positive vectors produced exactly the independently computed digest. Changing either the message or the signature in the third case exited unsuccessfully and produced zero public bytes. These tests cover **RSA verification only**; they do not qualify RSA signing, PSS, general keyless authentication, all other algorithms, constant-time behavior, or the full Aptos VM. No prover ran; there is no payment proof, program key or custody authority.

## Reproduce

Use the pinned SP1 compiler/flags and RV64 C compiler from [the host-partition instructions](../host-partition/README.md). Set `RUSTC`, `RUSTFLAGS`, `CARGO_TARGET_DIR`, `CC_riscv64im_succinct_zkvm_elf`, `CFLAGS_riscv64im_succinct_zkvm_elf`, and `AR_riscv64im_succinct_zkvm_elf` as described there. Set `RUNNER` to the repository’s [SP1 execution host](../../execute-host). From this directory:

```sh
# SCRATCH must not exist. RING_CRATE points to the locked crates.io archive.
python3.12 prepare.py "$RING_CRATE" "$SCRATCH"
git -C "$SCRATCH/ring-0.16.20" apply --no-index "$PWD/ring-rv64.patch"
cargo +1.97.1 build --manifest-path "$SCRATCH/guest/Cargo.toml" --locked --offline \
  --release --target riscv64im-succinct-zkvm-elf
python3.12 verify.py "$RUNNER" \
  "$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-rv64-rsa-check" \
  "$SCRATCH/vectors" "$SCRATCH/results"
```

The archive SHA-256 is checked before extraction. The remaining dependencies are pinned in the diagnostic guest lockfile. No vector, private key, binary or downloaded source tree is committed.

## Effect on the full guest

In a separate scratch copy of the transport-partitioned signed guest, adding this local `ring` directory to `[patch.crates-io]` (explicitly for package `ring` **0.16.20**, not 0.17) advanced the real guest-target type check through `ring`, `jsonwebtoken`, and `move-vm-runtime`. It then stopped at `aptos-dkg`: several PVSS files require `rand::thread_rng`/`ThreadRng`, excluded by the existing diagnostic entropy partition. No predictable verifier randomness or alternative transcript verifier is substituted. A complete build and a proof of the signed transition are still outstanding.
