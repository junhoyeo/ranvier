# Settlement aggregator

This SP1 6.10.0 guest recursively verifies compressed proofs from the generic serial Move VM in [`../general-move-v3`](../general-move-v3). Its source-controlled [`child_identity.rs`](child_identity.rs) pins the exact child ELF SHA-256 and eight canonical KoalaBear verification-key words. The aggregate commits 1041 bytes from consecutive 906-byte child transitions, independent of their transaction kinds.

A change to the child program or its embedded execution profile requires rebuilding the child, rederiving its machine key, updating the source pin, and rebuilding this aggregator. Existing deployed vaults retain their original aggregate verification key.

## Input contract

The host queues exact raw frames and deferred proofs in the same child order:

1. one raw 4-byte big-endian child-count frame (`1..=64`);
2. one raw 906-byte transition-public-values frame per child;
3. one `SP1Proof::Compressed` deferred proof per child, queued through `SP1Stdin::write_proof` with the matching child machine verification key.

The guest strict-decodes each raw frame, round-trips it canonically, hashes the exact 906 bytes with SHA-256, and calls `verify_sp1_proof` once per child. It then delegates continuity, accounting, and aggregate-byte construction to `ranvier_core::v3_aggregate::compose` and commits the canonical aggregate bytes.

`read_vec()` allocates the input frame before the guest can assert its 906-byte length. The host adapter and the SP1 executor's input/resource caps must therefore bound untrusted frame allocation before execution.

The guest has no API to discover unused stdin frames or unused queued proofs after it returns. [`../settlement-aggregator-host`](../settlement-aggregator-host) therefore constructs the entire `SP1Stdin` and rejects frame/proof count mismatches before proving. Deferred proof verification occurs in SP1 recursion; host-side validation only checks framing and identity binding.

## Build

Use SP1's pinned RV64 compiler and an isolated target directory. The required
compiler provenance and release hash are recorded in
[`docs/evidence/sp1-guest-dependency.md`](../../docs/evidence/sp1-guest-dependency.md);
this project does not install a compiler or a prover for you.

```sh
target=riscv64im-succinct-zkvm-elf
export RUSTC=/path/to/succinct-1.96.0-64bit-v3/bin/rustc
export CARGO_TARGET_DIR=/private/tmp/ranvier-settlement-aggregator-rv64
export CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_DEBUG=0 CARGO_BUILD_JOBS=1
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
cargo +1.97.1 build --release --offline --locked --target "$target" \
  --manifest-path proofs/settlement-aggregator/Cargo.toml
file "$CARGO_TARGET_DIR/$target/release/ranvier-settlement-aggregator"
```

That build proves compilation and feature selection only. It does not qualify a
child program or produce a recursive proof. The maintainers' recorded
validation may use a local harness as evidence, but that harness is not part of
this interface.

Host unit tests use synthetic compressed proof objects to exercise framing,
ordering, and identity rejection. Actual proof generation and native settlement
use the separate [integration workflow](../../tools/recursive-integration/README.md).
Local execution agreement and local proof verification are separate gates;
neither constitutes an external audit or finalizes provisional execution costs.
