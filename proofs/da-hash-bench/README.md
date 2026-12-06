<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# DA hash microdiagnostic (unverified source)

This isolated experimental guest hashes exactly the supplied raw bytes once. It
is not a DA implementation, transaction, settlement guest, proof, or fee
measurement. No canonical DA input or encoding is asserted: DA must provide
records before representative workload conclusions are possible. No build or
execution has been performed for this source.

## Implementations and provenance

* Mode 0 calls `ranvier_core::sha256::sha256`, the actual dependency-free
  software SHA-256 used by Ranvier commitment code. Its compression does **not**
  invoke an SP1 SHA-256 precompile. This is not an accelerated SHA-256 test.
* Mode 1 calls `tiny_keccak::Keccak::v256` (Keccak-256, not SHA3-256). The
  workspace patch selects the repository's `patches/tiny-keccak` 2.0.2, the
  same patch selected by `chain184-settlement-draft`; its zkVM permutation
  uses the SP1 syscall. The upstream crate is CC0-1.0; see that directory.
* Both modes use `sp1-zkvm` 6.10.0 and the same `bump` feature as the draft
  settlement guest. The lockfile was generated offline using Cargo 1.97.1;
  registry dependencies are checksum-pinned and local paths are tied to the
  checkout revision, not pinned by the lockfile. Preserve the entire checkout
  revision and verify the local source before building.

An accelerated SHA-256 candidate is not present here: this checkout has no
pinned SP1-patched SHA2 implementation used by Ranvier's commitment path.
Substituting one would measure a different implementation; acquire, pin and
qualify that separately before drawing conclusions about it.

## Wire and comparison

Input consists of two SP1 input records: a mode record of exactly one byte
(0 or 1), then a separate record of 0..=1,048,576 raw message bytes. The mode
is not hashed. Supply byte-identical message records for both modes. The limit
is an arbitrary diagnostic safeguard, not a DA or resource bound. The trusted
host must enforce exactly two records and both record lengths before passing
them to SP1: `read_vec` allocates before the guest checks the limit. The guest
rejects unknown modes before reading the message, and rejects oversized messages;
it does not check for trailing records.

The 46-byte public receipt is ASCII `RVDAH001`, one mode byte, a four-byte
little-endian input length, one byte containing the message pointer modulo 8,
and the 32-byte digest. The shape and output size match between modes, but the
mode differs. For nonempty messages, require the alignment byte to be zero for
both modes before interpreting a comparison; alignment is measured, not assumed.
An empty vector's pointer is not a meaningful allocation alignment. Keep the original input and
validate every receipt independently. Empty message records for each mode give
the separate zero-length baselines, including one empty hash each, not a no-hash
control. Test empty, `abc`, block-boundary lengths,
and externally supplied records against independent SHA-256 and Keccak-256
implementations; Python hashlib's SHA3-256 is **not** Keccak-256. Capture
syscall counts to confirm which accelerated path actually executed.

## Build and measurement procedure (not yet executed)

Use the SP1 RV64 compiler and existing runner described in
`../keccak-qualification/README.md`. With an isolated target directory and
cached dependencies, from the repository root:

```sh
export RUSTC="$SP1_RUSTC" CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0
export CARGO_TARGET_DIR=/absolute/path/to/isolated-rv64-target
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
nice -n 10 cargo +1.97.1 build --offline --locked --release --target riscv64im-succinct-zkvm-elf --manifest-path proofs/da-hash-bench/Cargo.toml
```

Run both modes with byte-identical messages, fresh outputs and actual-process
resource monitoring. Validate receipts and syscall counts before interpreting
measurements. Report full overhead and each empty-input baseline; subtracting
one is only an estimate, not a proven per-byte cost. Executor clocks are not
proof cost. Do not use this ELF or its key for settlement.
