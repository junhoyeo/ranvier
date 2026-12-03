# SP1 RV64 Keccak experiment

This is an **opt-in qualification**, not a change to a production guest or native consensus. It compares crates.io `tiny-keccak` 2.0.2 with the [published SP1 patch](https://github.com/sp1-patches/tiny-keccak/tree/8fca2536a39c02691f2877e838a2e5b016e892cc), pinned by full Git revision. Only the SP1 `zkvm`/`succinct` target selects its `syscall_keccak_permute`; the native permutation remains the original implementation. On SP1 6.10 the syscall accepts an eight-byte-aligned `[u64; 25]`. The executor reads and writes those words and the Keccak AIR constrains the permutation and memory interactions. The upstream source comment mentions four-byte alignment; the actual v6.10 syscall contract requires eight. The SP1 RV64 target and `u64` state supply that alignment. The original sponge absorption, suffixes, and byte order are unchanged.

See [RESULTS.md](RESULTS.md) for the exact small-guest proof comparison and the full deposit interpreter/streaming observations. The patched empty-input proof was **larger and slower** despite fewer guest clocks. The deposit comparison is not a proof measurement. Do not enable this patch by default based on these results, and do not register either experimental ELF as a settlement verifier.

## Small guest: reproducible vectors

Use SP1 6.10.0, the `succinct-1.96.0-64bit-v3` RV64 compiler, Cargo 1.97.1, an SP1-compatible warm target and dependencies cached for both lockfiles. The OpenSSL installation must implement `KECCAK-256` (e.g. OpenSSL 3); Python's `hashlib` independently supplies SHA3-256. The offline [execution host](../execute-host) is built separately. From the repository root:

```sh
export SP1_RUSTC=/absolute/path/to/succinct-1.96.0-64bit-v3/bin/rustc
export CARGO_TARGET_DIR=/absolute/path/to/existing-rv64-target
export RUNNER=/absolute/path/to/ranvier-guest-execute
export RUSTC="$SP1_RUSTC" CARGO_BUILD_JOBS=1
export RUSTFLAGS='-C passes=lower-atomic -C link-arg=--image-base=2013265920 -C panic=abort --cfg getrandom_backend="custom" -C llvm-args=-misched-prera-direction=bottomup -C llvm-args=-misched-postra-direction=bottomup'
target=riscv64im-succinct-zkvm-elf
cargo +1.97.1 build --offline --locked --release --target "$target" --manifest-path proofs/keccak-qualification/Cargo.toml
cargo +1.97.1 build --offline --locked --release --target "$target" --manifest-path proofs/keccak-qualification/stock/Cargo.toml
stock="$CARGO_TARGET_DIR/$target/release/sp1-keccak-baseline"
patched="$CARGO_TARGET_DIR/$target/release/sp1-keccak-qualification"
# On macOS, deny network for the runner and the local test harness.
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 proofs/keccak-qualification/vectors.py "$RUNNER" "$stock" "$patched"
```

The guest receives an algorithm byte (0 SHA3-256, 1 Keccak-256) followed by the message. `vectors.py` checks both guests against independently calculated digests at empty, `abc`, 135, 136, 137, 272 and 409 bytes. It requires successful exits and exact output equality. Artifact ELF hashes can differ if build paths or toolchains differ.

## Small genuine CORE proofs

The [core-only probe](../core-only-probe) documents the test-only SP1 core prover, independently derived ELF verifying key, expected public values, sampled watchdog, and separate `verify-core` verifier. It is not a production proving service. Use its exact procedure once for each ELF, the same one-byte zero input, and independent empty SHA3-256 expected bytes. A genuine proof must be verified both by the probe's SDK verifier and separately by `verify-core`; the probe also rejects modified bundled public bytes. Respect a 6 GiB / 600-second proof budget and at least 10 GiB free disk. The watchdog samples rather than enforcing a hard ceiling; it must attach to the *actual prover process*, not its parent shell. Record any sampling gap. Neither ELF is a deposit guest. For example, with `PROVER` set to the #142 release binary, `VERIFY` to the separately built `verify-core` binary, and `D` to a new writable directory:

```sh
printf '\000' > "$D/empty-sha3.input"
python3 -c 'import hashlib,sys; open(sys.argv[1], "wb").write(hashlib.sha3_256(b"").digest())' "$D/empty-sha3.expected"
# Repeat for stock and patched, using a new PROOF path for each.
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env -i PATH=/usr/bin:/bin HOME="$HOME" TMPDIR=/tmp RAYON_NUM_THREADS=2 TOKIO_WORKER_THREADS=2 \
  "$PROVER" "$ELF" "$D/empty-sha3.expected" "$PROOF" "$D/empty-sha3.input" &
pid=$!
python3 proofs/core-only-probe/watch.py "$pid" "$PROVER" "$D"
wait "$pid"
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  "$VERIFY" "$ELF" "$D/empty-sha3.expected" "$PROOF"
```

Confirm the guard recognizes `PROVER`; an unexpected process or early guard exit invalidates the claimed coverage. On the recorded patched run the guard initially attached to a wrapper, which left a three-second gap.

## Deposit observation and estimated shape

The comparison requires the chain-83 deposit qualification source from [#166](https://github.com/junhoyeo/ranvier/pull/166), commit `e4baba558ab84f394d444cd5bbf9d27d07f88f61`, and the independently prepared overlay graph from [#163](https://github.com/junhoyeo/ranvier/pull/163). It is not reproducible from this branch alone. Follow #166's `proofs/system-deposit/README.md`, using its pinned genesis and local witness. Prepare and build a stock graph and preserve its ELF. Separately copy only the prepared guest workspace, add the following to its existing `[patch.crates-io]` table, resolve its copied lockfile offline, and build a differently named guest binary in the same warmed target. Do not modify the original graph:

```toml
tiny-keccak = { git = "https://github.com/sp1-patches/tiny-keccak", rev = "8fca2536a39c02691f2877e838a2e5b016e892cc" }
```

Run #166's `verify.py` on each ELF with the identical genesis, witness and independent expected outputs. The observed hashes, cycle counts, rejections and graph caveats are in [RESULTS.md](RESULTS.md). The patch's `sp1-lib` dependency changes feature resolution as documented there. No full deposit proof was attempted.

The included `stream` tool executes the same local inputs in bounded minimal chunks. It then replays each chunk through SP1's gas estimator and execution splicer. It is a diagnostic estimator, **not a prover**. It reports Keccak syscall counts, estimated area, and execution shards separately. Summed gas-estimator areas are not final AIR trace areas; execution shards omit extra precompile/global-memory shard handling and are not total proof shards. Use Rust 1.98.0 and an existing warmed host target:

```sh
# Set RUSTC and RUSTFLAGS back to the native host defaults first.
unset RUSTC RUSTFLAGS
export CARGO_TARGET_DIR=/absolute/path/to/existing-host-target CARGO_BUILD_JOBS=1
cargo +1.98.0 build --offline --locked --release --manifest-path proofs/keccak-qualification/stream/Cargo.toml
estimator="$CARGO_TARGET_DIR/release/ranvier-keccak-stream"
# Use the same pinned inputs and default SP1 element / height thresholds for both.
# Wrap each run in the sampled guard documented by the core-only probe.
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env RAYON_NUM_THREADS=2 "$estimator" "$STOCK_DEPOSIT_ELF" 402653184 4194304 "$PARENT" "$WITNESS"
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  env RAYON_NUM_THREADS=2 "$estimator" "$PATCHED_DEPOSIT_ELF" 402653184 4194304 "$PARENT" "$WITNESS"
```

The source also supports `STREAM_CHUNK_LIMIT` for explicitly partial runs. A partial result must never be presented as the whole workload. The internal executor memory setting is 4 GiB; it is not a process-wide limit. No result here establishes a resource bound for proving the full guest.
