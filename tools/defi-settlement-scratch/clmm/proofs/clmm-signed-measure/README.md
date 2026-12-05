# Scratch CLMM signed-transaction measurement

This is a local experiment, not a production settlement guest or proof admission
profile. It accepts a caller-provided root. It does not check the accepted ledger
head, publication or envelope, module/profile pins, or payment, fee, TAO and
alpha settlement effects. It commits a raw transaction output. No proof was
made. Mock SP1 execution emits an insecure-RNG warning; do not treat this as a
secure prover or a deployed-chain measurement.

## Measured swap cases

The native fixture passed success and exact changed tick-row counts for 0, 1,
and 2 initialized ticks, using signed inputs 100, 5000 and 13000 respectively.
It also passed frozen rollback and router controls. `AGGREGATOR_V2_DELAYED_FIELDS`
was explicitly disabled in the local genesis and the guest checks that feature
through the authenticated witness. This is a local profile choice, not a claim
about any chain. Each signed transaction is executed through the Aptos VM
including transaction validation, prologue and epilogue. The parent is local,
with a directly modified clock; witness version 0 is a local convention.

| ticks | report.gas (PGU) | instructions | witness rows / bytes |
| --- | ---: | ---: | ---: |
| 0 | 128544808 | 129693403 | 56 / 188375 |
| 1 | 137818202 | 139770772 | 60 / 198748 |
| 2 | 140121619 | 142750479 | 61 / 199788 |

The profiler is SP1 mock execute with `calculate_gas(true)`, not proving. Its
`public_hex` bytes exactly equal the corresponding native output BCS in all
three cases. The raw logs, signed transactions, parents, witnesses and outputs
are under `scratch-artifacts/capture-no-delayed/`. Root is
`f39392d94646e44ac8235d4da40dd50b78c4da6d3de593da237f74e155f8f280`.
The ELF retained at `scratch-artifacts/clmm-signed-measure.elf` has SHA256
`e20357e983119677201b8e97bdfb588a9c7d715ea2d852585111f8a5231c7f74`.
There is no instrumented fixed/per-transaction decomposition.

## Provenance and reproducibility limits

This worktree starts at 415eaba (#188). CLMM and asset sources were copied from
`/Users/junhoyeo/ranvier-worktrees/clmm-native-rollback` at d45c5ba (#199);
they are not present in 415eaba. The original fixture additionally gained the
scratch `measure_swap` entry. This is NOT a clean build of #193: the measured
native fixture used existing compiled packages from the #199 worktree:

* `move-profiles/defi-local/build/RanvierDefiLocal`
* `move-packages/ranvier-clmm/build/RanvierCLMM`

Their provenance was not independently rebuilt. Exact copies of their published
bytecode and metadata, plus current fixture/staging package copies, are retained
in `scratch-artifacts/package-provenance/`, with per-file SHA256SUMS. This
snapshot of the current extended fixture differs from the fixture used for the
three swap measurements: that earlier fixture source is retained as
`measured-fixture-source.move`; its published module is retained in each
measured parent snapshot and authenticated by the corresponding root. The
current fixture source also adds pool-create and mint entries; its exact source
is retained as `package-provenance/operations-fixture-source.move` (SHA256
`3312682fef7248aa6f047091acaae4c0534e8aba5ccdf88fa0ca2381a918d183`). The
separate pool-create, mint, burn, and collect captures and matching cold guest
runs are retained under `scratch-artifacts/operations/manifest.json`. The
reviewer matched retained bytecode to parent state and checked file hashes; this
does not establish source-to-bytecode reproducibility. The `SOURCE-SHA256SUMS` file hashes the current sources,
locks and generator, not the historical scratch source after it was edited.

Fixture and staging were compiled with Aptos CLI 7.11.1. Staging source was
`aptos-experimental/sources/large_packages.move` from the local Aptos checkout at
`e33e3c1b9e8c4780b488df66fed58ee990de8b16`; the copied generator is
`tools/generate_publish_size_fixture.py`. Package Move dependencies are pinned
to that Aptos revision in the copied Move.toml files. Native cargo build uses
`crates/ranvier-aptos-executor/Cargo.lock`, the pinned patched workspace and the
shared native target. Guest build uses `proofs/clmm-signed-measure/Cargo.lock`,
SP1 6.10.0, Rust 1.97.1 and retained RV64 rustc/toolchain, together with absolute
external patch paths in its Cargo.toml. Those paths are machine-specific and
must exist; neither 415eaba nor these files alone give a hermetic build. The
measured guest build wrote intermediates and its ELF to the existing
`alpha-qualification-5ze850zl/guest/rv64/target` before the ELF was copied
here; that external target was modified, not the other worktree source.

## Commands and checks

The native capture requires, in order, paths to assets, CLMM, fixture, staging
compiled package dirs and an existing empty output dir. It creates pre-state,
signed transaction, native output and root files with create-new semantics.
`clmm_sparse_capture PARENT TRANSACTION EXPECTED_OUTPUT NEW_WITNESS` derives
sparse openings and requires exact native output parity. Compare SP1 guest
`public_hex` decoded to bytes with native `ticks-N.output.bcs`, and require guest
exit 0, before citing gas or instructions. Output files can exist before the
whole fixture succeeds; retain them only from a successful run. Negative
signature and witness-admission controls have not been qualified.

The measured host binary is
`/Users/junhoyeo/ranvier-worktrees/native-transition-progress-22am9krj/cpu-core-proof/release-target/release/batch-gas-study`
SHA256 `32db999a1c27610831812d2fc005019b54304481559dcb70b7f34fba6d1b1f8c`.
It takes ELF, root.bcs, transaction.bcs and witness.bcs, in that order. Guest
and native builds must respect coordinator resource reservations. The original
commands (run sequentially; substitute a fresh output directory) were:

```sh
cd /Users/junhoyeo/ranvier-worktrees/clmm-signed-measure-scratch
python3 tools/generate_publish_size_fixture.py "$PWD/scratch-artifacts/staging" --staging-source "$HOME/.cargo/git/checkouts/aptos-core-ed28e035b32a7f02/e33e3c1/aptos-move/framework/aptos-experimental/sources/large_packages.move"
nice -n 10 /Users/junhoyeo/ranvier-worktrees/merge-coord-ko0cr0/aptos-bin/aptos move compile --save-metadata --package-dir move-profiles/clmm-rollback-fixture
nice -n 10 /Users/junhoyeo/ranvier-worktrees/merge-coord-ko0cr0/aptos-bin/aptos move compile --save-metadata --package-dir scratch-artifacts/staging
cd crates/ranvier-aptos-executor
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/shared-executor-target nice -n 10 cargo build --locked --offline --example clmm_signed_capture --example clmm_sparse_capture
```

The guest build uses the flags and toolchain in the retained
`/Users/junhoyeo/ranvier-worktrees/defi-measure/qualification/chain184-batch/build_batch_guest.py`,
with the guest working directory changed to this guest and command
`cargo build --locked --release --offline --target riscv64im-succinct-zkvm-elf`.
That script's shared guest target is the external target described above; do not
rerun it against another worktree without permission. The staged guest Cargo.toml
lists all local patch paths and the guest Cargo.lock pins its transitive graph.
