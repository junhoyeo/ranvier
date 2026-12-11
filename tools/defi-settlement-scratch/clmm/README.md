# CLMM scratch measurement source handoff

This folder is a source-only handoff for draft PR #208. It is not a production
guest, proof, deployment, or a hermetic build. It contains no ELFs, compiled
Move modules, parent snapshots, transaction inputs, witnesses, or profile logs.
Hashes in `evidence/` identify artifacts retained separately in the original
scratch tree; manifests alone do not make results independently reproducible.
No changes were made to the PR worktree.

## Recommended integration files

* `crates/ranvier-aptos-executor/examples/clmm_signed_capture.rs` — local
  fixture, signed 0/1/2 initialized-tick swaps plus create/mint/burn/collect,
  native state assertions, outputs and parent roots. The mint opens a position
  and adds liquidity; burn decreases liquidity; collect follows swap+burn.
* `crates/ranvier-aptos-executor/examples/clmm_sparse_capture.rs` — iterative
  authenticated witness capture and exact native output comparison.
* `crates/ranvier-aptos-executor/examples/support/sparse_openings.rs` — #188
  sparse opening helper; check for an existing identical version before adding.
* `tools/generate_publish_size_fixture.py` — builds a staging-source package.
* `move-packages/ranvier-clmm/`, `move-profiles/defi-local/`, and
  `move-profiles/clmm-rollback-fixture/` — source and Move manifests only. If
  #208 already has independently reviewed CLMM code, reconcile rather than
  overwriting it. Current fixture includes `create_only`, `mint_initial`, and
  `measure_swap`; its exact operations-measurement source is separately in
  `evidence/operations-fixture-source.move`. The prior swap measurements used
  `evidence/tick-fixture-source.move`, before the create/mint entries existed.
* `proofs/clmm-signed-measure/` — cold scratch guest, Cargo.toml/lock and memcmp
  replacement; its README covers limits, inputs, commands and provenance.
* `crates/ranvier-aptos-executor/examples/clmm_batch_capture.rs` and
  `clmm_batch_sparse_capture.rs`, plus `proofs/clmm-signed-warm-batch/` —
  assumption-only 1/10/100 signed sequential swap batch diagnostic. See its
  README and `evidence/batch-manifest.json`; not a settlement batch guest.
* `proofs/clmm-verify-once-miss-diagnostic/` — the strongest same-ELF cold
  vs scoped verifier-call diagnostic, source/lock/readme and result decoder.
  It requires the #212 fixed snapshot and separately frozen external overlays,
  not just #188; see its README and `evidence/same-elf-miss-manifest.json`.
  The manifest retains full verifier hash lists, exact output and input hashes;
  raw transaction outputs, witnesses and binaries are intentionally not bundled.
* `proofs/clmm-signed-warm/` — assumption-only warm guest and experiment note;
  not #208's planned generic secure implementation. Never use its hash-only
  premarking or output-write rejection as publication verification policy.
  Retain only as diagnostic evidence if appropriate.

## Required external context

Base scratch revision is Ranvier `415eaba` (#188), not main at local checkout
HEAD. The native examples rely on #188's `WitnessState`, `WitnessRow`,
`AptosExecutor::new_local_sparse_qualification`, witness opening helper,
`state_commitment`, and local Aptos VM/Move patches. Guest Cargo files refer to
`ranvier-core`, `ranvier-aptos-executor`, and multiple `../../patches` from
#188, including guest Aptos VM, Move runtime/types, BCS, keccak, ed25519.
Warm additionally needs patched `move_vm_runtime::mark_module_hashes_verified`.
The guest Cargo.toml includes ABSOLUTE machine-specific patch paths for
jsonwebtoken, ring, rand/rand_core, aptos-block-executor, Aptos crates and
move-command-line-common. They are explicitly not shipped here. Use the exact
retained #188 patch set or replace with reproducibly pinned equivalents; do not
silently change versions or imply this package builds independently.

Pinned Aptos revision is `e33e3c1b9e8c4780b488df66fed58ee990de8b16`; BCS
`d31fab9d81748e2594be5cd5cdf845786a30562d`; merlin
`3454ccc85e37355c729ba40e6dac6e867ddf59f5`; SP1 6.10.0; Move compiler Aptos
CLI 7.11.1; retained guest Rust 1.97.1 and riscv64im-succinct-zkvm-elf target.
Precise dependency graph is in each guest Cargo.lock. #199 worktree d45c5ba
supplied CLMM and local asset sources and PRECOMPILED publish packages. Those
packages were not cleanly rebuilt for these measurements; matching published
bytecode to authenticated parent snapshots and matching source hashes is not a
source-to-bytecode reproducibility proof. Fixture/staging did compile separately.
External source for staging was Aptos pinned revision's
`aptos-experimental/sources/large_packages.move`.

## Evidence and limits

`evidence/same-elf-miss-manifest.json` gives the later fixed #212 same-ELF
0/1/2-tick diagnostic, full native output byte parity and cold/scoped local
verifier-call counts. Its source snapshot is commit
`40b48b34ba9ea12f4f40f6d2b31b3547fd4a6294`; the manifest identifies separately
archived diagnostic overlays. Parent-root validity and publish induction remain
assumptions; the recorder covers local verifier calls, not dependency linking.

`evidence/warm-comparison.json` gives seven earlier separate-ELF mock results;
`operations-manifest.json` and `swap-manifest.json` name hashes of retained raw
artifacts, not included here. `published-bytecode-sha256sums.txt` and
`source-sha256sums.txt` describe original scratch paths. Cold and warm output
bytes matched native exactly for every case. No proof was generated. Warm results
are net of hash iteration and extra module-write rejection and are not isolated
verifier cost. The caller supplies roots, VM uses local fixture genesis with
AGGREGATOR_V2_DELAYED_FIELDS disabled, and no accepted genesis, predecessor,
publish or verifier-config identity is bound by these experiments. The warm
variant rejects output module writes but does not ensure an intra-execution or
byte-identical publish gets verified. See the warm EXPERIMENT.md for the required
production invariant and missing tests.

The full artifact directory is
`/Users/junhoyeo/ranvier-worktrees/clmm-signed-measure-scratch/scratch-artifacts`.
Do not commit its generated binaries, raw snapshots, witnesses or logs. The
integration must independently review licensing, provenance and compatibility,
run the actual project gates, and treat the measurement as local-only.
