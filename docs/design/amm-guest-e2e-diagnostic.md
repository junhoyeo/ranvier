# AMM native and RV64 diagnostic fixture

This work is in progress. It is a local diagnostic, not a proof or a production
admission path. It builds on the scoped publishing experiment in #224 and must
not change the existing chain-83 or settlement profile guards.

This is the separately named `local-full-state-no-delayed-fields-diagnostic` profile. Before any account funding or transaction, it disables only `AGGREGATOR_V2_DELAYED_FIELDS` (feature 36) in upstream test genesis, retains `RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET` (feature 41), preserves all other feature bytes and state metadata, and checks that the actual VM delayed-field optimization is off. Native full, sparse and guest executions must use this same parent and independently pinned configuration. No guest-only feature override is permitted. This is not a qualified production genesis or execution spec.

The prior feature-36-on oracle at frozen commit `b6cbed6` and `/Users/junhoyeo/ranvier-worktrees/evidence-amm-b6cbed6-20261206a` is a different profile and remains untouched. Its roots, inputs and results must not be substituted for this profile's artifacts.

The planned corpus uses separately key-derived publisher and caller accounts,
funded by signed framework transfers and materialized by their own signed transactions, and compiles the AMM
and its dependencies for the publisher address. The ordered transaction batch
must publish, call, upgrade compatible code, and call again. A cold native
execution supplies full output and post-state data for comparison with scoped
native and RV64 executions. Separate controls cover reserved-address publishing,
incompatible upgrade, candidate/output mismatch and wrong verifier configuration.

The initial exporter derives publisher and caller from distinct deterministic test keys. Only a test faucet is inserted into the initial local state. Two signed faucet transfers fund the key-derived addresses, and the post-transfer parent anchors the ordered batch. If the default-account feature leaves no physical Account resource at that point, the fixture checks the address-derived authentication key and zero sequence; each actor's later signed transaction must materialize its Account resource with the expected key and sequence. This is not a public faucet or production genesis. All fixture modules are relocated to the publisher address before compilation. The 100,000,000 block-gas cap and 2,000,000 per-transaction maximum are diagnostic constants, not production limits.

The exported parent, signed transactions, native outputs, intermediate roots and final state are full-state oracle artifacts, not sparse witnesses. The exporter saves the original upstream Features bytes as `original-features.bcs`, decodes the new full parent, and recomputes its root before extracting the new raw feature and gas schedule bytes. Features and gas V2 must be present; gas V1 may be absent. The manifest records SHA-256 and SHA3-256 of each present config, its chain ID, the profile label and the exact disabled feature. This checks consistency with the locally computed root, not an independently authenticated chain head; the consumer must pin the expected root and config separately. The exporter checks each transaction succeeds, both swaps transfer the expected assets and move price, and the upgraded pool and probe bytes match the compiled artifacts. A signed caller invokes a diagnostic function in the pool module before and after upgrade, requiring values 1 and 2 respectively; this makes stale pool code observable. A separate native oracle window stages an incompatible revision, requires the exact kept backward-incompatible status, and checks that all published module bytes remain unchanged. Per-transaction recorded state-key reads are exported as hints; they are not authenticated openings or proof that the guest has all required reads. Sparse witness capture, scoped candidate/config mismatch controls and the RV64 adapter remain unfinished. This upstream Aptos corpus does not enforce or demonstrate Ranvier's reserved-address publishing guard; that requires a separately authenticated custom-framework profile or the separately scoped protocol-control test.

An export is not evidence of success until the native and RV64 gates execute and
compare complete outputs and state roots. The artifact format is being coordinated
with the shared execution adapter and guest work.

## Preparing the native oracle (not yet qualified)

Use a frozen checkout of this draft and prepare #224's `.chain184-guest` overlay as described in `crates/ranvier-aptos-executor/README.md`. Use the pinned Aptos checkout and the coordinated shared `target-2`, not an uncoordinated build. The following commands have not yet been exercised as a full gate; do not treat the resulting files as a qualified witness.

```sh
ROOT="$PWD"
# Set APTOS_CORE to pinned e33e3c1, WORK to a fresh directory, and
# CARGO_TARGET_DIR to the coordinated shared target-2.
export APTOS_CLI=/Users/junhoyeo/ranvier-worktrees/merge-coord-ko0cr0/aptos-bin/aptos
cd "$ROOT/crates/ranvier-aptos-executor"
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.98.0 run --locked --example amm_guest_fixture -- addresses
# Copy the publisher address printed above into PUBLISHER.
cd "$ROOT"
python3 tools/generate_amm_guest_sources.py "$WORK/sources" "$PUBLISHER" \
  --staging-source "$APTOS_CORE/aptos-move/framework/aptos-experimental/sources/large_packages.move"
python3 tools/compile_amm_guest_sources.py "$WORK/sources" "$APTOS_CLI"
cd "$ROOT/crates/ranvier-aptos-executor"
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 nice -n 10 cargo +1.98.0 run --locked --example amm_guest_fixture -- "$WORK/sources" "$WORK/export"
```

The generator requires SHA-256 `442da1dbe4c71c641501afdc34fb295785279e15795eeb8bb0e2a9d01d2fdfae` for the pinned staging source. The compiler wrapper requires the explicit macOS arm64 Aptos 7.11.1 binary with SHA-256 `d1455419676e22e8df3a13021f56f774f5abf40cad6642892f8d322449ed1ba1`, checks it before and after each invocation, and records compiled artifact hashes in `compiler.json`; the exporter requires the exact set of metadata and immediate `.mv` paths to match the record, hashes each file as it is read, and uses those same in-memory bytes in signed publish transactions. This record is local provenance, not cryptographic proof of compilation or an authenticated manifest. The source and export directories must not already exist. The source-generator and exporter never read a user wallet. Do not interpret deterministic test keys as secure keys. `setup-parent.bcs`, `setup-transactions.bcs` and `setup-outputs.bcs` record the faucet funding transfers. The manifest records whether physical Account resources were present immediately afterward; they may be default accounts until their first signed transactions. The post-setup `parent.bcs` anchors the ordered transaction window; `reads.bcs` is BCS `Vec<Vec<StateKey>>`, not proof rows. `incompatible-*` files form a separate window rooted at the successful window's poststate. The root/version and config must be pinned independently by a future consumer. No mismatched-candidate or verifier-config negative is claimed by these files.

Refs #225
