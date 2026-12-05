# AMM native and RV64 diagnostic fixture

This work is in progress. It is a local diagnostic, not a proof or a production
admission path. It builds on the scoped publishing experiment in #224 and must
not change the existing chain-83 or settlement profile guards.

The planned corpus uses separately key-derived publisher and caller accounts,
funded by signed framework transfers and materialized by their own signed transactions, and compiles the AMM
and its dependencies for the publisher address. The ordered transaction batch
must publish, call, upgrade compatible code, and call again. A cold native
execution supplies full output and post-state data for comparison with scoped
native and RV64 executions. Separate controls cover reserved-address publishing,
incompatible upgrade, candidate/output mismatch and wrong verifier configuration.

The initial exporter derives publisher and caller from distinct deterministic test keys. Only a test faucet is inserted into the initial local state. Two signed faucet transfers fund the key-derived addresses, and the post-transfer parent anchors the ordered batch. If the default-account feature leaves no physical Account resource at that point, the fixture checks the address-derived authentication key and zero sequence; each actor's later signed transaction must materialize its Account resource with the expected key and sequence. This is not a public faucet or production genesis. All fixture modules are relocated to the publisher address before compilation. The 100,000,000 block-gas cap and 2,000,000 per-transaction maximum are diagnostic constants, not production limits.

The exported parent, signed transactions, native outputs, intermediate roots and final state are full-state oracle artifacts, not sparse witnesses. The exporter decodes the full parent and recomputes its root before extracting raw feature and gas schedule bytes. Features and gas V2 must be present; gas V1 may be absent. The manifest records SHA-256 and SHA3-256 of each present config and its chain ID. This checks consistency with the locally computed root, not an independently authenticated chain head; the consumer must pin the expected root and config separately. The exporter checks each transaction succeeds, both swaps transfer the expected assets and move price, and the upgraded probe's stored module matches compiled bytecode. A separate native oracle window stages an incompatible revision, requires the exact kept backward-incompatible status, and checks that all published module bytes remain unchanged. Per-transaction recorded state-key reads are exported as hints; they are not authenticated openings or proof that the guest has all required reads. Sparse witness capture, scoped candidate/config mismatch controls and the RV64 adapter remain unfinished. This upstream Aptos corpus does not enforce or demonstrate Ranvier's reserved-address publishing guard; that requires a separately authenticated custom-framework profile or the separately scoped protocol-control test.

An export is not evidence of success until the native and RV64 gates execute and
compare complete outputs and state roots. The artifact format is being coordinated
with the shared execution adapter and guest work.

## Preparing the native oracle (not yet qualified)

Use a frozen checkout of this draft and prepare #224's `.chain184-guest` overlay as described in `crates/ranvier-aptos-executor/README.md`. Use the pinned Aptos checkout and an isolated Cargo target. The following commands have not yet been exercised as a full gate; do not treat the resulting files as a qualified witness.

```sh
ROOT="$PWD"
# Set APTOS_CORE to the pinned e33e3c1 checkout and WORK to a fresh directory.
cd "$ROOT/crates/ranvier-aptos-executor"
cargo +1.90.0 run --locked --example amm_guest_fixture -- addresses
# Copy the publisher address printed above into PUBLISHER.
cd "$ROOT"
python3 tools/generate_amm_guest_sources.py "$WORK/sources" "$PUBLISHER" \
  --staging-source "$APTOS_CORE/aptos-move/framework/aptos-experimental/sources/large_packages.move"
aptos move compile --package-dir "$WORK/sources/assets" --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir "$WORK/sources/clmm" --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir "$WORK/sources/staging" --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir "$WORK/sources/fixture" --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir "$WORK/sources/upgrade" --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir "$WORK/sources/incompatible" --skip-fetch-latest-git-deps --save-metadata
cd "$ROOT/crates/ranvier-aptos-executor"
cargo +1.90.0 run --locked --example amm_guest_fixture -- "$WORK/sources" "$WORK/export"
```

The source and export directories must not already exist. The source-generator and exporter never read a user wallet. Do not interpret deterministic test keys as secure keys. `setup-parent.bcs`, `setup-transactions.bcs` and `setup-outputs.bcs` record the faucet funding transfers. The manifest records whether physical Account resources were present immediately afterward; they may be default accounts until their first signed transactions. The post-setup `parent.bcs` anchors the ordered transaction window; `reads.bcs` is BCS `Vec<Vec<StateKey>>`, not proof rows. `incompatible-*` files form a separate window rooted at the successful window's poststate. The root/version and config must be pinned independently by a future consumer. No mismatched-candidate or verifier-config negative is claimed by these files.

Refs #225
