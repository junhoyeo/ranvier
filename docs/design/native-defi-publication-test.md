# Native DeFi publication acceptance

The native HTTP and durable ledger payment acceptance fixtures start after the
payment module has been published. They do not show whether an ordinary account
can publish a DeFi package and call it through these interfaces.

This test uses the upstream Aptos non-mainnet genesis and `BATCH_V1`, not the Ranvier test TaoCoin framework or `TEST_TAO_BATCH_V1`. It establishes no result for Ranvier TAO-profile deployment.

The generic native batch decoder checks the parent, chain, execution profile,
and canonical signed transaction encoding; it does not itself restrict payloads
to the fixture payment entry. The VM and profile checks remain authoritative.
The fixture-only payment projection uses a separate allowlist and is not the
generic ledger admission path.

Acceptance must exercise actual signed package publication and a subsequent
application call, validate transaction statuses and resulting state, and compare
the durable ledger and HTTP receipts to independent native execution. Local test
execution does not establish public deployment, settlement, or proof support.

## Local acceptance

First build the four CLMM artifacts as described in the [CLMM execution profile](../evidence/clmm-execution-profile/README.md#reproduction). The staging helper and test accounts are local fixtures, not production deployment tooling. The publisher is provisioned directly into the synthetic parent at the fixed compiled address with a deterministic non-genesis key; the swap caller has a distinct, key-derived address. This does not test on-chain account creation. With a fresh, nonexistent export directory, run the same example with `RANVIER_CLMM_EXPORT` set and the four build-directory arguments shown there. The export starts before the first publication and contains the signed transactions, the independently executed output for each transaction, and every expected head. The publication exporter requires successful transactions. It checks the exact X debit and credit, a positive and conserved Y transfer, and a decrease in pool square-root price for each swap.

```sh
RANVIER_CLMM_EXPORT=/absolute/path/to/new-export \
  cargo run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml --example clmm_rollback -- \
  move-profiles/defi-local/build/RanvierDefiLocal \
  move-packages/ranvier-clmm/build/RanvierCLMM \
  move-profiles/clmm-rollback-fixture/build/CLMMRollbackFixture \
  <staging-build-directory>
cargo +1.90.0 build --locked -p ranvier-node --features aptos-backend --bins
python3 tools/native_defi_acceptance.py target/debug/ranvier-native-http /absolute/path/to/new-export
```

The acceptance script submits each step to a fresh durable ledger and separately to three HTTP roles, compares complete output BCS and expected heads, then compares the full final ledger snapshots with the native execution baseline. It requires both the staged CLMM publication and swap steps. A failed acceptance is not evidence that publication is supported.

## Required separate upgrade gate

The publication gate above does not test upgrades. Run this separate gate as well. Generate two fresh CLMM package revisions: the compatible revision adds a public probe module, and the incompatible revision removes that public API. The generator retains the same package name and address. Compile both with metadata, then pass both build directories as the fifth and sixth arguments to the exporter. Use a fresh export directory. Missing revisions are an error; `--require-upgrade` rejects a non-upgrade export.

```sh
python3 tools/generate_clmm_upgrade_fixtures.py /absolute/path/to/new-upgrade-sources
aptos move compile --package-dir /absolute/path/to/new-upgrade-sources/compatible --skip-fetch-latest-git-deps --save-metadata
aptos move compile --package-dir /absolute/path/to/new-upgrade-sources/incompatible --skip-fetch-latest-git-deps --save-metadata
RANVIER_CLMM_EXPORT=/absolute/path/to/new-upgrade-export \
  cargo run --locked --manifest-path crates/ranvier-aptos-executor/Cargo.toml --example clmm_rollback -- \
  move-profiles/defi-local/build/RanvierDefiLocal \
  move-packages/ranvier-clmm/build/RanvierCLMM \
  move-profiles/clmm-rollback-fixture/build/CLMMRollbackFixture \
  <staging-build-directory> \
  /absolute/path/to/new-upgrade-sources/compatible/build/RanvierCLMM \
  /absolute/path/to/new-upgrade-sources/incompatible/build/RanvierCLMM
python3 tools/native_defi_acceptance.py target/debug/ranvier-native-http /absolute/path/to/new-upgrade-export --require-upgrade
```

The native CI job runs the required upgrade gate without a skip. It generates the source revisions, Move artifacts, native baseline, and `steps.json` in fresh directories in the same job and from the same checked-out commit before running acceptance. The steps manifest is fixture metadata, not an independently authenticated proof. Do not reuse a manifest or baseline from another checkout or commit.

The baseline requires a successful compatible upgrade, exact published probe bytecode, a kept `BACKWARD_INCOMPATIBLE_MODULE_UPDATE` for the incompatible revision, unchanged probe bytecode after rejection, and a successful subsequent swap by the distinct caller. Both ledger replays compare every output and the final full state to that baseline. This checks local VM compatibility enforcement, not production deployment or a proof of upgrade safety.
