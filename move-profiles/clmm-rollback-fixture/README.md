# Local CLMM rollback fixture

This local-only package exercises signed multi-transaction execution, not a public deployment. It uses an output asset with an admin-controlled freeze reference. The swap fails on the output transfer after the input transfer; the native runner checks the exact frozen-store abort, both user balances, both reserves, and the complete serialized `Pool` resource, including price, tick, liquidity, fee growth and oracle fields. A successful swap before freezing and the same swap after unfreezing provide controls. Both frozen cases also compare every position resource and all rows in the pool tick and bitmap tables byte-for-byte. A second case uses three adjacent ranges and advances the local state clock from one to eleven seconds before the swap. The unfrozen control crosses two initialized ticks, changes tick rows, changes liquidity and fee growth, and writes an oracle observation at eleven seconds; bitmap rows remain unchanged. Clock advancement is a direct fixture-state edit, not a block-prologue test. Gas and account sequence changes on an aborted transaction are expected and are not included in the application snapshot.

The runner also sends signed BCS-encoded transactions directly to all five router entries: exact-in, exact-out, increase, decrease, and collect. For each it checks exact pool and trader balances and position fields; a separate expired-deadline transaction must abort in the router and leave pool, position, and balances unchanged. The fixture seeds its local genesis clock to one second so deadline zero is expired. The fixed expected values describe this test fixture, not a general pricing oracle.

With Aptos CLI 7.11.1 and `APTOS_CORE` pointing to the checkout at commit `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, from the repository root:

```sh
python3 tools/generate_publish_size_fixture.py /tmp/clmm-rollback-staging --staging-source "$APTOS_CORE/aptos-move/framework/aptos-experimental/sources/large_packages.move"
aptos move compile --save-metadata --package-dir /tmp/clmm-rollback-staging
aptos move compile --save-metadata --package-dir move-profiles/defi-local
aptos move compile --save-metadata --package-dir move-packages/ranvier-clmm
aptos move compile --save-metadata --package-dir move-profiles/clmm-rollback-fixture
cd crates/ranvier-aptos-executor
cargo run --locked --example clmm_rollback -- ../../move-profiles/defi-local/build/RanvierDefiLocal ../../move-packages/ranvier-clmm/build/RanvierCLMM ../../move-profiles/clmm-rollback-fixture/build/CLMMRollbackFixture /tmp/clmm-rollback-staging/build/Staging
```

The staging directory must not exist before running the generator. The staging module is the pinned upstream source, relocated to local address `0xcafe`; chunking is only for this local fixture.
