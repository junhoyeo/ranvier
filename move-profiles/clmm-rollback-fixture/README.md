# Local CLMM rollback fixture

This local-only package exercises signed multi-transaction execution, not a public deployment. It uses an output asset with an admin-controlled freeze reference. The swap fails on the output transfer after the input transfer; the native runner checks the exact frozen-store abort, both user balances, both reserves, and the complete serialized `Pool` resource, including price, tick, liquidity, fee growth and oracle fields. A successful swap before freezing and the same swap after unfreezing provide controls. Gas and account sequence changes on the aborted transaction are expected and are not included in the application snapshot.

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
