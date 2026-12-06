# Native v3 refund diagnostic fixture

This is local diagnostic test data, not an accepted profile, anchor or proof.
The Move package is published into the synthetic parent at `0xa11ce`; its
`RanvierFramework` dependency is populated by a separate fixture builder.
`abort_after_write` and `exhaust_gas_after_write` both mutate the slot before
failing. The signed test requires a funded sponsor distinct from the creator,
a nonzero user gas price, and a deletion where the refund exceeds gross gas.

The ignored Rust test expects `RANVIER_ESCROW_TEST_FIXTURE` to name a directory
containing canonical `parent.bcs` and signed `create.bcs`, `delete.bcs`,
`recreate.bcs`, `abort.bcs`, and `oog.bcs` in that order. The caller separately
supplies `RANVIER_ESCROW_PARENT_SHA3`, `RANVIER_ESCROW_PARENT_ROOT`, and
`RANVIER_ESCROW_FIXTURE_MODULE_SHA3`. Those are external pins, not proof of an
authenticated v3 anchor or of the module's correspondence to this source. The
fixture builder must independently establish both, using the final patched VM,
framework, feature and gas profile. Do not use real keys or funded state.

The fixture builder and patched VM integration do not exist in this branch.
The harness compares the escrow reserve to the sum of live metadata after each
kept output, but does not yet compare the pre/post VM `StorageFootprint` from
`8971a74`; that requires the VM branch to be integrated. Until a pinned parent,
module and signed transactions exist, this test must remain ignored.
