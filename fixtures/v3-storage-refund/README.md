# Native v3 refund diagnostic fixture

This is local diagnostic test data, not an accepted profile, anchor or proof.
The Move package must be signed-published by a fresh deterministic test-key
address. The template leaves `ranvier` unassigned for the fixture builder;
`0xa11ce` cannot publish it because its genesis key is zero and its existing
package is immutable. The builder supplies the `RanvierFramework` dependency.
`abort_after_write` and `exhaust_gas_after_write` mutate the slot before
failing. The OOG case has a separate same-state, same-budget, same-function
zero-iteration control that must succeed and commit the mutation. This control
is meaningful only after the fixture module is independently bound to the
checked source and the VM execution/metering path is verified. The signed test requires a creator, creation
sponsor, and deletion sponsor that are all distinct, a nonzero user gas price,
and a deletion where the refund exceeds gross gas.

The ignored Rust test expects `RANVIER_ESCROW_TEST_FIXTURE` to name a directory
containing canonical `parent.bcs` and signed `create.bcs`, `delete.bcs`,
`recreate.bcs`, `abort.bcs`, `oog.bcs`, and a same-budget `oog_control.bcs`. The caller separately
supplies `RANVIER_ESCROW_PARENT_SHA3`, `RANVIER_ESCROW_PARENT_ROOT`,
`RANVIER_ESCROW_FIXTURE_MODULE`, and `RANVIER_ESCROW_FIXTURE_MODULE_SHA3`. Those are external pins, not proof of an
authenticated v3 anchor or of the module's correspondence to this source. The
fixture builder must independently establish both, using the final patched VM,
framework, feature and gas profile. Do not use real keys or funded state.

The fixture builder and patched VM integration do not exist in this branch.
The harness compares the escrow reserve to the sum of live metadata after each
kept output and checks separate Coin and FA supply values, but does not yet
compare the pre/post VM `StorageFootprint` from `8971a74`; that requires VM
integration. The OOG control has not been validated against a real fixture. Until a pinned parent,
module and signed transactions exist, this test must remain ignored.
