<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Reserved publisher diagnostic (work in progress)

This is a test-only diagnostic, not a production genesis, authority proof, or
settlement proof. It is separate from synthetic precommit fault injection.

The existing Ranvier local-test genesis creates `0xa11ce` with a public test
key and gives the test sponsor a test TAO allocation. The diagnostic uses
signed transactions, with delayed fields disabled before the genesis root. It
must not modify production genesis or silently change the framework. Raw VM
execution can emit a reserved module write. It does not apply the #236 guard,
and therefore cannot establish that the guard rejects that output. An upstream
rejection before the guard does not test the guard either.

The source-only generator creates the checked-in fixture with no declared Move
dependencies in a **new** package directory. It reports actual module write keys
separately from submitted module IDs. At frozen tip `f006daa`, two raw local
runs with the public test key both returned `Keep(Success)` and wrote
`0xa11ce::reserved_probe`. Their seven exported BCS files matched byte-for-byte.

At frozen tip `6bc897b`, the opt-in test
`regenerate_reserved_profile_from_pinned_bundle` passed (1 passed, 0 failed)
with the pinned local-test bundle and Rust 1.98. It regenerated and checked the
seven pinned files before running the strict owned-full native diagnostic. The
reserved signed publish produced the expected VM invariant status and gate
message; the parent root remained unchanged and the scoped transaction-start
observer recorded `[0]`. A distinct signed sponsor sentinel succeeded on the
unchanged parent. A nonreserved relocated package publish and signed call both
succeeded, with scoped starts `[0, 1]`; module bytes, outputs, roots and
post-version matched cold execution. The scoped observer does not independently
observe hypothetical work before attachment.

This result is for the separately constructed diagnostic profile, not a
production genesis. It does not establish sparse witness or guest execution,
proof, accepted chain, or production admission. The test is ignored by default
and is not hermetic CI. The test log for the frozen tip is
`~/ranvier-worktrees/reserved-profile-6bc897b-verified-strict-01a24948.log`.

## Reproducing the native diagnostic

Use a detached snapshot of the source under test and the externally materialized
local-test bundle. Recheck its SHA3-256 against
`move-profiles/taocoin-local-test/checksums.json` immediately before the run:
`ranvier-test.mrb` must be
`5331b058260b0abe589e5a88b6c1085cc71096ebf0788161e0240bd65c40139c`.
See `reserved-profile-source-verification.json` for the read-only source
inventory and its limitations. Set `RANVIER_LOCAL_TEST_BUNDLE` to that bundle
and `RANVIER_DIAGNOSTIC_SCRATCH` to a path that does not yet exist. Run the
ignored `regenerate_reserved_profile_from_pinned_bundle` test in
`crates/ranvier-aptos-executor`. The two earlier raw runs and the strict run
above are evidence only for their named source tips, not for later changes.

## Reserved gate error follow-up

For this laboratory diagnostic, distinguish the reserved destination rejection
using the typed VM status and its current gate message. The VM status alone is
shared by other invariant failures. A production design needs a separate
Ranvier-level typed rejection reason, such as `ReservedAddressWrite`, alongside
the VM status. That is follow-up work, not a property of this diagnostic.
