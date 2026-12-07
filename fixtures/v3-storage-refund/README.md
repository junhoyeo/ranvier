# Native v3 refund diagnostic fixture

This is local diagnostic test data, not an admitted profile or proof. Never use
these public deterministic test keys with real funds. The Move fixture must be
signed-published by a fresh key-derived address. The template leaves `ranvier`
unassigned; `0xa11ce` has a zero key and an immutable existing package.

The draft `v3_refund_fixture` example starts from the exact independently
measured `144082c3` secondary-holder diagnostic genesis, executes synthetic issuance and a real
signed publication, then writes the resulting parent and six signed inputs. It
has not been run. Its current `AptosExecutor` is the generic legacy VM path;
simply linking the patched VM will not select the private diagnostic v3 ABI.
It must be changed to the reviewed root-checked diagnostic preview/commit
interface before execution. Its current per-record synthetic dispatch is also
blocked and must be replaced by exactly two verified `issue_next_batch()` calls.
The owner-approved diagnostic inputs are fixed: four synthetic records of
1,000,000,000 raw rao each, indices 0–3 in publisher/creator/creation-sponsor/
deletion-sponsor order, refund equal to receiver; gas price 100, max gas 500,000,
OOG/control max 100,000, expiration 4,000,000,000. These values are untested,
nonredeemable diagnostics, not L1 authority or production parameters.

The ignored test replays setup from that fixed genesis, checks the committed
outputs and compares incremental scratchpad roots against full-snapshot roots.
These are two uses of the same hash implementation, not an independent JMT
proof. The caller supplies `RANVIER_ESCROW_TEST_FIXTURE`,
`RANVIER_ESCROW_PARENT_SHA3`, `RANVIER_ESCROW_PARENT_ROOT`, and
`RANVIER_ESCROW_FIXTURE_MODULE`. These local pins are not a production trust
anchor. The fixture source, bytecode and raw package-metadata digests are pinned
in the builder and replay. Two clean `144082c3` source materializations compiled
with Aptos CLI 7.11.1 and Rust BuiltPackage produced identical module and raw
metadata bytes on the same host. Evidence is retained in
`~/ranvier-worktrees/v3-secondary-refund-fixture-evidence-144082c3` and
`~/ranvier-worktrees/v3-secondary-metadata-evidence-c719911a`. This is not an
independent compiler or runtime verification, and does not itself authenticate
the parent or authorize publication.

The test compares E against all live metadata and checks distinct creator and
creation/deletion sponsors, separate Coin and FA supplies, signed rollback and
an OOG same-budget mutation control. The OOG control is meaningful only after
fixture source-to-bytecode binding and deterministic VM metering are checked.
The test does not yet compare pre/post VM `StorageFootprint` from `8971a74`.
It must remain ignored until the VM integration, pinned fixture and review exist.

`capture_publication_candidate.rs` is source-only for integration into the
isolated root-checked VM workspace. It is non-authoritative and does not commit
its staged publication. If the VM or wrapper returns an error before the output
directory is created, it retains no artifacts; the operator must separately
capture command stdout/stderr and exit status. If capture returns an output,
the driver writes the observed result before checking that it succeeded. No
candidate is a signed pin until independently audited and explicitly approved.

`capture_fixed_cases_candidate.rs` is also source-only. In the isolated native
workspace place `support/sign_fixed_cases.rs` next to it as a support module,
not as an auto-discovered example. Its Cargo package needs `serde` with `derive`
for decoding the canonical control prestate. The driver may leave a partial
output directory when any case fails; that directory is not success. Capture
stdout, stderr and exit status separately. The OOG control validates the actual
slot preimage and one-byte append but is not an instruction trace.
