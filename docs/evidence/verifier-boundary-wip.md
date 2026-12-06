<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Verifier boundary diagnostic: work in progress

This branch is research-only. No measurement, publication outcome, guest build,
or parity result has been established. Staged and in-batch publication are not
covered by this diagnostic.

The checked-in `patches/aptos-vm-environment-boundary` is copied from upstream
revision `e33e3c1b9e8c4780b488df66fed58ee990de8b16`, with workspace-inherited
manifest values resolved by the repository's existing resolver. Its sole
configuration change is `max_function_definitions = Some(2048)`; upstream
production sets this to `None`. It asserts the effective value after constructing
the runtime environment. This modifies the VM for every use of this overlay and
is not an implementation of the production ExecutionSpec. The same overlay is
selected for native executor and lab guest builds. Existing ELF and captures are
not evidence for this modified VM and must not be overwritten.

The source generator produces limit, over-limit, and incompatible-upgrade
candidates, but source counts do not prove serialized definition counts or
successful compilation. Future capture must inspect actual module bytes and
record hashes, sizes, effective VM configuration, feature/gas and lockfile
provenance, the new ELF hash, full/sparse outputs and roots, witness closure,
exact guest public values, and classifications for each direct publication.
Kept VM aborts are distinct from invalid batches and successful publication.
An upgrade can be blocked before compatibility checking; record the actual phase.
At pushed detached `4128afb`, `cargo metadata --offline --locked` succeeded for
both the native executor and guest, using isolated copies of the `a887cd3`
prepared overlays. Their normalized dependency edges match the pinned baseline;
the only package-source change is `aptos-vm-environment` from git to this local
overlay. Metadata is not a build or a runtime observation. The direct
fixture preparation and capture tests, and separate `verifier_boundary` guest
entrypoint, are source-only and unvalidated. The upgrade setup records the
base publication status and stops if it is not successful. The capture checks
that the installed base bytes and removed public function match the candidate.
It writes a cold status and only exports a witness if strict full and sparse
replay agree; a non-Keep or gate error is a blocked capture, not a verifier
classification. Keep failures remain unattributed without direct status evidence.
The guest reads profile, witness, signed transaction and native verifier BCS in
that order. It observes the full verifier bytes in a separately constructed
`AptosEnvironment` over the replay witness, compares them with native bytes, and
commits them in its boundary-domain public tuple. This is not the same instance
as the block execution environment; the strict executor separately requires the
runtime verifier identity to match its feature/gas-derived identity. These
checks remain untested. Use `proving_calibration.py prepare` with
`--family verifier-boundary --verifier-config` and separately pin the resulting manifest, capture files,
feature/gas inputs, new ELF and build revision. Native fixture setup uses a
2,000,000 transaction gas cap and a 100,000,000 block gas cap. Transaction
size, gas, and package policy may block before the verifier or compatibility
check; never infer a rejection phase without observed status.
No heavy build or execution should be started until review and notification.
