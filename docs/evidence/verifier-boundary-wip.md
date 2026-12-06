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
The lockfiles and capture harness have not yet been updated or validated.
No heavy build or execution should be started until review and notification.
