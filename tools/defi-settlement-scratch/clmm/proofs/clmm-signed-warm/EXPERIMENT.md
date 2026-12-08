# Unsafe measurement-only all-module cache warm-up

This measured scratch variant marks the hashes of every module row in the
root-authenticated parent witness as verified. The baseline CLMM guest does not
call `mark_module_hashes_verified` at all, and has no embedder-pinned module
hashes. Existing sampled stacks identify verifier work but do not record module
IDs or count verifier calls per module; obtaining those requires instrumentation
and a rebuild.

**A parent-root proof authenticates bytes, not verifier provenance.** The
warm-up deliberately assumes every parent module was verified under the active
verifier configuration. That assumption is not enforced by this experiment,
so this variant is unsound for production proof admission. The original #188
warm-up makes an equivalent on-chain publication/accepted-root assumption;
its presence does not supply a config-provenance proof here.

The intended soundness induction is: (1) pin a genesis whose modules have been
fully verified; (2) every later module addition or upgrade enters state only
through a fully verified publish inside a predecessor-chained proven transition;
and (3) pin verifier semantics and configuration unchanged along that chain, or
reverify affected modules / disable warm-up when the configuration differs.
The proven predecessor root must authenticate the exact module bytes. Every
in-range publish must always undergo full verification. These are required
invariants, not facts established by this experiment. A practical design also
needs authenticated identity for the verifier/configuration under which each
module was accepted if configuration changes are permitted. Existing `WitnessRow` carries state key,
value and sparse proof, not per-module verifier-config provenance. The current
hash-only cache is keyed by bytes, not by config or creation provenance, and
its pinned entries persist across flush. The provenance metadata/invariant and
per-publish enforcement are proposed, NOT implemented here.

This single-transaction measurement rejects output module writes, so it does
not accept publishing executions. It is not a batch implementation and does
not establish that a publish always runs the verifier: an internally attempted
publish can be rejected only after execution, and the cache does not distinguish
newly published bytes identical to an old hash. Do not use this restriction as
a substitute for implementing publish-time verification. A proper policy needs
tests for same/different verifier identities, untrusted/tampered provenance,
new and byte-identical re-publications, intermediate batch publishes, module
upgrades, cache flush, and parity/negative behavior. #188's
`module_verification_is_skipped_for_authenticated_modules` checks cache misses
for its pinned payment fixture but is not a substitute for those provenance or
publish tests.

## Measured diagnostic (not proof admission)

The caller supplies the parent root; there is no accepted-genesis, publish
induction, or verifier-config binding in this variant. Final output module-write
rejection does not prove a publish was verified. Never use this for production.

The scratch warm guest was built and run once per case against exactly the same
root, transaction and witness as cold, with exit 0 and byte-for-byte native
output parity. See `scratch-artifacts/warm-comparison.json` for all seven
cold/warm PGU, cycles and warm log hashes. Cold ELF SHA256:
`e20357e983119677201b8e97bdfb588a9c7d715ea2d852585111f8a5231c7f74`.
Warm ELF SHA256:
`c5c9c9aa26c9dd4dc619cfde5b2a557ab92b9a3850a4b69a602ebe32bef372cf`.
The differences are net of warm hash iteration and the extra final module-write
policy check; they are not isolated verifier savings. SP1 mock execution is not
a proof, and no publish/config or production soundness claim follows.
