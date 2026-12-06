# V3 genesis publish diagnostic (work in progress)

This draft reuses the unqualified, locally generated #222 genesis parent and the
synthetic two-deposit replay from `feat/v3-genesis-execute-parity` at `a46af08`.
The deposits are not authenticated L1 deposits and provide no backing. The
fixture accepts externally generated test keys; do not publish private keys.
The copied sparse capture can replay signed vectors but does not establish their
lineage or guest parity. `v3_local_publish_call` is an unbuilt native draft for
an externally compiled one-module package and no-argument entry function; it
replays two deposits from pinned genesis, checks the key-derived publisher was
issued funds and requires the complete replayed parent to match the supplied
parent. The included Move package is a minimal candidate, not yet compiled.
Retain the replay records, parent, observation and compilation provenance together. Guest
execution and parity are not implemented. The native example also emits singleton
signed vectors, parent snapshots, roots and same-parent feature/gas bytes for
both steps for debugging only. Capture the entire ordered batch against the
pre-publish parent for the guest; never concatenate step witnesses. The resulting
inputs have not yet been verified by a guest. Serialized output comparison covers
statuses, gas, writes and events, not serde-skipped TransactionAuxiliaryData. Do not use this draft as proof,
authorization, production evidence, or a claim of parity. The caller-supplied
spec and pin are not intrinsically build-owned; tie their exact bytes to the
reviewed guest ELF build before comparing results. No chain-4 spec can be used.
The native manager delayed-field check is ported from guest diagnostic commit
`35ff38f960e6780425d0ae669060694c9ea91665`; the later manager gas binding
and focused tests are ported from `6c9c56d4` and `e40d59da`. Matching the complete VM/native
graph and the guest overlay remains a precondition for a parity claim.

Genesis handoff: local evidence directory `v3-genesis-evidence-800842e`,
parent SHA3-256 `35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e`;
state root `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`.
Genesis source `800842e0bfd82dd3e7ebbbbf89503e1319791a79`.
The replay verifies the parent and framework hashes before applying deposits.
This copy has not yet been built or run on this branch.
