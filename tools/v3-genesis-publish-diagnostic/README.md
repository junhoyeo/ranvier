# V3 genesis publish diagnostic (work in progress)

This draft reuses the unqualified, locally generated #222 genesis parent and the
synthetic two-deposit replay from `feat/v3-genesis-execute-parity` at `a46af08`.
The deposits are not authenticated L1 deposits and provide no backing. The
fixture accepts externally generated test keys; do not publish private keys.
The copied sparse capture can replay signed vectors but does not establish their
lineage or guest parity. No publish/call scenario or guest execution exists yet.
Do not use this draft as proof, authorization, production evidence, or a claim
of parity.

Genesis handoff: local evidence directory `v3-genesis-evidence-800842e`,
parent SHA3-256 `35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e`;
state root `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`.
Genesis source `800842e0bfd82dd3e7ebbbbf89503e1319791a79`.
The replay verifies the parent and framework hashes before applying deposits.
This copy has not yet been built or run on this branch.
