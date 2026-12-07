# Genesis-bound v6 diagnostic spec

This synthetic, unqualified fixture is not an approved deployment or proof
key. Built by `v3_provisional_cost_spec` at f3d302a9 from the same provisional
policy described in `CHAIN184-V6-PROVISIONAL.md`, adding only the separately
retained local #222 genesis root and version 0. It requires a new guest ELF.

- Genesis root: `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`
- Spec BCS length: 530 bytes
- Spec BCS SHA-256: `e78e7101a8e1f7bb880cb6aea0284fb1516d4b78fd27170f326d7abb6aa958a1`
- Domain-separated spec SHA3-256: `41ce7432ab362c20258a8af7dc62170d51d44162cbef148bee872f967b4b932f`
- Component commitment: `f5bd07fdd2b723ac155e35f565f761ae09ffdc23299c42b951b5ab2d5d9cbb8f`

The spec, digest and commitment were independently predicted and matched the
native builder output; Python SHA3 and `cast keccak` were checked separately.
The builder's 287,382,546 cost preview used the *old post-issuance* witness
with zero issuance items. It is not a cost for a genesis-root issuance batch.
