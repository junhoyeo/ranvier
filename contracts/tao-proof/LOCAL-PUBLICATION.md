# Local historical-prefix experiment

This value-free contract is an isolated admission precheck, not a settlement or vault deployment. `append` creates synthetic records and moves no asset. Its sole accepted head and cursor are immutable test genesis (cursor zero); it never accepts a proof or advances a head. The maturity delay, window and limit are constructor parameters, not production-calibrated values. The precheck requires all mature visible entries up to the limit and does not implement discretionary work, forced requests, terminal rules or a complete successor admission.

Publication records the ordered-input digest, predecessor, epoch, visible tail, block, timestamp and height cutoff. It uses canonical EVM state and block numbers; a reorganization rolls these records back. This is not GRANDPA finality. Later entries cannot change an existing visible tail. The contract reads its own append-only historical prefix tuples and heights. A caller cannot supply the cutoff or finality.

`publicValues` defines a distinct proposed v2 envelope around the existing v1 bytes and publication ID. **The existing guest does not emit this envelope**, and precheck parameters are not yet parsed from a guest-produced statement. The envelope and precheck must not be connected to a verifier or used as proof of binding until a new guest derives and commits those exact values, and a finalizer independently parses them and binds its accepted cursor/head. The v1 statement is unchanged. No fake proof or synthetic verifier is involved.

Run `cd contracts/tao-proof && forge test --offline --match-contract LocalDepositPublicationTest`.
