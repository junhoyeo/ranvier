# ranvier-core

Protocol core for the Ranvier reference network: the parts that must be
byte-identical across implementations. It has **no third-party dependencies**
(the `[dependencies]` table is empty), including its own SHA-256 and JSON
implementations.

This crate does not run the Move VM, verify proofs, or hold custody. The
settlement modules below **encode bytes only**; each module's own
documentation says it carries no verification or admission authority.

## Modules

| Module | Contents |
| --- | --- |
| `json`, `sha256` | Strict canonical JSON profile matching the Python encoder, and SHA-256. |
| `models` | Manifest, receipt and related protocol models with their commitments. |
| `state` | Hierarchical state snapshots and deterministic state roots. |
| `executor` | Deterministic reference executor (`ReferenceExecutor`) with sequential, parallel and comparison modes. |
| `rpc` | Newline-delimited JSON-RPC 2.0 handling used by [`ranvier-worker`](../ranvier-worker/README.md). |
| `settlement` | Candidate V1 statement encoding mirrored by [`contracts/rollup`](../../contracts/rollup/README.md). Not a verifier or a head store. |
| `settlement_v2` | Draft V2 encoding mirrored by [`contracts/rollup-v2`](../../contracts/rollup-v2/README.md). |
| `tao_statement` | Canonical public values for the TAO payment proof and their admission checks, mirrored by `contracts/tao-proof/src/TaoProofStatement.sol`. |
| `tao_deposits`, `tao_reserves`, `tao_deposit_witness` | Ordered deposit prefix bytes, reserve conservation checks, and the chain-83 deposit witness vector. |
| `alpha_effects` | Bytes for a narrow, fixture-specific Alpha effects commitment. |

## Reference receipt and snapshot inputs

The v1 receipt decoders check the field set and version before treating a
record as a receipt. Positions, sequences, gas and total gas are nonnegative
integers within the safe JSON range. Positions must match their order and
per-transaction gas must add to the declared total without leaving that range.
A successful result has no abort code; aborts and discards have positive codes.
A write's optional `deleted` flag is a Boolean; a deletion has no non-null
value. Events carry an object. These checks do not change the commitments of
valid receipts, set AptosVM gas, or authenticate a submitted receipt.

Use an object of `accounts`, `capabilities`, `objects` and `sequences` objects
for a canonical reference snapshot. Unknown sections are not application
state. Python's snapshot helper can fill omitted sections before hashing;
this change does not reinterpret old state roots or migrate an archive.

## Test

Part of the root workspace. From the repository root:

```sh
cargo test --workspace
```

Individual integration tests are named in the documents that describe them,
for example `cargo test --locked -p ranvier-core --test parity` (`Makefile`
target `parity`, after regenerating the fixture) and
`cargo test --offline --locked -p ranvier-core --test tao_statement_wire`
([`contracts/tao-proof`](../../contracts/tao-proof/README.md)).

Shared vectors are under [`fixtures/`](../../fixtures/README.md) and
`contracts/*/test/vectors/`.
