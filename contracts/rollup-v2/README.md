# Draft V2 encoding

**Value-free encoding only. Do not fund or deploy.** `src/DraftV2.sol` is a
library that builds the fixed-width V2 byte strings for a batch publication, a
boundary, a statement and an obligation leaf. Roots and commitments are opaque
inputs. It verifies nothing, accepts no proof, holds no state and calls no
precompile.

The same bytes are built independently in Rust by
[`crates/ranvier-core/src/settlement_v2.rs`](../../crates/ranvier-core/src/settlement_v2.rs).
The byte layout, the domain tags and the meaning of each field are specified in
[`docs/design/qualification-v2.md`](../../docs/design/qualification-v2.md).

`test/DraftV2.t.sol` compares the library's output with the hex vectors in
`test/vectors/` (`publication.hex`, `statement.hex`, `zero-statement.hex`,
`leaf.hex`).

## Run

Solidity 0.8.30, Paris. From the repository root, as given in
`docs/design/qualification-v2.md`:

```sh
cargo test --offline --locked -p ranvier-core --test qualification_wire --test qualification_liabilities -- --nocapture
forge test --offline --root contracts/rollup-v2
```

## Status

Draft qualification slice from PR #61. It does not change the V1 wire in
[`contracts/rollup`](../rollup/README.md). The later
[`contracts/tao-proof`](../tao-proof/README.md) package defines its own
statement codec in `TaoProofStatement.sol` and does not import this library.
Whether this V2 draft is still the intended encoding is not determined from
the repository.
