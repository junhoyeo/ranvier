# V2 qualification: wire bytes and owner liabilities

**Value-free local tests. Do not fund or deploy.** These are two separate tests of the [settlement proposal](native-alpha-settlement.md): a fixed-width encoding and a bounded Rust accounting specification. Neither produces a verified transition. Nothing changes the V1 wire, announces a batch, installs a verifier, or calls a native precompile.

## Wire slice

[`settlement_v2.rs`](../../crates/ranvier-core/src/settlement_v2.rs) and [`DraftV2.sol`](../../contracts/rollup-v2/src/DraftV2.sol) independently construct the following bytes. No ABI padding, array lengths, JSON, or text hex enters the preimage. All integers are unsigned, big endian. `d` means exactly 32 bytes. `amounts` means four `u128` values in order: withdrawal, deposit refund, provider payout, fee burn. The ASCII tags end in one zero byte and deliberately include `qualification`. They are not production tags.

| Bytes, in order | Definition |
| --- | --- |
| Boundary (248 bytes) | Native version `u64`, state root `d`, deposit prefix count `u64`, deposit prefix hash `d`, consumed prefix amount `u128`, forced prefix count `u64`, forced prefix hash `d`, globally ordered consumed prefix hash `d`, represented supply `u128`, cumulative issued `amounts` |
| Statement (908 bytes) | `ranvier/qualification/statement/v2` + NUL; instance `d`, asset `d`, predecessor ID `d`, successor height `u64`, epoch `u64`, mode byte, old boundary, new boundary, L1 publication record commitment `d`, ordered inputs `d`, context `d`, complete effects `d`, successor outbox count `u64`, outbox root `d`, newly issued `amounts`, exit-entitlement root `d` |
| Leaf (191 bytes) | `ranvier/qualification/leaf/v2` + NUL; instance `d`, asset `d`, epoch `u64`, transition height `u64`, zero-based index `u64`, semantic intent ID `d`, kind byte (`0..3` in the order above), positive amount `u64`, native beneficiary `d` (all-zero disposition reserved for burn only) |

The two nonzero and one all-zero-body [vectors](../../contracts/rollup-v2/test/vectors) are `0x` hex plus newline. Each language checks actual bytes, not just a hash. The nonzero statement deliberately uses distinguishable values, a multibyte height, and counters above `u64::MAX`. It is a serialization fixture, not an admissible batch. All-zero fields test encoding, not a proposed genesis or empty-tree hash. SHA-256 fingerprints **of the decoded bytes**:

| Vector | SHA-256 |
| --- | --- |
| `statement` | `266e8187662fec609422eb6bff7824d745ffe3e3d50ab312d40679a7710c726a` |
| `zero-statement` | `6181e90c02364893ace1f43e9ea971b1d2ff8bd40cb78e9d81742d6a5df41311` |
| `leaf` | `8f3e8cac09a894bf6eda98d8b4b7dc7a667d92afba85add43ecc7468f432914a` |

**What remains open:** The instance, asset, roots, input/effects, publication and context commitments are opaque here. In particular, the registered publication must authenticate the parent/epoch, exact ordered bytes, L1 publication height, canonical time and captured queue tail in global registration order, including ties within a block. The globally ordered prefix commits to order *across* the two queues; the per-kind counts and hashes alone do not. A finalizer must independently read and check that publication and the historical prefixes against L1. This slice does not define those preimages, a prefix-fold or Merkle-tree algorithm, tree depth, witness, claim inclusion proof, admissible mode/epoch transitions, fee or forced-eligibility parameters. Current recorded deposits, live paid counters and latest queue lengths are intentionally **not** public inputs. These byte comparisons do not authenticate an instance, validate the statement, or qualify any Move semantics, domain derivation, fee, verifier or custody adapter.

## Financial model

The [Rust test](../../crates/ranvier-core/tests/qualification_liabilities.rs) starts empty and ranges over both deposit orders. The two owners have distinct deposit IDs, fixed amounts **3 and 5 test units**, separate represented balances, refund accounts and recovery accounts. A contiguous consumed deposit either mints to its recorded owner (one test unit remains application-locked) or creates a full refund to its original recipient. Three fixture-authorized intents exercise withdrawal, provider payout and burn. They do not define a fee policy. A transition changes one record and emits at most one leaf. Its modeled ID binds the prior head and selected operation; it is **not** a wire statement ID. No signature, proof, funding, production keys, or actual payout is involved.

The model retains individual leaves, cumulative issued and paid totals by kind, and the sink that received each successful modeled delivery. For each owner, consumed principal equals their free balance plus their locked balance plus obligations issued from their funds. Each issued intent's type, beneficiary and amount must match the fixture, independent of issuance order. Failed exact delivery leaves all state unchanged. Commit and delivery are separate: an unrelated claim or a new deposit need not invalidate a prepared successor. Distinct successors of the same parent cannot both advance it.

Terminal activation freezes the execution head and entitlement partition. Existing nullifiers and paid amounts remain preserved and can only advance through successful authorized claims. The modeled rights are disjoint: `(transition ID, index)` for issued leaves, a frozen free entitlement for each owner and a pending-deposit entitlement for each unconsumed ID. Locked balances remain owed with no unwind. Direct payments increase separate free/pending exit counters; they do not increase `P[k]`. Each is an indivisible exact claim in this fixture.

At every successful history prefix the test checks liabilities, owner debits, beneficiary receipts and nullifiers. It freezes a copy and explores all remaining claim orders including retries after failure. A separate deficit case requires all outflows to stop and a reserve-only top-up to leave the rest of the book unchanged. This small model assumes observable backing and an atomic exact-success/failure result. It does **not** establish native rollback, solvency, authorization, delivery liveness, fee derivation, or any runtime/recovery guarantee. Exhaustive means exhaustive only over this fixture's finite normal operations and terminal claim orders. The deficit/repair and specific rejection traces are directed cases, not an exhaustive search over reserve changes.

Run from the repository root (no network needed with the pinned compiler and dependencies available):

```sh
cargo test --offline --locked -p ranvier-core --test qualification_wire --test qualification_liabilities -- --nocapture
forge test --offline --root contracts/rollup-v2
```
