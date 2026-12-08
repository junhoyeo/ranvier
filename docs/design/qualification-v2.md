# V2 qualification: wire bytes and owner liabilities

> **Status: implemented as value-free tests only.** The draft codec (`crates/ranvier-core/src/settlement_v2.rs`, `contracts/rollup-v2/src/DraftV2.sol`), its vectors and the liabilities model test are on main (PR #61, merged 2026-12-03). No settlement path uses this codec: `settlement_v2` is referenced only by its own tests, and the later TAO proof path defines a separate statement in [tao-proof-binding.md](tao-proof-binding.md). Last verified against commit `63def1e` (2026-12-06). The four vector lengths and SHA-256 values below were recomputed from the committed `.hex` files and match.

**In short.** This note records two independent checks of the [settlement proposal](native-alpha-settlement.md): do Rust and Solidity produce byte-identical V2 encodings, and does a small accounting model keep every owner's rights intact under all orderings? Both hold for the fixtures here: four byte vectors agree across languages, and the two-owner model preserves liabilities over every explored order of operations and terminal claims. Neither check authenticates a publication, verifies a proof or touches custody, and the tags are deliberately marked `qualification`.

**Value-free local tests. Do not fund or deploy.** These are two separate tests of the [settlement proposal](native-alpha-settlement.md): a fixed-width encoding and a bounded Rust accounting specification. Neither produces a verified transition. Nothing changes the V1 wire, announces a batch, installs a verifier, or calls a native precompile.

## Wire slice

[`settlement_v2.rs`](../../crates/ranvier-core/src/settlement_v2.rs) and [`DraftV2.sol`](../../contracts/rollup-v2/src/DraftV2.sol) independently construct the following bytes. No ABI padding, array lengths, JSON, or text hex enters the preimage. All integers are unsigned, big endian. `d` means exactly 32 bytes. `amounts` means four `u128` values in order: withdrawal, deposit refund, provider payout, fee burn. The ASCII tags end in one zero byte and deliberately include `qualification`. They are not production tags.

| Bytes, in order | Definition |
| --- | --- |
| BatchPublicationV2 (284 bytes) | `ranvier/qualification/batch-publication/v2` + NUL; instance `d`, accepted parent ID `d`, epoch `u64`, mode byte, publication block height `u64`, its Unix timestamp in seconds `u64`, start count `u64`, merged prefix hash at start `d`, selected exclusive end count `u64`, visible tail count `u64`, merged prefix hash at that tail `d`, ordered-input digest `d`, immutable policy ID `d` |
| Boundary (248 bytes) | Native version `u64`, state root `d`, deposit prefix count `u64`, deposit prefix hash `d`, consumed prefix amount `u128`, forced prefix count `u64`, forced prefix hash `d`, globally ordered consumed prefix hash `d`, represented supply `u128`, cumulative issued `amounts` |
| Statement (908 bytes) | `ranvier/qualification/statement/v2` + NUL; instance `d`, asset `d`, predecessor ID `d`, successor height `u64`, epoch `u64`, mode byte, old boundary, new boundary, L1 publication record commitment `d`, ordered inputs `d`, context `d`, complete effects `d`, successor outbox count `u64`, outbox root `d`, newly issued `amounts`, exit-entitlement root `d` |
| Leaf (191 bytes) | `ranvier/qualification/leaf/v2` + NUL; instance `d`, asset `d`, epoch `u64`, transition height `u64`, zero-based index `u64`, semantic intent ID `d`, kind byte (`0..3` in the order above), positive amount `u64`, native beneficiary `d` (all-zero disposition reserved for burn only) |

The three nonzero and one all-zero-body [vectors](../../contracts/rollup-v2/test/vectors) are `0x` hex plus newline. Each language checks actual bytes, not just a hash. The nonzero statement deliberately uses distinguishable values, a multibyte height, and counters above `u64::MAX`. It is a serialization fixture, not an admissible batch. All-zero fields test encoding, not a proposed genesis or empty-tree hash. SHA-256 fingerprints **of the decoded bytes**:

| Vector | SHA-256 |
| --- | --- |
| `publication` | `61b1c131bd9f8c30b4c8b49b77900960034f5db167fdfdc2c29eadac68be5480` |
| `statement` | `dc593c8eefa53c3390aded61f617526fe6e6d3a994c66f8106892fd17237494b` |
| `zero-statement` | `6181e90c02364893ace1f43e9ea971b1d2ff8bd40cb78e9d81742d6a5df41311` |
| `leaf` | `8f3e8cac09a894bf6eda98d8b4b7dc7a667d92afba85add43ecc7468f432914a` |

### Registered publication: mapping to the queue model

The [queue model in #62](https://github.com/junhoyeo/ranvier/blob/fa71922da68baea79580c5eb30ca531f8e8c93f9/qualification/ordering/ordering.py) records `(publication_height, visible_tail, parent_revision, epoch, start, end, ordinary)`. The wire uses `P` for `publication_height` and the actual accepted predecessor ID in place of its integer revision. Mode `0` represents normal and `1` forced; terminal cannot publish. `start` and `end` count records across **both** deposit and forced entries. A candidate selects the half-open interval `[start, end)`; `start <= end <= visible_tail`. The start and end counts must each agree with the sum of the deposit and forced counts at the corresponding statement boundary. The start hash must equal the old boundary's merged prefix. The visible tail includes all records preceding this publication in L1 transaction order, including registrations earlier in the same block. Its hash may therefore differ from the selected end prefix. The ordered-input commitment must bind the exact selected envelopes followed by the exact discretionary envelopes, with their kinds and boundaries. Its value is also carried by the statement.

For a real registration, the L1 contract must obtain `P`, timestamp, current instance, accepted parent, epoch/mode, start, visible tail, historical hashes and policy identity from authenticated chain state. It must check the selected cut and derive the ordered-input commitment from available bytes, rather than trust a caller's digest. The Python model does not encode all these fields or compute any of the hashes. The publication ID **in this draft codec** is `SHA-256(BatchPublicationV2.bytes)`. The statement includes that digest; the record contains no successor ID, outputs, proof or statement digest. Thus it can be fixed before execution and there is no hash cycle. The nonzero statement vector uses the digest of the publication vector.

**What remains open:** There is no L1 registry, authenticated record lookup, eligibility integration or verifying finalizer here. The codec does not enforce the semantic checks above. A finalizer must independently look up the immutable record and historical mixed and per-kind prefixes, compare the public fields, check the window/mode and verify the real transition proof. The instance, asset, policy, prefix, root, input/effects and context commitments remain opaque; this slice does not define their preimages, prefix-fold, Merkle tree, claim witnesses or production fee/queue parameters. Current recorded deposits, live paid counters and the queue length at finalization are intentionally **not** public inputs. These byte comparisons do not authenticate a publication, validate a statement, or qualify any Move semantics, verifier or custody adapter.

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
