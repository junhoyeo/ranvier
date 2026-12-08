# TAO proof binding: canonical public values and settlement wiring

> **Status: partially implemented.** On main: the v1 808-byte statement codec in Rust and Solidity with shared vectors, and the fail-closed `TaoProofSettlement` wiring (PRs #123 and #127, merged 2026-12-03). Not established: an audited guest that derives every public value, a qualified program key, and anything under "Blocked funded activation". Later work added a second format on top of this one: the 873-byte publication-v2 public values (`publication_public_values` in `crates/ranvier-core/src/tao_statement.rs`: a 33-byte domain, a 32-byte publication ID, then these 808 bytes), consumed by `contracts/tao-proof/src/NativePublicationSettlement.sol`, which pins the `sp1-groth16/v6.1.0` tag. Where this document says the statement bytes are the proof public values, or names v6.0.0, it describes the v1 `TaoProofSettlement` wiring only. Last verified against commit `63def1e` (2026-12-06).

**In short.** This document answers: what exact bytes must a TAO payment proof commit to, and what must the L1 contract check before it lets a verified proof advance the accepted head? It freezes an 808-byte statement, a 152-byte accounting boundary, a 160-byte obligation leaf and an outbox tree, and lists nine admission checks that run before the pinned verifier is called. The encodings and the admission wiring are on main and tested against shared vectors. A guest that derives all of these values, an audited verifier deployment, and payout remain open, so no funded deployment is authorized.

**Specification and local wiring, not a deployed protocol.** This document
freezes the canonical proof public values for the TAO payment transition, the
admission checks that bind them to independently trusted records, and the
fail-closed Solidity wiring that consumes a pinned verifier's acceptance. It
closes the encoding half of #31. It does not produce a proof, does not
authorize custody or payout, and does not claim MoveVM execution.

## Frozen encodings

The Rust module `crates/ranvier-core/src/tao_statement.rs`, the Solidity
library `contracts/tao-proof/src/TaoProofStatement.sol`, and the generator
`contracts/tao-proof/generate_vectors.py` independently produce identical
bytes. All integers are unsigned, big endian, fixed width. No preimage contains
ABI padding, a length prefix, or text hex. The committed vectors under
`contracts/tao-proof/test/vectors/` pin the equality; the same vectors are
checked by both languages.

### Statement (808 bytes) — domain `ranvier/tao-proof/statement/v1` + NUL

| Bytes | Field | Meaning |
| --- | --- | --- |
| 32×6 | `instance`, `vkey`, `proof_system`, `execution_spec`, `fee_policy`, `predecessor` | Independently trusted instance; pinned guest program key; pinned proof-system tag digest; pinned execution spec and fee policy identities; accepted parent statement digest (zero at height 1) |
| 8, 8, 1 | `height`, `epoch`, `mode` | Successor height (starts at 1); instance epoch; 0 normal, 1 forced |
| 8, 8 | `input_count`, `kept_count` | Ordered inputs; transactions kept (kept ≤ input; discards and retries are not kept) |
| 32×4 | `ordered_inputs`, `outputs`, `tao_effects`, `alpha_effects` | See digest definitions below |
| 32, 8, 32, 8 | `pre_state_root`, `pre_version`, `post_state_root`, `post_version` | Canonical VM state around the transition |
| 152×2 | `old`, `new` | Reserve accounting boundaries |
| 8, 32 | `outbox_count`, `outbox_root` | Successor obligation outbox |

The statement bytes are the proof public values: the pinned verifier must
accept a proof over exactly these bytes. `SHA-256(statement.bytes)` is the
statement digest, the accepted head ID carried by the next statement's
`predecessor`.

### TaoBoundary (152 bytes)

| Bytes | Field | Meaning |
| --- | --- | --- |
| 8 | `deposits_count` | Deposits **actually consumed** by the accepted history |
| 32 | `deposits_digest` | Deposit prefix digest at exactly that count |
| 16 | `deposits_cumulative` | Rao those deposits carried; exactly the consumed amount |
| 16 | `supply` | Authoritative full TaoCoin supply across the Coin and fungible-asset branches at this boundary |
| 16 | `issued_withdrawals` | Cumulative issued withdrawal obligations |
| 16 | `issued_deposit_refunds` | Cumulative issued deposit refund obligations |
| 16 | `fee_account_transferred` | Cumulative rao transferred into the fee account within represented supply; never a burn |
| 16 | `escrow_deposited` | Cumulative rao moved into refundable escrow |
| 16 | `escrow_refunded` | Cumulative rao refunded out of escrow; liquid escrow is the difference |

The deposit prefix is the consumption cursor, not the visible queue tail. The
fee and escrow fields are cumulative inflow/outflow counters, not liquid
balances; a later slice owns the liquid-balance accounting against them. Fee
disposition is an in-supply transfer and refundable escrow, never
burn-and-credit, and is checked separately from new issuance.

The guest must derive the fee and escrow counters from **actual native
execution outputs and slot metadata**: the exact split requires the native VM
`FeeStatement` fields `storage_fee_octas`, `total_charge_gas_units`,
`storage_fee_refund_octas`, and `gas_unit_price`, together with the
authenticated fee-holding and escrow slot pre/post values, because the Move
epilogue only exposes the gross charge (gas price × units) and the storage
refund — it cannot derive the storage charge itself.

The VM `FeeStatement` breakdown is informational: its components may not add
to the gross exactly, because conversion rounding can make the split
inexact. Before any counter is treated as an exact split, the guest must
enforce a bounded, checked rounding policy. The gross-charge bound applies
to **inflows only**: the `fee_account_transferred` and `escrow_deposited`
deltas may never sum above the transaction's gross charge, rounding is
applied in one explicit direction with the residual accounted, and a delta
that cannot be justified within the bound fails the transition. Escrow
refunds are bounded separately, against the authenticated refundable
deposits and available escrow — never against the current gross charge,
because deleting storage funded by an earlier transaction refunds more
than the current charge (the native regression
`crates/ranvier-aptos-executor/examples/support/tao_refund.rs` requires
`refund == deposit && refund > gross` for slot removal). No guest currently
enforces any of this; it is part of the funded-activation blocker list. The
counters must never be fabricated from net deltas or reported balances, and
no external
`FeeStatement` commitment exists in v1: the derivation formulas and the exact
slot transfers are enforced inside the proven transition itself. The wiring
here is a binding checker only — it verifies the counters' monotonicity and
consistency; it cannot prove their derivation without the full guest, which
is why funded deployment stays blocked.

### Digest definitions

- `ordered_inputs` = SHA3-256 of the canonical BCS batch envelope the guest
  consumed — exactly the native `batch_digest`: BCS of
  `{ tag, execution spec identity, chain id, parent version, parent root,
  transactions: Vec<Vec<u8>> }`, each transaction in canonical BCS.
- `outputs` = SHA3-256 of `bcs::to_bytes(Vec<TransactionOutput>)` — exactly the
  native `outputs_digest`, including statuses, gas, writes and events.
- state roots are the 32 decoded bytes of the Aptos state commitment, never
  their hex text.
- `post_version` = `pre_version + kept_count` (checked add); kept means
  `TransactionStatus::Keep`. Discards and retries commit no version.
- `tao_effects` = SHA-256 of `ranvier/tao-proof/tao-effects/v1` + NUL,
  `instance`, `epoch`, `height`, the 152-byte old boundary, the 152-byte new
  boundary, `outbox_count`, `outbox_root`. It is reconstructible from the
  statement itself; the wiring recomputes it and requires equality, so a guest
  that mis-derives its own effects cannot match.
- `alpha_effects` is the complete Alpha effect/obligation commitment produced
  by the guest in its own versioned domain. Its preimage belongs to the Alpha
  custody workstream; here it must be fixed-width, domain-separated, and
  derived from executed effects only. Sponsor authentication is a reusable
  upstream component feeding the guest's inputs, not a settlement authority;
  its public outputs are bound by the guest's own commitments, never accepted
  as proof here.
- `proof_system` = SHA-256 of `ranvier/proof-system/sp1-groth16/v6.0.0` + NUL.

### Obligation leaf (160 bytes) — domain `ranvier/tao-obligation/leaf/v1` + NUL

`instance` 32, `epoch` 8, `height` 8, `index` 8, `intent` 32, `kind` 1
(0 Withdrawal, 1 DepositRefund), `amount` 8 (positive rao), `beneficiary` 32
(native AccountId32, never truncated, never caller chosen). Kind 0 pays the
proved withdrawal target; kind 1 pays the deposit's recorded refund account.
Zero amount, missing beneficiary, or kind > 1 makes a leaf invalid.

Intents are derived, never caller selected:

- withdrawal intent = SHA-256(`ranvier/tao-intent/withdrawal/v1` + NUL,
  `instance`, request digest) where the request digest is the canonical digest
  of the verified withdrawal request in the guest's own disjoint domain.
- deposit refund intent = SHA-256(`ranvier/tao-intent/deposit-refund/v1` + NUL,
  `instance`, u64be deposit index). One deposit index yields exactly one refund
  intent per instance.

The two domains are disjoint, so an intent cannot change kind. The payout side
must nullify **instance-wide across heights and kinds** and enforce
`spent[position]` AND `spent[intent]` atomically with exact payout.

### Outbox tree — domain `ranvier/tao-obligation/node/v1` + NUL

Leaf `i` is the obligation at zero-based outbox index `i`; leaf digests are
SHA-256 of the leaf bytes. Each level pairs adjacent nodes left to right; an
odd trailing node is **promoted unchanged** — never duplicated, never padded,
no fixed depth. The empty outbox (count 0) has root 32 zero bytes. The leaf
encodes its own index, so a leaf cannot be replayed at another position. An
inclusion witness is `(count, index, siblings bottom-up)`, siblings only where
the path has one; the verifier derives the level structure from `count`, so a
wrong shape, wrong index, wrong leaf, or missing/extra/reordered siblings all
fail closed. An outbox count of 0 with a nonzero root, or a nonzero count with
a zero root, is rejected outright.

## Program key semantics

The `vkey` field is not a self-referential commitment: a guest cannot embed its
own compiled-in program hash, which would be circular. The deployment pins the
key; the guest receives it from authenticated instance configuration and
commits it as a public value; the wiring requires `statement.vkey` to equal the
pin, and the pinned verifier is called with **the deployment's pinned key**, not
with any value the proof or statement supplies. Acceptance therefore happens
only under the pinned verifier and the pinned key. Equally, no local positive
control result is evidence: the `ControlVerifier` in the tests mimics upstream
accept/reject semantics for exactly one pinned pair and is never the pinned
verifier; the only genuine verifier interaction in this crate is the rejection
of a real archived proof whose public values differ from the statement.
*Update, checked at `63def1e`:* `contracts/tao-proof/test/PaymentGroth16Local.t.sol`
(PR #209) now also has the vendored stock v6.1.0 verifier accept one locally
generated payment proof under Foundry. That is a local test with synthetic
context, not the pinned chain-adapted verifier and not an accepted head.

## What the guest can and cannot derive today

Derivable from the native serial API today (per the guest workstream): the
SHA3-256 batch-envelope digest (`ordered_inputs`), the SHA3-256 complete output
BCS digest (`outputs`), decoded state roots, and the kept count for the checked
`post_version` derivation. These are inputs to a proof, not a proof, and the
native API is not treated as one anywhere in this crate.

Not yet derivable by any guest, and therefore defined only as canonical bytes
here, with the derivation contract frozen for the guest workstream:
- the fee and escrow counters, which must come from the native VM
  `FeeStatement` fields (`storage_fee_octas`, `total_charge_gas_units`,
  `storage_fee_refund_octas`, `gas_unit_price`) and the authenticated
  fee-holding and escrow slot pre/post values — the epilogue's gross charge
  and storage refund cannot derive the storage charge, and the wiring checks
  the counters but cannot prove their derivation;
- the two `TaoBoundary` values and their conservation transition (the reserve
  accounting model exists in `tao_reserves.rs`; the guest must derive the
  boundaries from executed effects, not from the model);
- `tao_effects` (reconstructible from the statement, but the guest must derive
  it from the effects it actually produced, and the recomputation check here
  does not replace that derivation);
- the `Obligation` leaves, their intents, and the outbox root/count;
- `alpha_effects` — its preimage belongs to the Alpha custody workstream and is
  an explicit open contract: fixed-width, domain-separated, derived from
  executed effects only;
- sponsor-authentication public outputs — a reusable upstream component
  feeding the guest's inputs, bound by the guest's own commitments, never
  accepted as proof authority here.

## Funded genesis

The funded instance pins the zero-supply genesis state: a zero boundary and
the trusted genesis VM root and version. The wiring has no parameter for a
nonzero genesis supply and cannot be constructed with one. The test genesis
(1.1B raw across the Coin and fungible-asset branches) is a measurement
context for what "authoritative full supply" means at a boundary — a complete
readback across both branches — and is never funded state.

## Admission checks

The wiring (`TaoProofSettlement._admit`, mirrored by
`tao_statement::Admission::check`) is necessary, never sufficient: only the
pinned verifier's acceptance of a proof over exactly the statement bytes makes
a transition accepted. Every check is fail-closed and leaves no state change on
rejection:

1. `instance`, `vkey`, `proof_system`, `execution_spec`, `fee_policy` equal the
   deployment's immutable pins. The guest commits them from authenticated
   instance configuration; a witness-echoed value is never authority.
2. `height` = accepted height + 1, `predecessor` = accepted head digest,
   `old` = accepted boundary: the statement extends the accepted chain. A
   replay is not a successor.
3. `pre_state_root` and `pre_version` equal the tracked canonical VM state —
   including the first transition, which extends the pinned genesis root and
   version. `_advance` stores `post_state_root` and `post_version` atomically
   with the head, so a verified statement is proven to extend the canonical VM
   state.
4. `post_version` = `pre_version + kept_count`, `kept_count` ≤ `input_count`.
5. `tao_effects` equals the recomputed derivation.
6. Both deposit prefixes match the immutable historical records read from the
   deposit contract at the stated counts — the records are authority, a
   caller-supplied prefix never is. `deposits_count` and
   `deposits_cumulative` are monotone: consumption is a contiguous prefix
   extension.
7. Conservation, mirroring `tao_reserves::apply_transition`:
   `delta_consumed = delta_refunds + minted`;
   `new.supply = old.supply + minted - delta_withdrawals`; refunds never
   exceed consumption; withdrawals never underflow supply.
8. `issued_withdrawals`, `issued_deposit_refunds`, `fee_account_transferred`,
   `escrow_deposited`, `escrow_refunded` are monotone;
   `escrow_refunded ≤ escrow_deposited` at both boundaries.
9. Outbox root/count consistency (empty iff zero root).

## Verifier wiring

The constructor pins, immutably and with nonzero checks: the instance, program
key, proof-system tag, execution spec, fee policy, the verifier and
deposit-records **code identities** (address plus codehash plus nonzero
`code.length`), and the trusted genesis VM root and version. The genesis
boundary is exactly zero; a nonzero genesis supply is not constructible —
test-genesis comparisons belong to the accounting model, not funded wiring.

`submit` encodes the statement, runs every admission check, then calls the
pinned verifier with the pinned program key over the exact statement bytes.
Upstream SP1 Groth16 v6.0.0 semantics: silent success, `ProofInvalid()`
otherwise. Only then does the head, boundary, VM root, version, and outbox
advance in one step. The contract holds no custody and pays nothing; the
payout side (a separate fail-closed contract) reads `acceptedHead`,
`outboxOf(height)`, and `boundaryAt(height)` and verifies inclusion itself.

A codehash match proves the exact code bytes at the pinned address, nothing
more: it does not by itself establish that the pinned code is the audited
upstream verifier, nor that no other machinery fronts it. Funded deployment
must pair the pins with independently audited, qualified artifacts and a
reviewed deployment. There is no factory, no proxy, no admin key, and no
upgrade path in this contract.

## Requirements for a genuine payment proof

From the qualified verifier control in `qualification/sp1-groth16` (#60) and
the guest workstream's measured boundaries:

1. **A pinned guest program** whose verification key is the deployment's
   pinned `vkey`. The guest derives every public value — state roots and
   versions from authenticated parent state and executed writes, the batch
   envelope digest, the complete output BCS digest, both effect digests, and
   the outbox leaves it actually issued. Nothing is echoed from a witness as
   authority. The current environment cannot build it: the installed succinct
   toolchain is rustc 1.88, below the Aptos minimum of 1.90, and the stock
   rustc lacks the SP1 target (measured by the guest workstream).
   *Update, checked at `63def1e`:* that sentence was true when written
   (2026-12-03). PR #188 later built a chain184 payment guest ELF with an SP1
   6.10 RV64 toolchain, and
   [the Groth16 evidence note](../evidence/payment-groth16-1d71844.md) records
   a local proof of it. That guest commits the 873-byte publication-v2 values
   with a synthetic publication and predecessor. It is not a qualified key or
   an L1 acceptance, so this requirement is still open.
2. **A proof over exactly the 808 statement bytes** as public values. The
   pinned SP1 Groth16 v6.0.0 verifier measures ~223,555 EVM gas per
   verification call on the isolated Subtensor spec 498 runtime; the full
   proof-verify path (deploy ~1.5M gas create, ~247k gas verify transaction)
   was exercised there with a genuine archived proof, and wrong public values
   or program key revert `ProofInvalid()`.
3. **The complete transition**, including fees, epilogue, and obligations —
   matching native execution and surviving restart replay — not a
   component-level proof, a model, or a special-cased statement of known
   outputs.
4. **Authenticated parent state**: membership, absence, and update witnesses
   against the accepted root, with storage usage and code committed, bounded
   witness size, and absolute transaction indices surviving partitioning.
5. **The authoritative full TaoCoin supply** at both boundaries from a
   complete readback of both the Coin and fungible-asset branches (the test
   genesis holds 1.1B raw: 100M Coin branch plus 1B FA branch) — never a
   single branch, a fixture balance, or a subset.
6. **Deterministic encoding**: no wall clock, no JSON, no local timestamps in
   any preimage; `wire::execute`'s current wall-clock report cannot be a
   public statement as-is.

## Blocked funded activation

1. No independently audited and qualified guest exists; the pinned key is not
   qualified.
2. No full-VM transition proof exists; component qualifications are not it.
   (A local Groth16 proof of one pinned chain184 payment capture now exists,
   see [the evidence note](../evidence/payment-groth16-1d71844.md). Its
   publication and predecessor are synthetic and no L1 contract accepted it,
   so this item stays open.)
3. Deposit consumption maturity/cutoff is not enforced here; the prefix check
   reads immutable history only.
4. No guest enforces a bounded checked rounding policy for the fee split
   against the informational `FeeStatement` breakdown; inflows may never
   exceed the gross charge, and refunds are bounded against authenticated
   refundable deposits and available escrow, not the current charge.
5. The payout side, its instance-wide intent nullifiers, per-position spent
   marks, and exact native movement accounting are a separate fail-closed
   workstream, not finished here.
6. No public deployment, funding, or custody may occur until the pins are
   paired with audited artifacts and a reviewed deployment.

## Reproduce

From the repository root, offline with the pinned compiler:

```sh
cargo test --offline --locked -p ranvier-core --test tao_statement_wire
cd contracts/tao-proof && forge fmt --check && forge test --offline
ruff check --no-cache generate_vectors.py && python3 generate_vectors.py
```

The last command regenerates the vectors; the diff must be empty. The genuine
upstream verifier rejection test uses the byte-pinned vendored SP1 verifier
and the archived public Fibonacci fixture — value-free, no local proving, no
proving keys.
