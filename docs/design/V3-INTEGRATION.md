<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# V3 settlement integration plan

Status: design plan, not deployment authorization. The v3 codec is on main
(#270); guest, vault integration, calibration and production qualification
remain open.

Evidence inspected: #250 DAEnvelopeCommitment; #219 ForcedQueueAcceptanceV3 at
6371c9d (provisional values/abstract verifier); #230 execution-spec draft;
#236 guest seam at 3d00618 (not a full general guest); #205
TaoProofStatement/TaoProofSettlement and its existing TaoBoundary codec. The
specific #230/#236 tips must be coordinated and refreshed before freezing.

## Proposed exact public-values bytes

Use a new domain, not a reinterpretation of v1/v2. `||` concatenates raw bytes;
all integers are unsigned fixed-width big-endian, addresses are 20 raw bytes,
digests/roots are 32 raw bytes; no ABI padding, BCS length, or text hex. Proposed
bytes, in order (906 bytes total):

```
"ranvier/v3/transition/v1" || 00       # 25 bytes incl NUL
chain_id:u256 || vault:H160 || queue:H160 || instance:bytes32
spec_commitment:bytes32 || predecessor:bytes32
height:u64 || epoch:u64 || mode:u8
pre_root:bytes32 || pre_version:u64 || post_root:bytes32 || post_version:u64
input_count:u64 || kept_count:u64 || outputs_sha3_256:bytes32 || da_commitment:bytes32
forced_from:u256 || forced_to:u256 || anchor_block:u256 || forced_acc_to:bytes32
old_boundary:#205 TaoBoundary[152] || new_boundary:#205 TaoBoundary[152]
outbox_count:u64 || outbox_root:bytes32 || alpha_effects:bytes32 || gas_used_total:u128
proving_cost_total:u128
```

For this v3 profile `alpha_effects` must equal
`Keccak256("ranvier/v3/alpha-effects/none/v1")` with no NUL:
`0x62a55f8885b504f931cde06ce0d7a89bcbeb7312aa25022c052acaf7cf337fa7`.
The spec, guest and vault pin this value. The guest must inspect every actual
kept output and reject any write under the pinned Alpha module address/resource
tags or any Alpha event. Module names and event tags alone are insufficient:
Alpha holdings can appear in generic object groups, opaque table rows, and
generic fungible-asset events. The guest needs authenticated asset metadata and
state classification, with unknown cases rejected. The complete write/event
inventory and classification must be established before claiming that check
is comprehensive. General Alpha effects require a later version.

Exact existing #205 boundary bytes, not a new codec:
`deposits_count:u64 || deposits_digest:bytes32 || deposits_cumulative:u128 ||
supply:u128 || issued_withdrawals:u128 || issued_deposit_refunds:u128 ||
fee_account_transferred:u128 || escrow_deposited:u128 || escrow_refunded:u128`.
The cumulative fee and escrow totals are old/new boundary values. For each
kept user transaction, G is its VM-derived gross monetary fee in rao, and D
and R are committed storage-principal deposits and refunds in rao. The v3
policy advances `fee_account_transferred` by checked sum G,
`escrow_deposited` by checked sum D, and `escrow_refunded` by checked sum R.
The physical per-item payer-to-holder flow is net G minus R, and R may exceed
G. The intended frozen holder balance H equals cumulative G minus cumulative
R at each accepted boundary. The guest must authenticate and check these
attributable flows and H, not infer them from informational gas totals or net
balance alone. The v2 codec and historical R=0 behavior remain unchanged.
The earlier frozen primary-holder candidate could receive transfers through a
public path that bypassed the freeze check. The [secondary fee-holder design](v3-secondary-fee-holding.md) describes the
replacement used by the integration profile; the design itself is not a
qualification result. The [current profile](../../proofs/general-move-v3/profile)
has [local signed execution coverage](../../tools/v3-integration-native/tests/v3_storage_refund_native.rs).
Its capabilities and transfer paths, and their behavior under the intended
production activation and verifier, still need independent qualification. See
the [snapshot and reader map](../evidence/v3-escrow-genesis-diagnostic-history.md#current-secondary-holder-candidate-316).
`input_count` counts canonical VM transaction inputs, including system inputs;
`kept_count` counts Keep outputs that advance the version. A separately proven
forced Discard is not a member of that VM input/output vector, but is included
once in the forced cursor and proving-cost sum. The guest checks exact input to
output correspondence and rejects ordinary Discards and Retry. `gas_used_total` is informational: it is the checked sum of actual Keep output
gas units, not rao or net fee. Enforcement uses `proving_cost_total`, which the
guest computes under the pinned v6 policy (#218, updated by #284) from the
unique native FeeStatement's
execution and IO components and the pinned policy, not from `gas_used_total`.
OOG and Discard follow #218's rules. The result is in specified work units, not
gas or a fee. It
must include the batch fixed and canonical witness charges and every consumed
item, including forced Discards, exactly once. Asset/policy meanings and any additional fee obligation are pinned by
the ExecutionSpec and established by guest + conservation checks. If that
policy cannot express all supported assets, add typed guest-derived effects in a
separately versioned schema before funding, not ambiguous extra counters. This
schema admits only the #205 transfer-to-holder/no-burn fee policy. Reject a
`Burn` or other unrepresented policy at spec finalization unless its boundary,
effects, and conservation equation receive a separately versioned definition.

`da_commitment = Keccak256("ranvier/da-envelope/v1" || 00 ||
u64be(len(envelope)) || envelope)`. `outputs_sha3_256` retains #205 SHA3-256
of canonical BCS output vector; this is not Ethereum Keccak. Proof program key,
proof system, direct non-proxy verifier address and verifier codehash are pinned
by the vault. The existing 32-byte spec field is
`Keccak256("ranvier/v3-spec-commitment/v1" || full_spec_sha3_256 ||
Keccak256(exit_policy_bcs_39B))`, with no NUL or additional field in this
preimage. The guest derives both the full spec SHA3 and the canonical exit
policy bytes from the same compiled and enforced spec, never independent
witness-selected inputs. The vault parses the canonical 39-byte policy, derives
and pins the same commitment from those bytes and the supplied full-spec hash,
and compares every proof's field. Its verifier-config digest is part of the
full spec, never the guest vkey or ELF hash. The vault calls the actual verifier
with its pinned vkey. Equality binds the proof and vault to the same components;
it does not by itself approve deployer-selected components. Independent spec,
vkey and verifier qualification remains mandatory.
The v3 vault deploys and pins its own inbox at construction. Unlike the
private #205 fixture's driver-only inbox, its copy accepts deposits from any
caller, derives the refund AccountId32 using the pinned runtime's 0x80c mapping
of `msg.sender`, and preserves the #205 ordered prefix/digest encoding. A
minimum deposit amount is an uncalibrated execution-spec placeholder and must
block spec finalization until qualified. The v2 inbox remains unchanged.
Use `sha256(public_values)` as the candidate accepted-head ID (same hash family
as #205), subject to owner approval. The format above is a proposal, not the
existing #236 guest ABI; freeze only after independent Rust/Solidity/Python
vectors and #230/#236 agreement.

## Vault entry and state ordering

Bootstrap is tracked separately in #289 and is not settled by this plan. The
vault derives the instance as
`Keccak256(abi.encode(Keccak256("ranvier/v3-instance/v1"), block.chainid,
address(this), vkey, genesisRoot))`. The retained diagnostic genesis already
commits to the instance in both installed code and genesis state, so it cannot
serve as the genesis for this constructor without a cryptographic fixed point.
A compatible initialization protocol must break that dependency before any
deployment or custody qualification. The rules below describe normal admission
after initialization, not a bootstrap path.

`submitV3(TransitionV3 calldata t, bytes calldata envelope, bytes calldata proof)`
requires `msg.sender == tx.origin && msg.sender.code.length == 0` (target-runtime
qualification and 7702 negative required), envelope max from finalized spec;
use exact top-level proof submission calldata. Verify epoch/mode and chain,
instance, vault, queue, spec; height = checked acceptedHeight+1 and predecessor =
acceptedHead; pre root/version and old boundary equal accepted state, and
postVersion=preVersion+keptCount, keptCount<=inputCount. Bind inputs/outputs and
all context to fixed public bytes; recompute DA from this calldata, never take
caller digest on faith. Empty or unchanged-root batches cannot replay: same
height/predecessor fails once a successor is accepted. Owner policy rejects a
no-progress batch unless `post_root != pre_root` OR the deposit cursor advances
OR the forced cursor advances. A forced-Discard-only batch qualifies through
forced-cursor advancement even if the root and version stay unchanged. A version
increment alone is not a substitute for one of these three conditions.

Before accepting, independently check whether the oldest pending item is
already overdue using the same predicate as `triggerEscape`. Reject an
overdue submission even if no one has called the trigger yet, so consuming the
item cannot race away the escape right. Reject new queue admission when this
predicate is true. Enforce anchor monotonic `lastAnchor<=anchor<block.number`
and checked age<=N;
compute due prefix from stored enqueue block+delay at anchor; `from` is current
cursor; `m=min(K,max(0,due_at_anchor-from))`; require checked `m<=to-from<=K`,
contiguous oldest-first range with each optional early entry enqueued <=anchor,
`acc[to]` equals queue storage and proof field. The guest derives that end
accumulator by hashing the exact contiguous items from the start checkpoint
in the DA-bound envelope; there is no separate `acc_from` field in the public
values. The vault checks `from == cursor` and the stored `acc[to]`. Collision
and second-preimage resistance, together with the unambiguous encoding and
end-checkpoint match, bind the start and items to the on-chain chain. For an
empty range the derivation is the identity. The same
argument applies to the deposit prefix; the vault also checks its old and new
stored deposit checkpoints. This depends on the guest actually deriving the
chains from the exact executed input and on the chosen hashes' security; it is
not yet implementation evidence. Verify old/new deposit-prefix and #205
reserve/supply/fee/outbox conservation and policy invariants. Reject stale
or conflicting predecessor/epoch/root/queue; no current-block anchor. The actual
pinned verifier must verify the exact public bytes. Only after successful proof,
atomically set head, height, root/version, boundary, outbox association, anchor
and queue cursor, emitting accepted head and DA digest; any revert leaves all
unchanged. Full envelope is not emitted in final direct-submission design. For each forced
item consumed as Keep or Discard, atomically credit its prepaid L1 reservation
fee to `submitV3`'s caller. An enqueuer may reclaim the fee for its unconsumed
item after escape. Credits remain claimable after escape, use one-time
accounting, and are separate from TaoCoin custody backing; no treasury sweep or
fee substitution for L2 gas is allowed. Escape may be
triggered only by the oldest unconsumed forced item's deadline at
`enqueue_block + delay + N + grace`, with eligibility when the current L1 block
is strictly greater, not by a general inactivity timer. The bound starts from a
successful L1 enqueue (for example a withdrawal request), not from wall-clock
operator halt, and assumes L1 access, fee payment, queue admission, and a
permissionless trigger transaction. If the queue is already full, the oldest
pending item's deadline is the relevant escape path. The owner resolved the
prior #225 requirement conflict in favor of this policy; #221's inactivity timer
must be superseded. Triggering escape snapshots the last proof-admitted root,
version, boundary and cursors atomically, permanently stops proof admission,
new deposits and new forced items, and preserves pending accepted outbox claims
with the same cross-freeze nullifiers. Freeze blocks new admissions and intake, not
withdrawals of earned fee credits or refunds of unconsumed fees. Fee tests must
reconcile pending fees plus unwithdrawn credits, rejected-proof rollback,
failed withdrawals and duplicate claims. Freeze the independently recorded inbox
tail as well as the consumed-deposit count. Refund each zero-based deposit index
`i` with `frozenConsumedCount <= i < frozenInboxTail` exactly once to its
recorded depositor; test both endpoints, including index zero. Escape claims must
prove every supported balance location and the registered native recipient
against the frozen root, with account-level nullification and aggregate escape
amount bounded by frozen supply. Preserve the separate existential-deposit
reserve and reconcile remaining supply, unconsumed deposits, unpaid outbox and
refund rights after every atomic native payout. Test replay, cross-claim,
pre-/post-freeze races, transfer rollback and reserve conservation. No funding
or deployable custody authority is allowed until these direct-JMT semantics,
recipient layout, authenticated inbox, payout and runtime behavior are
qualified. The deployment must expose immutable genesis root/version/spec
hash and emit them at construction. Before any funding or funding enablement,
verify the pinned runtime's vault mapping equals the default derivation and
qualify alias absence with the separately authenticated pre-deployment and
deployment state proofs; retain claim-time mapping readback. Implementation and
qualification are still outstanding. Separate reentrancy and external-verifier assumptions must be reviewed; static
verifier and queue interactions cannot silently mutate before authorization.

## Guest, integration and qualification

Guest consumes and canonically re-encodes exactly one bounded replay envelope;
derive the commitment from the same consumed bytes, execute signed items against
the authenticated parent and pinned execution policy, derive output digest,
root/version, full old/new #205 boundary and outbox leaves/effects/fee totals,
forced outcomes and accumulator from authenticated FIFO records, and computes
the anchored successor cursor. Enforce the #218 proving-cost bound using
checked arithmetic: `F + D_issue(n) + W * witness_bytes + sum(item_cost) <=
batch_budget`, with the issuance charge applied according to the pinned policy. Each user Keep costs
`A[auth] + B * signed_bytes + C_exec * execution_gas + C_io * io_gas`;
each forced Discard costs `D_discard + B * signed_bytes`. Execution and IO
gas are derived from exactly one valid V2 FeeStatement for that output, not
inferred from its total gas field. The guest scans all events and rejects
missing, duplicate or malformed statements, requires the statement total to equal
the output gas, and never substitutes zero. The existing last-match helper is
not sufficient. Tests must exercise each rejection. The current proposed issuance item contains an ordered vector of zero through
four matured deposits. `D_issue(0) = 0`, and for positive n
`D_issue(n) = D_issue_base + n * D_issue_per`. The base and per-deposit values
are provisional until calibrated; the forced-only
capacity inequality includes the maximum issuance charge. With provisional
F=85,535,726, W=119, witness cap=2,097,152, issuance base=85,535,726 and
per-deposit=115,000,000, K=2 and the currently proposed forced terms, the
checked sum is 1,417,060,648 against a 1,500,000,000 budget, leaving 82,939,352.
This arithmetic is not a proved capacity bound. Measure issuance at n=1, 2,
and 4 before calibration. This profile and all coefficients need qualification. Enforce the pinned structural caps and
commit the checked result as `proving_cost_total`. The vault relies on
the proof and pinned spec digest, not an independent reconstruction of this
cost. The spec must pin `max_function_definitions = 2048` in the effective
Move verifier configuration for each compiled module; the cost schema alone
does not enforce it. It does not impose a per-transaction aggregate
function limit or module-count cap. Ordinary signed bytes have a proposed
65,536-byte maximum; forced bytes have their own cap. The canonical whole
witness has a provisional 2,097,152-byte maximum. B prices signed bytes and W
prices canonical witness bytes. Before finalization, show that staged and
in-batch-generated code is counted there or bounded by B or other qualified
terms; do not assume it appears in the parent witness.
Proving coefficients and structural limits remain unqualified until calibrated
and must prevent spec finalization. Enforce the v6 policy's distinct ordinary
and forced signed-byte and external execution/IO caps and repin the spec digest;
renaming the schema does not enforce those limits. Test the 2,048/2,049 module
boundary and multiple modules. The guest executes and proves the entire selected authenticated FIFO forced
prefix before ordinary items. Forced Discard is an independently verified
consumed-item outcome with unchanged root, not an ordinary included Discard;
ordinary Discards and Retry are invalid. Only a single-signer Ed25519 forced
item without a fee payer can be kept, using either legacy Ed25519 or
SingleSender Ed25519. Any other authenticator, including a sponsored
transaction, is a proof-bound forced Discard charged `D_discard + B *
signed_bytes`, advancing the cursor without changing the root. Sponsored
Ed25519 with sender and fee payer and no secondary signers is ordinary-only
and reserves three A terms for up to three verification attempts. Other
unsupported authenticators are rejected for ordinary admission or become
proof-bound forced Discards. Before spec finalization, establish
that the checked worst-case K-prefix cost and shape fit the batch budget and
pinned witness, signed-byte, gas and mandatory-system-work caps. A per-batch
cost inequality alone does not establish reservation capacity or liveness. The guest does not claim host-provided roots,
queue accumulators, lengths, fee figures or outputs as facts. Anchor and L1
context are guest-bound inputs checked by vault, not externally trusted witness.

One PR needs shared codec + vectors; guest module in #236 lineage; #219 forced
checks adapted into vault's single acceptance; concrete proof-only non-upgradeable
vault in a new v3 namespace (no v2 edits); paired tests against a real proof for
that exact final ELF/VK on the qualified verifier. Include altered DA/context,
wrong chain/spec/verifier, stale competitor/replay and unchanged-root/empty,
parent/epoch/version mismatch, anchor=current/too-old/regression, enqueue exactly
at/after anchor, early entries/n>K/n<m, root/cursor/acc mismatch, proof failure
rollback, overdue equality and expiry+1 admission/trigger races, freeze of all
mutation paths, EOA/7702 negative, forced Discard and #205 conservation/boundary
tests.
A mock verifier can only test plumbing in test contracts, never establish real
proof acceptance. Independent archival replay from pinned genesis and authenticated
finality, artifact identities, proof soundness, native custody/runtime behavior,
calibration of N/grace and cost bound remain separate funding blockers.
