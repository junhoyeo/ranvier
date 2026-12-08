<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Execution spec v1 (draft)

This is a design in progress for #225, not a qualified execution profile.
Legacy test and chain-specific identities remain unchanged. The new identity must
commit to canonical BCS bytes under a distinct SHA3-256 domain. Its fields must
bind genesis and execution rules, verifier configuration, witness limits,
proving work, data availability, forced inclusion and exits. Instance-specific
contract addresses belong in the separately bound instance domain, not in a
spec that would create a deployment-address cycle.

The owner-selected DA commitment is EVM Keccak-256 over
`b"ranvier/da-envelope/v1\0" || u64_be(len) || exact_envelope_bytes`,
not the SHA3-256 used for this draft execution-spec identity. The reviewed
queue design uses an anchor block strictly before acceptance, within `N`
blocks, and monotonic relative to the previously accepted anchor. The guest
commits `anchor_block`, `(from, to]`, and `acc[to]`. The vault computes
`due_at_anchor` from the queue state, sets
`m = min(K, max(0, due_at_anchor - from))`, and requires
`m <= to - from <= K`. Any early included item must have been enqueued no
later than `anchor_block`. The same submission must match the guest's DA
commitment. The guest does not predict the future acceptance block or time.
The vault applies the anchor rule at actual acceptance; an invalid or stale
anchor requires a new proof against an acceptable anchor. This is a design
requirement, not an implemented or qualified v3 path. The DA queue's `N` and
`K`, envelope schema, and resource limits are not pinned here. The provisional
proving-work policy separately selects a forced-item count of 2 and diagnostic
resource estimates. That count is not an authenticated DA queue `K`; their
relationship must be resolved before a final spec pin. The v6 wire format and
values remain provisional and do not authorize finalization.

The draft binds v3 to sequential-only execution. Block-STM execution is not
allowed for v3 until separately proven and selected. A diagnostic check rejects
parallel and comparison modes; it is not wired into the native or guest runtime.

The draft embeds the v6 `ProvingCostPolicy` as its sole proving-cost section.
The provisional constructor binds the selected numerical estimates and the two
protocol authenticator kinds: legacy or SingleSender Ed25519 at A, and an
Ed25519 sender plus Ed25519 fee payer with no secondary signers at 3A. The
latter allows up to three verification attempts for two signatures. These are
provisional estimates, not qualified bounds. Only the single kind is eligible
for a forced Keep. Unsupported forced shapes require an authenticated Discard;
unsupported ordinary shapes are rejected. The shape classifier itself does not
verify signatures or authenticate a transaction or queue item. The reservation
is 1,417,060,648 against a 1,500,000,000 budget, but this arithmetic does not
establish liveness or cost coverage. The spec binds a minimum user gas-unit
price of at least 1; a zero-price user transaction must be rejected at
admission. Only system issuance uses zero price, without user-slot refunds. The draft
permits at most four deposits; its provisional cost is zero at count zero and
85,535,726 + 115,000,000 × count for positive counts. These values are not
calibrated on the variable-count guest. A draft observer checks the SHA3-256 of the authenticated canonical
GasScheduleV2 bytes, compares its effective minimum with the declared minimum,
and checks the VM environment's effective minimum. Callers must independently
pin the state root and version and bind that same state to execution. This does
not establish full gas-schedule parity or implement transaction admission,
issuance, or refunds. A v3 genesis
feature check requires flags 36, 50, 67, and 68 off and `DEFAULT_ACCOUNT_RESOURCE`
(flag 91 in the pinned Aptos source) on. This is a requirement, not evidence
that the candidate genesis satisfies it. The spec binds a complete typed verifier configuration, including the selected
limit of 2,048 function definitions. The native draft constructor converts the
full spec-owned configuration and checks it against a verifier config derived
from the same state's Features and GasScheduleV2, with only the function limit
replaced by the spec value. It then compares the runtime's effective config and
canonical bytes before execution. Authentication of that state remains a caller
responsibility. The observer compares the effective runtime config and bytes.
The upstream default remains unchanged. Native draft execution is unqualified;
the guest path and finalization are not wired. The #273 global research overlay
is not per-environment integration and must not be treated as one.

The provisional exit section commits to `claimEscape(bytes32,bytes)` with a
fixed six-opening ABI: legacy CoinStore, conversion-map resource, conversion
table item, primary ObjectGroup, metadata ObjectGroup, and the persisted
ExitRecipient value and JMT proof. The inner ABI is the fixed tuple of five
balance `Row` values, followed by separate persisted-recipient bytes and proof;
it is not six interchangeable `Row` tuples. Eight rows is only an upper
ceiling; it does not permit a variable-row ABI. The candidate caps total `msg.data` at 81,920
bytes including the four-byte selector, each value at 4,096 bytes, and each
proof at 256 siblings. Canonical calldata has length 4 modulo 32. Bounds,
offsets, lengths, order and padding must be checked before `abi.decode`. These
are draft declarations, not an implemented vault, authenticated proof, parser,
or authority to pay. The spec pin must be independently trusted, never supplied
by the exit witness. Parser review and vault/spec integration remain open.

The proposed #270 v3 public-value spec field uses a versioned component
commitment, not the bare execution-spec SHA3 digest:

`Keccak256(b"ranvier/v3-spec-commitment/v1" || full_spec_sha3_256 || Keccak256(exit_policy_bcs))`

The commitment domain has no trailing NUL. `full_spec_sha3_256` is the existing
SHA3-256 digest over the execution-spec domain (which does have a trailing NUL)
and the full canonical spec BCS. `exit_policy_bcs` is the canonical 39-byte
`ExitSpecV1`, not its outer `Calibrated` tag. The guest must derive both
components from the same build-owned spec and expose their commitment in public
values; the vault must derive the same commitment from its constructor inputs
and check every proof's public value against it. Equality alone does not approve
the constructor inputs, authenticate a profile, qualify a guest or authorize a
deployment. The guest and vault integrations are not implemented here.

Its staged-module `S` term, total-item and admission bounds, and outcome
policies are not yet represented. The relationship between its limits and the
DA section's overlapping limits is unresolved. No ownership or conflict
resolution is implied; qualification must resolve these before finalization.

Parameters without measurement and explicit approval remain placeholders. A
placeholder cannot authorize finalization. The draft is stacked on the shared
proving-work types from #218. The finalization method always rejects, even if
those types later pass validation. No untrusted decoder is exposed: nested BCS
sequences need independently enforced allocation bounds before decoding.
Verifier validation, independent supported-kind inventories, queue semantics,
upstream builtin-override selection and effective-byte hash verification,
runtime parity for all execution paths, effective builtin-byte verification,
and integration with the settlement pin remain incomplete. A draft-only reader
checks a witness root and version supplied from an independently trusted source,
canonical Features BCS, flag 36 and the independently pinned flag 41. It can
compare feature controls against an actual Aptos environment but does not
establish the root's provenance or verify the effective builtin module bytes. The v3 genesis check is separate from the general observation and does not
itself authenticate or authorize the profile. Builtin feature controls
and the SHA3 hashes of effective `0x1::option` and `0x1::mem` bytes are bound
as explicit placeholders or values; neither a witness nor this draft authenticates
the effective bytes. Encoding and fields
are provisional, and this document does not authorize opening deployments or
changing the current settlement protocol.
