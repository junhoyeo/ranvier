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
relationship must be resolved before a final spec pin. The v5 wire format and
values remain provisional and do not authorize finalization.

The draft binds v3 to sequential-only execution. Block-STM execution is not
allowed for v3 until separately proven and selected. A diagnostic check rejects
parallel and comparison modes; it is not wired into the native or guest runtime.

The draft embeds the v5 `ProvingCostPolicy` as its sole proving-cost section.
The provisional constructor binds the selected numerical estimates and the two
protocol authenticator kinds: legacy or SingleSender Ed25519 at A, and an
Ed25519 sender plus Ed25519 fee payer with no secondary signers at 3A. The
latter allows up to three verification attempts for two signatures. These are
provisional estimates, not qualified bounds. Only the single kind is eligible
for a forced Keep. Unsupported forced shapes require an authenticated Discard;
unsupported ordinary shapes are rejected. The shape classifier itself does not
verify signatures or authenticate a transaction or queue item. The reservation
is 1,350,406,078 against a 1,500,000,000 budget, but this arithmetic does not
establish liveness or cost coverage. The spec binds a minimum user gas-unit
price of at least 1; a zero-price user transaction must be rejected at
admission. Only fixed system issuance uses zero price, without user-slot
refunds. A draft observer checks the SHA3-256 of the authenticated canonical
GasScheduleV2 bytes, compares its effective minimum with the declared minimum,
and checks the VM environment's effective minimum. Callers must independently
pin the state root and version and bind that same state to execution. This does
not establish full gas-schedule parity or implement transaction admission,
issuance, or refunds. A v3 genesis
feature check requires flags 36, 50, 67, and 68 off and `DEFAULT_ACCOUNT_RESOURCE`
(flag 91 in the pinned Aptos source) on. This is a requirement, not evidence
that the candidate genesis satisfies it. The proposed verifier limit
is 2,048 function definitions. A fail-closed observer compares the actual
runtime verifier bytes and limit with the spec, but it does not configure or
select the runtime. The upstream environment currently has no such limit, so
v3 execution cannot be authorized until a v3-specific constructor receives
and applies the spec-derived configuration and both native and guest execution
are wired to that environment. The #273 global research overlay is not that
per-environment integration and must not be treated as one.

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
