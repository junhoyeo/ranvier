<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Version 3: available batches and permissionless exits

Status: supporting design notes and measurements, not a deployable protocol.
The [v3 integration plan](V3-INTEGRATION.md) describes normal admission; the
[initialization design](v3-noncircular-instance-initialization.md) describes
the separate bootstrap proposal. The existing v2 qualification pair remains
unchanged. The v3 guest, proof, and custody paths remain unqualified.

## Published data and replay

Each accepted batch must include the exact canonical replay data in calldata of
the same L1 transaction that submits its proof. The guest commits the digest
of the same bytes it consumes in its public values. The version 3 vault
recomputes the digest from that submission's calldata, verifies equality and
the proof, and advances the accepted head atomically. The submission entry
point requires both `tx.origin == msg.sender` and `msg.sender.code.length == 0`,
so supported direct EOA submissions carry the bytes in top-level calldata. It
must reject contract callers and delegated-code senders; this relies on the
pinned chain's transaction semantics and historical calldata availability.
The decided commitment is `Keccak256("ranvier/da-envelope/v1" || 0x00 ||
u64be(byte_length) || envelope)`. This digest is separate from the existing SHA3-256 `orderedInputs`: EVM Keccak
is not SHA3-256.

On identical legacy BCS hash-size controls of 989, 10,166, and 102,374 bytes,
the reviewed guest measurements at `2538515` for patched Keccak were 20,106,
130,651, and 1,247,956 PGU. The prospective official accelerated SHA-256
variant at `ff17c5a` measured 20,380, 137,240, and 1,314,420 PGU. These are
separate guest binaries and include fixed overhead; the two larger inputs repeat
transactions and are not executable batches. They are not v3 proof or L1 gas
measurements. Keccak is already accelerated in the guest; accelerated SHA-256
requires a new patch. A read-only runtime-spec-498 `eth_call` code-override
probe at `eae2c24` measured gasleft deltas of 523, 4,168, and 58,611 for
Keccak versus 1,009, 6,376, and 78,111 for SHA-256 on the same respective
inputs. Those brackets include copy, memory, and compiler overhead; they are
not receipts or complete publication gas. Modeled 4/16 calldata costs for the
full ABI inputs were 14,956, 149,732, and 1,503,588 gas, respectively, so data
size dominates hash cost in these controls. Guest evidence is recorded in
`docs/evidence/da-hash-guest-a-2538515.md` and
`docs/evidence/da-hash-guest-b-ff17c5a.md` on the proving-gas branch. The
reviewed L1 probe and raw results are in #217 at commit `d3f4ef7`.
The replay encoding must include the execution and fee spec identities, parent
root and version, ordered signed transaction bytes, all required L1 deposit and
forced-inclusion records, and deterministic block context. The exact replay codec and deployed profile remain to be finalized. #270
provides the v3 public-values codec, but its presence does not establish
execution or proof compatibility. The commitment needs independent
cross-language vectors.

A replay tool starts from the pinned, independently available genesis and
processes finalized L1 data in canonical order. It checks every accepted proof
statement and reconstructed state root, including versions and the spec used
for that transition. A hash by itself cannot reconstruct data. Calldata is
historical L1 data: anyone, including users, can archive it, but ordinary L1
nodes need not retain it forever. Replay must accept data from any archive,
verify it against the commitments, and authenticate finalized-chain history. No per-transaction cost or
alternative DA method is claimed until measured on the target private chain.

## Forced queue

The proposed inclusion deadline is 7,200 L1 blocks from the original queue
entry, not from a republished batch. This is a proposal, not a measured value.
The immutable queue records each transaction and its original L1 height. The
guest commits the consumed cursor range `(from, to]`, the queue accumulator at
`to`, and an L1 anchor block number in its public values. At proof acceptance,
the vault requires `from` to match the accepted cursor, checks the stored
accumulator at `to`, and requires `anchor_block < current_block`, an age at
most N blocks, and an anchor no earlier than the last accepted anchor. N is not calibrated or
finalized and must be at least the qualified proving latency. For zero-based
global entry index `i`, the vault derives `due_at_anchor` from the immutable L1
queue as the count of entries satisfying
`enqueue_block[i] + delay <= anchor_block`. Let
`m = min(K, max(0, due_at_anchor - from))` and `n = to - from`. The consumed
range is contiguous FIFO: `m <= n <= K`, with underlying entry indices
`from..to-1`. Early consumption is allowed only for entries enqueued no later
than the anchor; no post-anchor entry may be consumed. The anchor cutoff
includes all entries enqueued in blocks at or below the anchor, ordered by queue
index within each block. `acc[j]` is the accumulator after j enqueues, and the
guest commits `acc[to]`. Boundary tests
must cover due at the anchor and one block before, early and post-anchor
entries, `n > K`, `n < m`, anchor equal to the current block, anchor regression,
equality with the last accepted anchor, ages N and N+1, and the exact escape
expiry block and following block. The vault checks the DA commitment from
the same submission calldata and advances head and cursor only after successful
verification. The guest never needs a future block, timestamp, or L1 block
hash. It cannot skip an older item. Invalid,
expired, or already-consumed requests must have deterministic discard semantics
so they cannot permanently poison the FIFO. A discarded forced entry is consumed
without state changes. A kept forced entry follows ordinary Aptos semantics:
success, Move abort, and out-of-gas all apply their legitimate epilogue writes,
including L2 fees and sequence increments. Retry is invalid. The L1 reservation
fee is separate and never substitutes for L2 gas. The batch proving bound is a
validity check; it must not rewrite an outcome into a synthetic out-of-gas.
Decode, authentication, recording, and epilogue work need bounded coverage.
An ordinary
sequencer transaction that would be discarded never enters the sealed
transaction list. A forced discard is instead a separate proof-bound
consumed-item outcome: the guest re-verifies the discard reason, the cursor
advances, the root stays unchanged, and its proving work is charged against
the forced reservation. There is no per-transaction witness attribution: the
proving bound uses the sealed batch's total witness bytes, including rows used
to verify forced discards outside the sealed transaction list. The canonical
provisional proving-cost and forced-capacity equations are in
[the v6 proving-cost design](PROVING-COST-BOUND.md), updated in #284.
They include the issuance allowance, separate execution and IO gas terms, and
forced-specific bounds. K counts kept forced items and forced Discards. The
independently pinned forced gas limits apply to the Keep branch; malformed
Discards use `D_discard` without decoding a gas limit. Queue membership, prefix
and cursor work for forced Keeps must fit the pinned terms. The guest proves
the successor cursor; only the vault advances the L1 cursor after proof acceptance. `W` covers
authenticated parent-witness staged bytes. The spec must still show that
in-batch-generated overlay code and mandatory system work fit the bound without
double counting; a size cap alone is not a work charge. A host prover failure or timeout is not a transaction
outcome and cannot charge the sender. Such a discard does not promise successful
execution. Each entry pays an L1 fee, and per-block admitted bytes and proving
work are capped in the pinned spec. In addition, all outstanding forced entries together
are capped at a fixed fraction of one batch's proving-work and byte limits;
the initial proposed fraction is one half. Admission fails at the cap. These
caps alone do not prove every mature entry fits in one batch, or that the
required prefix fits its witness and shape limits. The calibrated spec must
establish those limits for the selected prefix. Byte length alone
cannot bound dynamic Move execution or witness work. The proposed reservation
uses the pinned per-transaction maximum plus separately bounded witness and DA
overhead, rather than a caller-selected work limit. The complete allocation,
including malformed and discarded entries, batch overhead, and mandatory
deposits, must be calibrated before it can establish this capacity claim. Test
the admission cap boundary. Exact accounting and limits remain to be specified
with proving-gas.
The per-block enqueue cap and per-item fee must be sized so the qualified
worst-case arrival rate is below K per qualified batch interval. This alone does
not guarantee that batches are produced. If an oldest pending item exists and
`current_block > enqueue_block + delay + N + grace`, the vault can enter escape
mode. The grace period and rates remain uncalibrated.
Absent a prover or L1 access, rejection of successors is a safety property,
not a guarantee of
execution by a deadline. The implementation must settle exact interactions with
the deposit FIFO and anchor staleness without allowing a deadline to reset.

## Escape

Escape is triggered by an overdue unconsumed forced item, not by inactivity
since the last accepted proof. It is eligible only when the current L1 block
is strictly greater than `enqueue_block + delay + N + grace`, as specified
in the integration plan. Timing constants remain unqualified. Once escape is
activated, the accepted state root is frozen and no later proof may advance it.
Each payment is permissionless to relay but can pay only the L1 recipient
recorded in the frozen L2 state. Account owners register that recipient by an
ordinary authorized L2 transaction before freeze. There is no default recipient,
including for Ethereum-derived accounts. Accounts that did not register cannot
establish a recipient after freeze and cannot use this exit. The pinned genesis
must include a Move resource storing the 32-byte native AccountId32 recipient
and an entry function
that requires the account's own signer to set it. No human ownership is inferred
from authentication keys.

The vault must authenticate actual Aptos state keys and persisted state values,
including metadata, against the frozen sparse Merkle root using the chain's
FIPS SHA3-256 precompile. It verifies the required inclusion and absence proofs
directly; no prover is needed to exit. The verified recipient and amount are
bound to the same account and frozen root, and the vault nullifies each account
across claims. Account balances
may span the legacy coin store and the primary fungible store. The current
inline-balance candidate disables concurrent balances; the resolver must reject
unsupported layouts. Proving the sum requires the appropriate authenticated
inclusion and absence witnesses. The exact layouts, domains, and trusted token
metadata must be pinned and checked against upstream implementations. Aptos
sparse Merkle nodes use FIPS SHA3-256, not EVM Keccak-256. The chain's 0x0400
precompile must be checked against real inclusion and absence vectors and
negative cases. Actual claim gas for typical and adversarial deep paths on the
target chain remains unmeasured; a node-hash-only estimate is not a receipt. A
per-account nullifier and an aggregate cap against frozen supply prevent replay
and overpayment. Native payout must retain the separately funded existential
reserve and preserve backing for unconsumed deposits, unpaid accepted outbox
claims, and refunds. Escape payments reduce remaining supply backing and enter
all reserve coverage checks; they must never also consume an outbox right.
After freeze, each deposit at or after the frozen consumed-deposit cursor is
refunded directly to its L1-recorded depositor exactly once. The prefix is
disjoint from deposits consumed into the frozen state; the deposit mint rule
must bind that same cursor so no refunded deposit also funds an escape. Pending
outbox claims remain independently payable. Invariant tests must cover the sum
of escape payments, outbox payments, and refunds against available reserves,
including refund replay and refund-plus-escape attempts. No deposit, claim, or
payout path may bypass conservation or admission.

Direct escape does not resolve protocol-internal user claims or secondary
stores. Contract and object accounts may register a recipient if their code can
act with that account's signer; absent registration their balances remain
backed but may be stranded. A protocol may maintain separately provable,
non-overlapping per-user claims; this proposal does not create or assume such
rights. Do not assume that the fee-holding account can exit. The secondary fee holder
proposed in #276 is outside the account balance locations above, and this plan
does not create a right to withdraw escrow balances.

## Authority and migration

The successor vault, inbox, verifier, verification key, and execution spec are
born pinned and have no upgrade authority or proxy path. The vault exposes its
immutable genesis root, genesis version, and execution-spec hash separately
from the advancing accepted root, and emits all three in its constructor event.
Immediately after deployment and before funding, deployment qualification must
check that the 0x80c mapping of the vault address equals the chain's default
Blake2b-256 derivation of `evm:` followed by the 20-byte vault address. If it
differs, the deployment is invalid and must receive no funds; deploy at a fresh
address instead. Independently derive the pinned runtime's
`HashedAccounts::EvmAliases` storage key for the vault and check absence at
both the pre-deployment and deployment blocks. Archive and verify storage
read proofs against authenticated GRANDPA-finalized state roots; RPC responses
alone are not proof of absence. Claims must also read back the mapping. This
relies on the pinned runtime rejecting new aliases once an address has code;
source and runtime qualification are required before deployment. A new deployment is a new
instance; it cannot alter the old vault or spend its reserves. If an
upgrade path is ever introduced, its enforceable delay must exceed both the
escape activation threshold and an explicit sufficient claim period; users
must be able to trigger and complete exits during the delay. No upgrade path is
proposed here.

No migration from the private version 2 fixture is implemented. A possible
future operational move is to withdraw through version 2's normal proven
withdrawal path, then deposit the recovered funds into version 3. This is not
an atomic migration and depends on version 2 remaining operational.
