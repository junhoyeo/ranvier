<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Noncircular v3 instance initialization

**Status:** implemented on `fix/283-296-integration` (PR #328). The decisions
are recorded with source anchors in
[Implemented decisions (#290)](#implemented-decisions-290). The immutable
candidate completed a real bind proof, settlement and stored-GRANDPA
verification on an isolated private chain; see the
[integration ledger](../evidence/issues-283-296-integration.md#immutable-candidate-qualification).
That run makes no public deployment, funding or production-security claim, and
the items marked provisional below remain release gates. The retained #222
parent and the #276 secondary-holder parent are local diagnostics, not
candidates for direct reuse as the instance-independent genesis described
below. The review text after the implemented decisions is kept as the design
record.

## Implemented decisions (#290)

Every anchor below was checked against this branch's source.

**Unbound representation.** Typed explicit `Unbound`. `BindingState` is an enum
whose BCS discriminants are part of the profile ABI, `Unbound = 0` and
`Bound = 1`
(`move-profiles/taocoin-v3-integration/sources/tao_deposit.move:14-18`).
Genesis installs `Consumed` with `BindingState::Unbound`, `next_index = 0`,
`cumulative_rao = 0` and a 32-zero-byte `prefix_digest`
(`tao_deposit.move:51-56`); the absent-cursor alternative of the earlier draft
is not implemented. `bind_instance` additionally requires the zero cursor and
zero prefix (`tao_deposit.move:66-67`) and a 32-byte instance
(`tao_deposit.move:63`). A bind on `Bound` aborts with `E_ALREADY_BOUND = 4`
(`tao_deposit.move:36`, `:68-71`); every later transition aborts `E_UNBOUND`
on an unbound cursor (`tao_deposit.move:87-90`).

**Authority.** `bind_instance` is a private non-entry function without a
signer, and no entry function of the module reaches it
(`tao_deposit.move:60-72`). It is invoked only by the host-side system
dispatcher `dispatch_system`
(`crates/ranvier-aptos-executor/src/wire/v3_general.rs:916-983`), which
allow-lists exactly `bind_instance`, `consume` and `consume_refund`
(`v3_general.rs:944-947`) and executes through
`execute_function_bypass_visibility` on `0x1::tao_deposit`
(`v3_general.rs:948-957`). Only the `Envelope::Bind` branch calls
`bind_instance` (`v3_general.rs:368-393`); the bind context must equal the
vault-derived instance at height 1, epoch 0 and zero predecessor
(`v3_general.rs:368-372`), be rooted at the pinned genesis root and version
(`v3_general.rs:373-377`), and carry a zero forced cursor with an
authenticated-empty forced prefix (`v3_general.rs:378-387`). Its effects are
restricted in the same function: no events and exactly one write operation
(`v3_general.rs:396-399`), that write a modification of
`0x1::tao_deposit::Consumed` and nothing else (`v3_general.rs:394-406`), and
zero storage principal (`v3_general.rs:407-410`). This is a verified mode of
the normal program, not a separate initialization key: one generic child
program covers bind and application chunks
(`proofs/settlement-aggregator/child_identity.rs:44-57`, `QUALIFIED_CHILD`),
the bind child is verified with the same child verification key, and ordinary
execution is rejected before the bind exists (`v3_general.rs:421`).

**Version/count rules and L1 shape.** `_validateBindOnly`
(`contracts/v3-settlement/src/AggregateAdmissionV3.sol:289-304`) accepts
exactly: accepted head still at genesis — height 0, zero head, epoch 0,
`acceptedRoot == genesisRoot`, `acceptedVersion == genesisVersion`, zero
accepted boundary, empty queue (`:293-295`); child `height == 1`, `epoch == 0`
(`:295`); `preRoot == genesisRoot`, `preVersion == genesisVersion`
(`:295-296`); `postVersion == genesisVersion + 1` (`:296`);
`postRoot != genesisRoot` (`:297`); `inputCount == keptCount == 1`
(`:297`); `forcedFrom == forcedTo == 0` with
`forcedAccTo == QUEUE.checkpoints(0)` — the constructor-pinned checkpoint-0
accumulator, not a zero hash (`AggregateAdmissionV3.sol:291, :298`;
`ForcedQueueV3.sol:93`); `outboxCount == 0` and
`outboxRoot == 0` (`:299`); and zero old and new `TaoBoundary` (`:301-303`).
Before initialization the submitted aggregate must be exactly one child
(`AggregateAdmissionV3.sol:212-218`). The guest produces that shape for bind:
`input_count = kept_count = kept`, `post_version = pre_version + kept`,
`mode = 0`, and a DA commitment over the canonical envelope bytes
(`v3_general.rs:591-624`).

**Activation and closed intake.** `initialized` is public state
(`AggregateAdmissionV3.sol:71`). It flips to true only in `_advance`
(`AggregateAdmissionV3.sol:333-336`), which is called only from
`_submitAggregateV3` after the sole outer verifier call
(`AggregateAdmissionV3.sol:240, 242`); all storage changes follow that call,
so a proof, queue or inbox failure rolls every update back
(`AggregateAdmissionV3.sol:200-202`). Intake stays closed until activation:
`_admissionOpen` requires `initialized` alongside the escape/expiry conditions
(`AggregateAdmissionV3.sol:167-171`); the inbox `append` reverts while
admission is closed (`contracts/v3-settlement/src/NativePublicationInboxV3.sol:87-96`)
and queue `enqueue` gates on the same view
(`contracts/v3-settlement/src/ForcedQueueV3.sol:98-99`). The bind submission
itself does not depend on `_admissionOpen`; it is the pre-init branch of
`_submitAggregateV3` (`AggregateAdmissionV3.sol:229-235`).

**Activation timing and finality.** The bind takes effect in the same L1
transaction that verifies its aggregate proof; there is no challenge or delay
window. What the contract enforces is L1 ordering and recency, not finality:
each aggregate's `anchorBlock` must be earlier than the current block, not
older than `MAX_ANCHOR_AGE` blocks, and not earlier than the last accepted
anchor (`AggregateAdmissionV3.sol:252-253`). Deposits are admitted only once
their inbox record is at least `maturity = 2` blocks older than that anchor,
capped at `MAX_DEPOSITS_PER_BATCH = 4` per child
(`NativePublicationInboxV3.sol:30,33`,
`AggregateNativeAtomicVaultV3.sol:210-237`). A two-block maturity is a
provisional local ordering rule. It does not prove that the host chain's
GRANDPA finality covers the deposit, and no contract in
`contracts/v3-settlement` checks GRANDPA finality. The qualification evidence
separately verifies stored GRANDPA justifications covering the bind, deposit,
settlement and claim receipts offline. That check is evidence about the run,
not an on-chain acceptance condition. Tying maturity to host-chain finality
remains an open release decision. The [aggregate-vault tests](../../contracts/v3-settlement/test/AggregateInitLivenessV3.t.sol)
exercise records on both sides of the maturity boundary, including a later
record height on a different simulated fork. Stored justifications do not
establish what was finalized when the operator chose the anchor or submitted
the batch.

**Separate existential-deposit treatment.** `ED_RESERVE` is an immutable
`uint64` Rao amount
(`contracts/v3-settlement/src/AggregateNativeAtomicVaultV3.sol:35`). The vault
constructor is `payable` and reverts unless `msg.value` is exactly
`edReserve * 1e9` wei with a nonzero `edReserve`
(`AggregateNativeAtomicVaultV3.sol:93-94`). The ED is paid once at
construction, directly to the vault; it never passes through the inbox, whose
principal is read only from deposit-record prefixes
(`AggregateNativeAtomicVaultV3.sol:198`; deposits created by
`NativePublicationInboxV3.sol:87-96`). Every payout re-checks solvency against
`ED_RESERVE + principal - paid` before and after the transfer
(`AggregateNativeAtomicVaultV3.sol:200, 206`). The same tests leave the reserve in
place after principal is paid and after escape. A delayed bind can still
succeed with a fresh anchor, but a vault that never binds has no pre-init
escape. These tests use a mock verifier and native precompiles; they do not
provide a recovery authority or guarantee someone will produce a bind proof. The [offline
bind-plan check](../../qualification/prebind-context/README.md) can prepare the
height-one inputs from a predicted CREATE address before paying the reserve.
It does not authenticate the future deployment or make the reserve recoverable.

**Acyclic graph as implemented.** With arrows from inputs to derived values:
instance-independent genesis bytes with no instance → `genesisRoot` pinned by
the execution profile (`proofs/general-move-v3/profile/manifest.json:3,54`) →
profile bytes and generic guest source → child ELF and machine verification
key (`proofs/settlement-aggregator/child_identity.rs:47-57`, ELF SHA-256
`4664d52f6e4c81a5ba5904cdfb6baa5fdc0f19a351fd79eba6a950628f38f6ef`, the
qualification's child identity) → aggregator program, which verifies child
deferred proofs against exactly that identity
(`proofs/settlement-aggregator/src/main.rs:24,72`) and yields the aggregate
verification key pinned on L1 as a constructor argument → deployment: the
vault address comes from the deploying account and its nonce, and the vault
constructor arguments (`AggregateNativeAtomicVaultV3.sol:55-73, 93-95`)
contain no instance, inbox or queue address → instance =
`keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), block.chainid,
address(this), aggregateVkey_, genesisRoot_))`
(`AggregateAdmissionV3.sol:148-150`) → inbox created inside the vault
constructor from the already-derived instance
(`AggregateNativeAtomicVaultV3.sol:95`). The instance never feeds back: it
appears in none of the pinned artifacts or deployment arguments and enters the
program only as a runtime public value checked against the envelope
(`v3_general.rs:370`) and as the resulting `Bound` state.

**Still provisional.** The bind work value is `bind_work = 85535726`
(`proofs/general-move-v3/profile/manifest.json:7098`), charged against the
batch budget on bind (`v3_general.rs:575-583`); the manifest's own scope line
marks the profile "local integration profile; provisional work coefficients,
not production qualification" (`manifest.json:2`). No funding mechanism for
the executor/prover cost of bind is implemented on this branch — the system
call runs with a zero fee statement (`v3_general.rs:978`) — so the schedule's
numerical value and the deployment/operator funding remain unresolved release
gates. The [single-capture bind-work comparison](../../qualification/bind-work/README.md)
records 85,603,213 observed PGU (a whole-guest SDK estimate) against
256,834,990 abstract units counted for the batch. The comparison is neither a
fee nor a measurement of the marginal cost of bind. The ED recovery/liveness decisions in the review text below remain
open.

## Problem and source anchors

The retained #222 genesis installs `0x1::tao_deposit::Consumed` with the
instance already in its state. Its cursor has `instance`, `next_index`,
`cumulative_rao` and `prefix_digest`, and private `consume` reads that
instance when extending the prefix ([combined prototype source](../../move-profiles/taocoin-combined-experiment/combined.patch),
`tao_deposit` initialization and consumption). The retained parent SHA3 is
`35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e`
and root `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`;
see the local #222 handoff, which labels it unqualified. These values document
the old local fixture, not the proposed genesis.

At #272 snapshot `a18f7c59499d13fee2ea849bf582bb66399de641`,
[`AtomicAdmissionV3`](https://github.com/junhoyeo/ranvier/blob/a18f7c59499d13fee2ea849bf582bb66399de641/contracts/v3-settlement/src/AtomicAdmissionV3.sol)
derives `instance = keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"),
block.chainid, address(this), vkey, genesisRoot))`. The constructor then uses
the same instance for its inbox. A genesis root that already commits to that
instance asks for a hash fixed point: choosing the instance requires the root,
and choosing the root requires the instance. A different instance after
contract deployment cannot simply be substituted into existing Move state. The
proposed dependency break works only if the actual genesis, guest executable,
vkey and full specification preimages are all instance-independent, and L1
independently enforces the resulting public instance. An unexamined build-time
constant or spec field can reintroduce the cycle.

The proposed dependency graph, with arrows from inputs to derived values, is:

```text
instance-independent genesis bytes -> genesisRoot
instance-independent spec + guest program + toolchain -> guest image -> vkey
policy bytes + full spec preimage -> executionSpecHash
CREATE2 deployer + salt + keccak256(init code + constructor args) -> vault address
chain ID + vault address + vkey + genesisRoot -> instance
vault address + constructor CREATE order/code -> queue address
vault address + instance + constructor CREATE order/code -> inbox address
instance + genesisRoot + bound spec + canonical bind item + ordered inputs
    -> proven VM bind -> committed output / root / version / boundary
```

Verifier address and codehash are constructor inputs and proof-verification
pins; the exact init-code/constructor dependencies and queue/inbox CREATE rules
must be checked against the actual deployment artifact. If the vault address is
CREATE2-derived, its init code, constructor arguments and salt must not depend
on the resulting instance, inbox or any value that depends back on that address.
Likewise the genesis, full spec, policy, guest image and vkey must not depend on
that instance or on post-deployment queue/inbox addresses. Queue/inbox addresses
are derived after the vault address, not inputs into its own CREATE2 preimage.
For each edge, independently verify the actual byte preimage and generation
order. Any path returning to its own preimage blocks this proposal. The #272
formula above describes only its pinned snapshot; changing its graph/domain
requires a versioned reviewed protocol.

## Retained byte provenance and required decomposition

A read-only raw search for the exact 32 bytes
`888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb`
finds the following zero-based file offsets in the retained local artifacts:

| Artifact | SHA3-256 | Offsets |
| --- | --- | --- |
| #222 `parent-a.bcs` | `35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e` | 91645, 341476 |
| #222 `bundle.mrb` | `60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1` | 330566 |
| #276 `parent-a.bcs` | `15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c` | 91953, 343133 |
| #276 `bundle-a.mrb` | `5b38f9fbf9e0f9ef58d33b19f1d1d41f9dd1b76e60f611c2f99be1d79a3a1131` | 332071 |

An independent typed decode and instruction inspection reports that, in each
parent, the later hit is the instance field at offset +1 within the canonical
90-byte `0x1::tao_deposit::Consumed` value. The earlier hit lies in the installed
`0x1::genesis` module: #222 module offset +3366 and #276 +3489. Both release
bundles contain the same installed module at `packages[2]`
`RanvierFramework.code[64]`; their raw hits above occur in that module's
constant-pool table 6, constant #10, a `vector<u8>` containing the 32 bytes.
That constant is used once in private non-entry `initialize_aptos_coin`:
#222 `PC16 LdConst(10)` then `PC17 Call(0x1::tao_deposit::initialize)`;
#276 `PC20` then `PC21`. The retained materialized `genesis.move` lines 153 and
155 respectively match `combined.patch:333`. `tao_deposit.move:33–37` writes
`Consumed(instance, 0, 0, zero32)`; `consume` incorporates that state instance
into its SHA-256 deposit chain. These are a module constant and the state it
initializes, not compiler metadata or two independently authenticated
instances. They establish local retained-artifact provenance, not live/L1
binding. The private local forensic record is
`~/.local/share/ranvier/evidence/instance-binding-pr222-pr276-independent-forensics/audit.json`
(SHA-256 `d56c72634156303dd091079eb9ea40e630596abab36e5655a1924ef27f3f358f`);
its read-only stdlib verifier `verify.py` has SHA-256
`b5f033399f0d25055030c9f7c1ee8cd3f4bad87f5b6a69620527f27970927a50`.
It independently parses the BCS parent/bundle and module bytes, and checks both
A/B artifacts. The retained source anchor is
[`combined.patch:333`](https://github.com/junhoyeo/ranvier/blob/f58c78c9ce56256da375944eaf069b22e114ee53/move-profiles/taocoin-combined-experiment/combined.patch#L333)
and [`:391–463`](https://github.com/junhoyeo/ranvier/blob/f58c78c9ce56256da375944eaf069b22e114ee53/move-profiles/taocoin-combined-experiment/combined.patch#L391-L463).
The local report is evidence, not a release artifact or a substitute for
independent reproduction and review.

Reproduce against immutable copies and record full file SHA3, lengths, zero-based
offsets, search bytes, script version and output hash. Typed-decode each entire
parent, recompute its sparse root, enumerate every state key and value, and map
each hit to its exact key/value byte range. Decode each release bundle and actual
module bytes, sections and compiler metadata. Unknown or unparsed sections remain
unresolved; do not infer exhaustive semantics merely from raw search.

The **new** genesis must contain no deployment-specific instance in any
root-contributing state value or key, any deployed module bytecode or compiler
metadata, or any predeployment compiled spec, program or vkey input. Its bind
instance exists only as a checked runtime public value and resulting bound state.
A raw search alone is not sufficient to prove this: also inspect typed fields,
encoded/derived representations, build scripts, source-to-bytecode provenance,
all module metadata and spec/program generation inputs. Rebuild independently,
compare full genesis, bundle, program, vkey and spec bytes/hashes, and verify
that deliberately varying a later instance does not alter those predeployment
artifacts. The historical bytes above are evidence of incompatibility, not new
candidate pins or a proof of which component produced each match.

## Proposed construction

1. Build a **new instance-independent genesis**. Its unbound representation
   is an open review decision: either a typed explicit `Unbound` cursor or an
   authenticated absent cursor with exact creation semantics. A profile must
   choose exactly one; never accept both or use an all-zero instance/digest as
   an ambiguous sentinel. Mint authority and any v3 escrow resources have their
   independently audited genesis state; the logical pre-bind cursor count,
   cumulative amount and prefix digest are zero and match the paired inbox's
   exact prefix at index 0. If the cursor is absent, those are verified protocol
   baseline values, not fields read from a nonexistent resource. The prefix is
   (count 0, cumulative 0, digest 32 zero bytes). The accepted old boundary
   must equal the independently checked **zero L2 accounting baseline**: supply,
   consumed deposits, withdrawal/refund issuance, fees, escrow deposited/refunded
   and obligations are zero. Holder/reserve/earned and live-slot principal must
   also satisfy the separately specified zero-genesis conditions. If the actual
   new genesis is nonzero, it fails this design rather than silently adopting a
   different baseline. The genesis bytes, module code, state root,
   version, complete spec/policy preimages, guest program and vkey must not
   include a per-vault instance. Verify all genesis supply, live-storage
   principal, holder/escrow backing and mint-capability assumptions separately.
2. Deploy the vault with that root, version, execution-spec commitment and
   vkey. It derives the instance using its existing formula, after its address
   is known. The paired inbox uses this same instance. The verifier identity,
   vkey and genesis root must be instance-independent. Audit deployment mechanics:
   especially avoid a CREATE2 address/init-code/vkey dependence that recreates
   the cycle. This note does not choose a deployment address scheme.
3. Before **any** deposit, user transaction or forced input in the first
   accepted transition, the guest executes exactly one authorized system `bind`
   operation on authenticated genesis state. Its only instance input is the
   vault-derived instance already bound to the proof public values. It requires
   the selected unbound representation, the pinned genesis root/version, zero
   cursor and zero accepted old boundary, and the expected mint authority.
   It creates or changes the cursor to `Bound(instance)` exactly once; it emits a complete
   real VM output, including writes and status. Only the build-pinned guest/VM
   dispatch selected by verified execution may invoke it: an ordered envelope
   is data, not authority to invoke a privileged function. Whether authorization
   uses a dedicated initialization verification key/statement or a verified
   initialization mode in the normal program is an open decision; either must
   independently bind the same vault context and prohibit a normal proof from
   masquerading as initialization. Reject user attempts,
   alternate host entry points and visibility bypasses outside that runtime.
   If binding aborts, discards, retries, fails cleanup or yields unexpected
   writes/events, reject the entire proposed transition; publish no output, root,
   version, queue or inbox mutation. Run no later item after a failed bind. Only
   a successful bind output, applied first, may feed subsequent items. If any
   later validation or proof fails, all proposed effects roll back atomically.
4. The first proof commits to the complete ordered inputs, system operation,
   VM outputs, pre/post roots and versions, old/new boundaries, deployment
   instance and execution identity. The vault independently checks the proof's
   instance equals its immutable `instance`, plus its current predecessor,
   genesis pre-root/version, old boundary and other admission checks. It accepts
   the resulting state and boundary atomically, or accepts nothing. An envelope,
   witness, off-chain operator or caller does not choose the binding authority.
5. Every later transition authenticates the current accepted pre-root and
   requires `Bound(instance)` equal to the same proof/vault instance, even when
   no deposit is consumed. It continues the cursor from the authenticated state
   and checks the deposit prefix against the paired inbox. A bind on `Bound`
   aborts, including a request with the same instance. No public entry point,
   user package, alternate framework route or unreviewed host bypass may create,
   replace, delete or rebind the cursor. This is a source/bytecode/native
   reachability obligation, not a conclusion from a private Move visibility tag.

Ordinary custody/deposit intake and user/forced admission are **closed until
initialization is accepted**. This is a proposed contract change, not current
#272 behavior. Any native existential deposit required to create or keep the
vault account alive is deployment plumbing, tracked separately from L2 supply,
represented custody, inbox records and the zero L2 accounting baseline. It
must not be treated as a user deposit or minted representation. Closing intake
must not create a liveness trap: the initialization transaction itself must be
permitted without a user deposit or forced-queue entry.

The initial submission is proposed to be a **dedicated bind-only transition**:
no payment, user transaction, module publication, forced item, deposit, mint,
burn, withdrawal, refund or other unapproved write/event may accompany it.
Whether a distinct proof key or a verified init mode enforces this is an open
review decision. Subsequent ordinary batches begin only after the vault and
state have both advanced atomically. The binding operation mints no TaoCoin and
issues no withdrawal or refund.
Its state metadata, execution cost, system writes and potential storage principal
must be accounted for by the actual pinned VM policy. It must not silently
change the holder, escrow, supply, or deposit prefix. If system writes create
principal, specify its funding and authenticated accounting before qualification;
zero is not assumed merely because the operation is unmetered. Define actual
system gas/work charges, size/count limits, liveness under bounded mandatory
queues and all mint/burn/refund behavior. For this draft, the mandatory bind is
one fixed system item, charged against the same bounded batch proving-work and
byte limits as all other items, using a versioned, build-pinned nonzero bind
work schedule and actual canonical byte length. Its executor/prover cost is paid
from a separately specified deployment/operator system budget, not invented as a
user gas debit or credited fee/escrow. The schedule's numerical value and funding
mechanism are unresolved release gates; measure and commit them before approval,
not a license to use zero or an arbitrary constant. The operation must not mint or burn,
including through cleanup or a hidden framework/native side effect; verify this
against the complete final output and both full supply branches.

## First transition, empty batches and versions

There must be no path that postpones binding until the first deposit. An empty
first user/forced/deposit batch still executes and commits `bind`; otherwise an
accepted head can remain unbound. The operation is deterministic from the
accepted context and must occur before ordinary execution. If binding fails,
there is no accepted transition. An empty later batch follows normal v3
no-progress rules and cannot replay the initial bind.

The #272 draft currently requires `keptCount <= inputCount` and
`postVersion == preVersion + keptCount`, and rejects a transition with no root,
deposit or forced-queue progress. It also commits `daCommitment` to the exact
envelope and checks `t.instance`, old boundary and predecessor. Therefore the
system operation cannot be silently inserted without defining its counting and
encoding. **Proposed choice for review:** represent bind as one canonical,
mandatory, explicitly typed system item in the first transition's committed
ordered input; count it in both `inputCount` and `keptCount` only on successful
execution, and advance native version once. Define its exact BCS/DA encoding,
ordering relative to mandatory forced/deposit items, output encoding, limits,
gas/work charging and proof constraints in a new reviewed specification. The
item's canonical typed encoding must be injective and uniquely identify its
position, exact instance and operation; the guest must bind that item, complete
ordered output vector, roots, status, counts and DA bytes to the same public
statement. Reject omissions, duplicates, reordered items and noncanonical
encodings. It is not a user-signed item and cannot be submitted as an arbitrary
public system transaction. The current admission, envelope and guest do not implement this
choice; they must change together. If instead system operations are excluded
from those counts, a separately versioned explicit system count and revised
vault version rule are required. Neither approach may hide an extra version or
reinterpret an existing accepted transition. The reviewer candidate of height 1,
`inputCount=keptCount=1` and `postVersion=genesisVersion+1` is numerically
compatible with #272's inequalities/version rule, but that is not an implemented
bind codec, proof, dispatch or an approved counting decision. #272 currently has
no bind state/dispatch/initialized flag.

For the candidate zero-queue first transition, `forcedFrom=forcedTo=0` does
**not** imply a zero accumulator. In the pinned #272 `ForcedQueueV3` constructor,
`checkpoints[0].hash = keccak256(abi.encode("ranvier/forced-queue/v3",
block.chainid, address(queue)))`. The current submit path checks this exact hash
and calls `QUEUE.consume(0, 0, hash, submitter)`, which emits a consumption event.
An initialization path must preserve or explicitly version those semantics, not
substitute a zero hash or silently omit the call. Likewise preserve the exact
same-submission DA commitment, chain/vault/queue/instance/spec/predecessor and
root/boundary checks, anchor ordering and maximum age, EOA sender rule, verifier
codehash and proof verification. Bypassing phase-specific `admissionOpen` to
permit initialization must not bypass these unrelated admission checks.

Because binding changes the root, a bind-only first transition is genuine state
progress, subject to revised canonical input rules. Define a canonical nonempty
system-item envelope even when there are no user items; the present
`envelope.length != 0` rule alone does not answer it.

**Initialization liveness is an open design gate.** The present #272
`_submitV3` rejects when `escaped || _overdue()` and then validates the queue;
its intake helpers depend on `_admissionOpen`. If a revised uninitialized phase
also closes normal admission, the initialization proof needs an explicit,
strictly scoped path that is permitted in that phase without relying on normal
`admissionOpen` or an overdue forced item. It must not become a bypass for
ordinary submission, and must preserve verifier, DA, root, boundary and atomicity
checks. A dedicated entry/key versus a verified initialization mode in the same
program/submission path is an open decision; current code implements neither.
Initialization contains no user/deposit/forced/claim/escape action. The vault's
native existential deposit is separately funded and uncredited to L2.

Before initialization, intake is closed and current #272 escape requires an
overdue forced-queue item; therefore that rule provides **no pre-init escape**.
A different pre-init recovery or escape trigger is a future separately reviewed
design, not an available current path. Do not invent an accepted bound state or
claim that the native existential deposit can be recovered if initialization
stalls. Any ED recovery authority, conditions, timing and safety against
draining backed funds are explicitly open decisions requiring qualification.

## Replay and cross-instance separation

* A state rooted at `Bound(A)` cannot be rebound to A or B. A later guest must
  compare its authenticated cursor instance to the vault-bound public instance.
* Two vaults may share the same genesis root and vkey. Different input tuples
  `(chain ID, vault address, vkey, genesis root)` produce different instances
  only under the hash collision-resistance assumption. Each first proof must
  match its own on-chain immutable instance. Before binding, equal roots alone
  do not distinguish the vaults. Same chain ID, address and other tuple values
  on a fork reproduce the same instance; separation then needs an independently
  specified fork/finality domain and verified finality, not this hash alone.
* A proof tied to a stale predecessor/root/version fails after another first
  transition wins. Vault acceptance and inbox/queue mutations must be atomic;
  a failed proof or transaction leaves all of them unchanged. Same-ID retries
  are allowed only while still unbound and unaccepted, not after acceptance.
* The inbox deposit fold must use the exact vault instance and existing digest
  preimage. Authenticate the eligible contiguous records and old/new prefix;
  a locally computed digest or a host-selected record is not finality evidence.
* Pin chain ID, vault, verifier codehash, vkey, execution-spec/fee policy,
  genesis and all statement fields at acceptance. Do not rely only on a
  user-controlled envelope or on a self-described witness. No unbound, wrong
  vault, wrong chain or wrong spec transition may become an accepted head.

## Required review and tests

This construction is conditional on #276's unresolved VM/secondary-holder and
capability audits; it does not resolve them or authorize its private dispatch.
Before any implementation is treated as settlement-ready, independently review
its system ABI, visibility, resource layout, state-root and version convention,
DA/public-values codecs, vault admission and deployment identity. Audit module
publication/upgrades, privileged signers, native entrypoints and all indirect
paths to cursor mutation. Bind the build-owned spec and exact verification key
without embedding the runtime instance in the guest image.

Open decisions for joint review are: absent versus explicitly tagged unbound
representation; dedicated initialization key/entry versus verified init mode;
exact system-dispatch authority and version/count convention; nonzero work
schedule and operator funding; and ED recovery/liveness. No option is already
qualified. This consolidates the separate vault-side draft (SHA-256
`e358b950acc742acca8d7f8a3e3e5c249c57fbfc2688cc234374604c664471f8`);
conflicting alternatives remain decisions, not an approved second mechanism.

Required tests include: bind-only empty first user batch; reject deposits and
forced inputs staged before initialization under the closed-intake rule; if a
future version permits staging, separately test zero/one/many eligible deposits
and forced-input first-batch ordering under that version; bind failure and
rollback; second bind with same and different instance; cross-vault/chain/spec
proof substitution; competing first proofs and stale retries; exact native
output/root/version/count/DA bytes; no-progress replay; cursor gap/replay and
post-bind continuity; missing or changed mint authority; system storage-fee and
holder-write cases; all unbound baseline and exact inbox-prefix-0 mismatches;
missing/duplicated/reordered/ambiguous bind item and DA mutations; failure,
discard, cleanup and later-item rollback; private-dispatch impersonation;
same-tuple chain forks and finality policy; CREATE2/deployment graph cycles;
mandatory queue saturation, capacity/cost limits and pre-bind escape liveness;
verify intake stays closed before acceptance, native existential deposit remains
separate, and every failed init leaves vault, inbox, queue and L2 state unchanged.
Native/guest differential
and independently reproduced wire vectors are required before a proof claim.
