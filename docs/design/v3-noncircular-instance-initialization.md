<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Draft: noncircular v3 instance initialization

**Design for review only.** No contract, Move module, guest, codec or protocol
change is implemented here. No proof, deployed instance or funded security claim
is made. This proposal requires an independently reviewed genesis, execution
profile and authority model. In particular, the retained #222 parent and the
#276 secondary-holder parent are local diagnostics, not candidates for direct
reuse as the instance-independent genesis described below.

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
contract deployment cannot simply be substituted into existing Move state.

## Proposed construction

1. Build a **new instance-independent genesis** with a typed, explicit
   `Unbound` cursor state. Do not use an all-zero instance or digest as an
   unbound sentinel. Mint authority and any v3 escrow resources have their
   independently audited genesis state; cursor count, cumulative amount and
   prefix digest are zero. The genesis bytes, module code, state root, version,
   verifier program and vkey must not include a per-vault instance. Verify all
   genesis supply, live-storage principal and escrow assumptions separately.
2. Deploy the vault with that root, version, execution-spec commitment and
   vkey. It derives the instance using its existing formula, after its address
   is known. The paired inbox uses this same instance. The verifier identity,
   vkey and genesis root must be instance-independent. Audit deployment mechanics:
   especially avoid a CREATE2 address/init-code/vkey dependence that recreates
   the cycle. This note does not choose a deployment address scheme.
3. Before **any** deposit, user transaction or forced input in the first
   accepted transition, the guest executes a fixed, private system `bind`
   operation on authenticated genesis state. Its only instance input is the
   vault-derived instance already bound to the proof public values. It requires
   `Unbound`, the pinned genesis root/version, zero cursor and zero accepted old
   boundary under the chosen genesis policy, and the expected mint authority.
   It changes the cursor to `Bound(instance)` exactly once; it emits a complete
   real VM output, including writes and status. Any failed bind aborts the entire
   proposed transition; it cannot publish a partially bound head.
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

The binding operation mints no TaoCoin and issues no withdrawal or refund.
Its state metadata, execution cost, system writes and potential storage principal
must be accounted for by the actual pinned VM policy. It must not silently
change the holder, escrow, supply, or deposit prefix. If system writes create
principal, specify its funding and authenticated accounting before qualification;
zero is not assumed merely because the operation is unmetered.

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
gas/work charging and proof constraints in a new reviewed specification. It is
not a user-signed item and cannot be submitted as an arbitrary public system
transaction. The current admission, envelope and guest do not implement this
choice; they must change together. If instead system operations are excluded
from those counts, a separately versioned explicit system count and revised
vault version rule are required. Neither approach may hide an extra version or
reinterpret an existing accepted transition.

Because binding changes the root, a bind-only first transition is genuine state
progress, subject to the revised canonical input rules. A forced queue entry or
deposit must not be skipped simply to allow an empty batch: all existing
maturity, ordering and deadline constraints remain in force. Define explicitly
whether a permitted canonical empty *user* envelope still has the mandatory
system item; the present `envelope.length != 0` rule alone does not answer it.
If escape/freeze occurs before any first accepted proof, resolve exits against
the instance-independent genesis and refund unconsumed inbox deposits under the
existing vault/inbox rules; do not invent an accepted bound state.

## Replay and cross-instance separation

* A state rooted at `Bound(A)` cannot be rebound to A or B. A later guest must
  compare its authenticated cursor instance to the vault-bound public instance.
* Two vaults may share the same genesis root and vkey. They derive distinct
  instances from their own address/chain context; each first proof must match its
  own on-chain immutable instance. A witness or proof for A cannot initialize B.
  Before binding, equal roots alone do not distinguish the vaults.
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

Required tests include: bind-only empty first user batch; bind plus zero/one/many
eligible deposits; forced inputs and first-batch ordering; bind failure and
rollback; second bind with same and different instance; cross-vault/chain/spec
proof substitution; competing first proofs and stale retries; exact native
output/root/version/count/DA bytes; no-progress replay; cursor gap/replay and
post-bind continuity; missing or changed mint authority; system storage-fee and
holder-write cases; and escape before initialization. Native/guest differential
and independently reproduced wire vectors are required before a proof claim.
