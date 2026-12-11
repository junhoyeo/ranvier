# v3 guest PV fixtures (Forge harness input)

Consumed by `test/GuestPvFixtureV3.t.sol`. The harness admits one v3
transition through `NativeAtomicVaultV3` with a mock verifier, mock resolver
and mock precompile equivalents. It checks the spec commitment, ALPHA_EMPTY,
boundary continuity from the stored previous head, the forced-queue
`acc_to == storedAcc[to]` checkpoint binding, the deposit prefix against the
paired inbox, and that the DA keccak matches the submitted envelope.

## Provenance: this fixture is synthetic, and the label is not provenance

**The committed fixture is SYNTHETIC.** `public_values.bin` was produced by
the #270 Rust public-values codec (`cargo run -p ranvier-core --example
v3_fixture -- fixture.input <outdir>`), not by a real guest run; the example
parses `fixture.input` and calls the codec. It runs no guest and derives no
guest-owned fields. The mock verifier binds byte equality of the admitted
public values only — this directory is codec/admission compatibility
evidence, never proof validity, guest execution, or runtime evidence.

The manifest `status` string is a label, not provenance. The harness requires
`status == "synthetic"` and rejects anything else; a `real-guest` label on
unchanged bytes does not make an artifact real. An independently sourced
real-execution artifact requires its own fixture directory, its own test, and
out-of-band provenance/verification with the guest lead. The pre-bound
diagnostic instance (#222 `888aae…`) is committed by the diagnostic genesis
itself (owner-confirmed fixed-point): the vault's
`keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), chainId, vault,
vkey, genesisRoot))` takes the genesis root as input while the genesis
commits the instance, so no deployment tuple can satisfy both sides.
Corroborating raw-byte observation (not yet a typed decode): the instance's
32 bytes appear inside the #276 genesis payload's published `tao_deposit`
module data (`parent-b.bcs` offset 91953, behind a BCS 32-byte length prefix,
and again near the `tao_deposit.Consumed` struct name at offset 343133).
Regenerating the fixture or the genesis cannot resolve the cycle. The
noncircular one-time bind (#290) is now implemented in `AggregateAdmissionV3`,
but this harness still targets the retained direct-child `NativeAtomicVaultV3`
and remains synthetic codec/admission-compatibility evidence only.

## What the harness enforces

Every field claimed as `deployment_derived` is asserted against the live
deployment (vault, queue, inbox, instance, vkey, genesis root, full-spec
SHA3, exit-policy hash, checkpoint0, queue deadline, submitter, enqueuer,
predecessor, anchor) plus the live forced-queue accumulator and inbox deposit
prefix. `boundary.old` is asserted field-by-field against the stored
accepted boundary; `boundary.new` digest/cumulative against the live inbox
prefix, the remaining counters through admission arithmetic. Manifest numbers
are range-checked before casting; the seed list must have exactly the listed
entries with index, mock-mapped refund, block and prefix digest matching what
the deployment reproduces. Guest-owned fields (roots, versions, counts,
outputs digest, alpha effects, gas/proving totals, outbox, forced range) are
guest outputs: they are not asserted against live state, they are bound by
the strict verifier's byte equality between the admitted public values and
`public_values.bin`. Twenty-one focused tests corrupt the manifest's required
identity and label fields (format, status, every deployment-derived identity,
alpha tag, pre root/version, DA commitment, boundary deposit digests and the
numeric width guards) in memory and require the exact rejection reason. Every
other field is enforced through the setUp checks, the consuming-path requires
and the strict verifier's byte equality with `public_values.bin`.

## Files

- `fixture.input` — generator input (source of truth for regeneration).
- `public_values.bin` — 906-byte canonical v3 transition (#270 codec layout,
  `ranvier/v3/transition/v1` + NUL domain).
- `envelope.bcs` — raw DA envelope bytes passed to `submitV3`.
- `manifest.json` — machine-readable description, schema below.

## Fixture schema (`ranvier/v3-guest-pv-fixture/v1`)

| Key | Meaning | Harness behavior |
| --- | --- | --- |
| `format` | schema tag, must be `ranvier/v3-guest-pv-fixture/v1` | required, asserted |
| `status` | `synthetic` (this fixture) or `real-guest` (future artifact, separate test) | required `synthetic` here; label, not provenance |
| `public_values.len` / `.sha256` | PV file length (must be 906) and SHA-256 | asserted against the file |
| `envelope.len` / `.sha256` | envelope file length and SHA-256 | asserted against the file |
| `chain_id` | L1 chain the fixture was produced for (the L2 ChainId 184 domain lives in the guest's embedded spec/witness checks, not here) | asserted `== block.chainid` |
| `deployment_derived.vault` / `.queue` / `.inbox` | deployment addresses | asserted against the live deployment |
| `deployment_derived.instance` | `keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), chainId, vault, vkey, genesisRoot))` | asserted against `vault.instance()`; a genesis-pre-bound instance cannot match by construction (decision item, see above) |
| `deployment_derived.vkey` / `.genesis_root` / `.full_spec_sha3_256` / `.exit_policy_39B` | constructor-pinned identity fields | asserted against the vault immutables (policy asserted as `keccak256(bytes) == vault.exitPolicyHash()`) |
| `deployment_derived.spec_commitment` | `keccak256("ranvier/v3-spec-commitment/v1" || fullSpecSha3 || keccak256(policy39))` | recomputed and asserted |
| `deployment_derived.predecessor` | stored previous head the fixture continues from | asserted `== vault.acceptedHead()` |
| `deployment_derived.anchor_block` | anchor used at submission (single source; no guest-owned duplicate) | passed to the transition |
| `deployment_derived.queue_checkpoint0` / `.forced_acc_to` | queue accumulator bindings | asserted `== QUEUE.checkpoints(0/forcedTo).hash` |
| `deployment_derived.enqueue_block` / `.queue_deadline` | enqueue block and `+ DEADLINE_BLOCKS` | asserted against the live queue |
| `deployment_derived.submitter` / `.enqueuer` | harness pranked identities | asserted against the constants |
| `guest_owned.*` | guest-produced public-value fields: height, epoch, mode, pre/post roots and versions, input/kept counts, `outputs_sha3_256`, `alpha_effects`, `forced_from/to`, outbox, gas/proving totals, head digest | bound via strict PV byte equality; `alpha_effects` additionally asserted `== keccak256("ranvier/v3/alpha-effects/none/v1")`; `pre_root`/`pre_version` additionally asserted against the vault genesis; `head_sha256` additionally asserted against the file digest and the stored accepted head; widths range-checked |
| `boundary.old` / `.new` | full nine-field TaoBoundary summaries (all counters explicit, nothing implicitly zero) | old asserted against the stored boundary; new digest/cumulative against the live inbox prefix; rest via admission arithmetic |
| `deposit_seeds[]` | inbox state the fixture assumes: `index`, `sender`, `receiver`, refund `(1<<200)|sender`, `rao`, `block`, folded `digest` | count enforced; per-seed index/refund/block/digest asserted; digests are instance-derived so a foreign deployment fails here |
| `da_commitment` | `keccak256("ranvier/da-envelope/v1" || 0x00 || u64be(len) || envelope)` | recomputed from the envelope file and asserted |

## Regeneration check

`cargo run -p ranvier-core --example v3_fixture -- fixture.input <tmpdir>`
must reproduce `public_values.bin` and `envelope.bcs` byte-for-byte; CI runs
this comparison so an input edit that silently changes the artifacts cannot
pass unnoticed.
