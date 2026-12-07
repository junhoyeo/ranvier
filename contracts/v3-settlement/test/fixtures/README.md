# v3 guest PV fixtures (Forge harness input)

Consumed by `test/GuestPvFixtureV3.t.sol`. The harness admits one v3
transition through `NativeAtomicVaultV3` with a mock verifier, mock resolver
and mock precompile equivalents. It checks the spec commitment, ALPHA_EMPTY,
boundary continuity from the stored previous head, the forced-queue
`acc_to == storedAcc[to]`, the deposit prefix against the paired inbox, and
that the DA keccak matches the submitted envelope.

**The committed fixture is SYNTHETIC.** `public_values.bin` was produced by
the #270 Rust public-values codec (`cargo run -p ranvier-core --example
v3_fixture -- fixture.input <outdir>`), not by a real guest run. The mock
verifier binds byte equality of the admitted public values only; nothing in
this directory establishes proof validity, guest execution, or runtime
behavior. A real artifact is not guaranteed to pass unchanged: the harness
asserts every deployment-derived field against its live deployment and fails
loudly at the mismatched field.

## Files

- `fixture.input` — generator input (source of truth for regeneration).
- `public_values.bin` — 906-byte canonical v3 transition (#270 codec layout,
  `ranvier/v3/transition/v1` + NUL domain).
- `envelope.bcs` — raw DA envelope bytes passed to `submitV3`.
- `manifest.json` — machine-readable description, schema below.

## Fixture schema (`ranvier/v3-guest-pv-fixture/v1`)

| Key | Meaning | Harness behavior |
| --- | --- | --- |
| `format` | schema tag | must be `ranvier/v3-guest-pv-fixture/v1` |
| `status` | `synthetic` or `real-guest` | must be one of the two |
| `public_values.len` / `.sha256` | PV file length (must be 906) and SHA-256 | asserted against the file |
| `envelope.len` / `.sha256` | envelope file length and SHA-256 | asserted against the file |
| `chain_id` | chain the fixture was produced for | asserted `== block.chainid` |
| `deployment_derived.vault` / `.queue` / `.inbox` | deployment addresses | asserted against the live deployment |
| `deployment_derived.instance` | `keccak256(abi.encode(keccak256("ranvier/v3-instance/v1"), chainId, vault, vkey, genesisRoot))` | asserted against `vault.instance()` |
| `deployment_derived.full_spec_sha3_256` / `.exit_policy_39B` / `.spec_commitment` | pinned spec identity: `keccak256("ranvier/v3-spec-commitment/v1" || fullSpecSha3 || keccak256(policy39))` | recomputed and asserted against `vault.executionSpecHash()` |
| `deployment_derived.predecessor` | stored previous head the guest continued from | asserted `== vault.acceptedHead()` at admission time |
| `deployment_derived.forced_acc_to` / `.queue_checkpoint0` | queue accumulator binding | asserted `== QUEUE.checkpoints(forcedTo).hash` |
| `deployment_derived.anchor_block` | anchor used at submission | passed to the transition |
| `guest_owned.*` | guest-produced public-value fields (height, epoch, mode, roots, versions, counts, `outputs_sha3_256`, `alpha_effects`, `forced_from/to`, outbox, gas/proving totals) | passed to the transition; `alpha_effects` asserted `== keccak256("ranvier/v3/alpha-effects/none/v1")` |
| `boundary.old` / `.new` | TaoBoundary summaries | old asserted `== vault.acceptedBoundary()`; new asserted against the live `INBOX.prefix(new.depositsCount)` |
| `deposit_seeds[]` | inbox state the fixture assumes: `sender`, `receiver`, `rao`, per deposit (digests are instance-derived) | the harness appends exactly these before submission |
| `da_commitment` | `keccak256("ranvier/da-envelope/v1" || 0x00 || u64be(len) || envelope)` | recomputed from the envelope file and asserted |

A real guest fixture for a different deployment carries its own
deployment-derived values; the harness will reject it at the first mismatched
field rather than silently passing, by design.
