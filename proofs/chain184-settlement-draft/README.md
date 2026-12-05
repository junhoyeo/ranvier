# Chain-184 payment publication-v2 guest — source only

Unbuilt and untested; **not proof eligible**. No proof, sizing, accepted head,
verifier registration, deployment, or funding is established. The program is
restricted to the fixed two-transaction v7 payment window in sparse-v2. It does
not support withdrawal or deposits. The underlying sparse proof path relies on
the externally pinned parent-root/framework induction noted in the sparse README.

Contract-checked context (including vkey, accepted head/boundary/root and
publication records) is input, not a trust claim by the guest. The guest binds
it internally to the authenticated sparse root, Consumed resource and complete
supply, and recomputes the inbox publication ID; the contract must separately
check every context and publication field against its storage. The #182 fixed
payment execution spec is `97859ba1b9dae51c4f91dd8e63da729aae320256aeb4439b7a584b6d94f57962`
and fee policy is `ce8f2b6be45ebbbaebe4a78881c5f0650e4280df806102db640fe2843a797495`.

| Statement field | Derivation or required check |
|---|---|
| instance | fixed and checked against authenticated Consumed |
| vkey | input; contract compares with pinned program vkey |
| proof_system, execution_spec, fee_policy | fixed SP1 Groth16 v6.1.0 and #182 payment identities; contract pins them |
| predecessor, height, epoch, mode | input; contract checks accepted head and stored publication; guest checks publication matches |
| old deposit boundary | input; compare count/digest/cumulative with authenticated Consumed |
| old supply | input; compare with full authenticated Coin+FA supply |
| old cumulative issued, fee and escrow | input; contract checks accepted boundary |
| pre root/version | input; witness and fixed #182 envelope must match |
| ordered_inputs, input_count | SHA3 of canonical #182 envelope, fixed count 2; match publication |
| outputs, kept_count | SHA3 of actual canonical BCS outputs, count Keep statuses |
| Alpha effects | typed verified rows and canonical Alpha domain over execution context |
| outbox | empty only under pinned direct-pay semantics, per-output module/config/cursor write rejection, and the exact complete event allowlist (only FA deposit/withdraw, fee statement and fixture PaymentExecuted); unchanged supply/cursor alone do not rule out intra-transaction mint/burn or unrecorded obligations |
| new boundary | unchanged deposit/issued/escrow counters and full observed supply; add actual holding inflow to fee counter |
| TAO effects | canonical hash of instance, height/epoch, old/new boundaries and empty outbox |
| post root/version | sparse write application; pre-version plus kept count |
| publication ID | native inbox domain, chain ID, inbox address and publication fields, SHA256; contract checks stored publication |

Publication timestamp is the L1 block timestamp in seconds. Every signed
transaction must expire strictly after that timestamp, and each authenticated
capability used in payment must have `expires_at_secs >=` that timestamp,
matching the vault's inclusive expiry rule. `CurrentTimeMicroseconds` must be
no later than publication seconds multiplied by 1,000,000 (computed in u128
after rejecting timestamps outside u64). This imposes no maximum lag: the
vault's `executed_at` records the parent clock, not publication time. This
check addresses capability expiration, not all possible time-sensitive code;
any additional time-based authorization must be separately audited.
`AptosExecutor::execute` wraps only supplied signed inputs as UserTransaction,
with no block metadata transaction, and executes against the witness state.
The qualification rejects clock writes in every output. This source audit must
be verified on the pinned VM build. The Python reference accepts separately
exported `parent_clock_microseconds`, `expiration_timestamp_secs`, and
`capability_expirations`; it does not authenticate them.

Each output's exact event allowlist contains a TAO fee Withdraw and Deposit
both matched to the FeeStatement transfer, while full TAO supply is equal
before and after. The Alpha vault is Coin-backed: its debit is a state delta,
not an FA Withdraw event. The guest checks vault debit, provider credit and the
single Alpha deposit against the paid amount. The Alpha global supply is
untracked in the fixture. These net checks do not prove the absence of hidden
mint/burn; exclusion depends on the pinned code and no-module-write rule, which
still require a complete authority audit.

The #182 fee policy transfers storage principal into the holding account and
rejects refunds. The guest checks the derived transfer against holding balance
change and increments `fee_account_transferred` by that whole inflow; both
escrow counters remain unchanged. The principal and non-storage remainder are
diagnostics, not independent liabilities. A refundable-storage profile needs a
new policy ID that adds the remainder to fees and principal to escrow instead.
The 6e54267 withdrawal reference is a separate, two-singleton history and
needs a separately qualified withdrawal scope and event/obligation derivation.

## Input and independent codec

`encode.py context input.json` emits the exact BCS `Context` (with its nested
publication). `encode.py public input.json` independently builds expected bytes
from the same context/publication/envelope plus separately exported typed VM
observations: it does **not** execute or authenticate those observations.
`encode.py statement input.json` encodes an already assembled statement and
publication. All modes write binary to stdout. Fields are named by `Context`,
`Publication`, and `SparseObservation`; the public mode additionally uses
`outputs_bcs`, `pre_supply`, `post_supply`, `holding_before`, `holding_after`,
`holding_inflow_rao`, and the consumed fields, as in `from_observations`.
The inbox address is not the redemption vault address. Compare the independent
publication ID against inbox known answer
`42cb597ad9834b41dd784b1519addf50c554a066200cf505fd4d7261da09b017` and
compare full bytes to Solidity before use. These checks have not been run.

## Native statement witness capture (source only)

`chain184_settlement_capture` records the sparse openings needed by the full
publication-v2 statement path, including context and envelope reads, and checks
its output against independently prepared public bytes. It accepts a canonical
`RVAPAR01` parent (the `v7-parent.bcs` format emitted by the fresh-lineage
replay), an envelope, BCS context, seed openings, and the independent expected
statement. It writes a new witness only after replay succeeds and missing,
altered, wrong-root and extra-opening controls reject. It does not establish an
accepted predecessor, a proof, or parent finality. This branch now pins the locally replayed fresh-lineage v7 root
`d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0`
and the retained signed vector. Seed keys are reopened against the supplied
parent, rather than reusing proofs from a different root. This local pin is not
an accepted head; the changed guest and its independently authenticated inputs
still need full qualification.

Build and run only after the shared resource guard and target are coordinated:

```text
chain184_settlement_capture PARENT ENVELOPE CONTEXT SEED EXPECTED_PUBLIC NEW_WITNESS
```

The fresh-root native example compiled offline with Rust 1.90.0 and replayed
against the independent native Alpha reference, fresh parent, signed inputs and
outputs. It matched the expected public bytes and rejected wrong-root, altered,
missing and extra openings. The guarded run recorded 61 openings, exit 0 and
191,026 witness bytes (SHA-256
`95b2d1c0b644b3befc554c2535737c1ce8134b91cfbd25392bf5ed70d4de8068`).
Local evidence is under
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/fresh-payment-capture-test-1/`.
The test context has a synthetic zero vkey and predecessor. It was not
published and is never an accepted head or authorization. This native run
does not build or qualify the RV64 guest, prove execution, or authenticate L1
finality. The actual publication context and ELF-derived vkey must be supplied
and checked separately.

## SP1 resource metadata memo

The SP1 resource resolver may reuse parsed metadata for the same live,
immutable `Arc<CompiledModule>`. A bounded per-adapter table checks both a
successful `Weak` upgrade and exact `Arc` identity; collisions or dropped
owners fall back to Aptos's original content-keyed lookup. The module is
still loaded under the caller's existing metering policy, and the original
metadata-slice resolver remains for other callers. See `metadata-cache.md`
for the source-purity argument, overlay inventory, tests and measurement
limits.

On the pinned two-payment capture this measured 38,596,533 global clocks and
45,444,218 PGU, versus 38,799,993 and 45,655,685 before the change, with all
873 public bytes unchanged. This is local execution, not proof generation.

## Reusing checked payment signatures

The fixed sparse payment path checks each transaction at its existing early
validation point and retains a private Ranvier wrapper containing the checked
transaction. The executor accepts that wrapper internally instead of verifying
the same signed bytes again. The public executor entry point for unchecked
transactions still performs its normal verification. The wrapper can only be
created by checking the supplied transaction; an upstream checked token alone
is not accepted because some upstream signing helpers accept an independently
provided public key.

On the pinned sponsored-payment fixture each transaction's upstream verifier
checks sender/zero-payer, sender/actual-payer, then payer/actual-payer. Those
are three distinct `(key, signature, message)` tuples; the zero and actual
sender messages are different and upstream order remains unchanged. Previously
both early validation and the executor repeated them (six checks per payment,
12 for this two-transaction capture). Reusing the checked result leaves three
checks per payment, six for this capture. Tests cover both sender message
modes, invalid sender or payer signatures, a wrong signer, a tampered message,
second-transaction failure, and rejection of a forged upstream checked token.
Errors remain at the early `invalid signature` boundary.

The local SP1 6.10 execution report measured 38,799,993 global clocks and
45,655,685 PGU, versus 39,195,660 clocks and 46,152,859 PGU before this
change. All 873 public bytes matched. These are local executor measurements,
not proving benchmarks; the batch guest must separately adopt the checked
entry point and be remeasured.

## BCS witness decoding on SP1

The SP1 payment path decodes the hash-heavy proof and sidecar fields with a
witness-only BCS mirror: each fixed 32-byte hash is read as two little-endian
`u128` values and converted to the same `HashValue`. Keys, values, proof
variants, root depth and child ordering remain unchanged. The original
canonical reserialization, duplicate checks, sparse-proof verification and
sidecar authentication still run after decoding. Native non-SP1 execution
continues to decode the original types directly.

The local BCS copy is based on pinned commit
`d31fab9d81748e2594be5cd5cdf845786a30562d`. It changes `fill_slice`
**globally for SP1 RV64**,
including multibyte integers, to copy the available prefix at once. If input
ends early it consumes exactly the available bytes and returns the same EOF
error as the bytewise implementation. Native tests compare result, partial
destination and remaining input across source/destination lengths 0 through
128. The fixed-hash test performs 35,840 comparisons; its deterministic seed
pattern repeats after 256 seeds. Synthetic witness controls cover every single
truncation and an XOR-0x80 mutation at each byte, not all possible mutations.

The in-repo `bcs_witness_diff` example compares the actual mirror against
upstream decoding on supplied witnesses, checks every row's fields and
byte-identical reserialization, and checks selected truncated, mutated and
trailing inputs. A local run covered the pinned payment and four batch
witnesses. The SP1 `bcs-witness-parity` guest also compares both paths on a
witness and malformed controls, requiring an accepted, nonempty, canonical
baseline. It was run on all five fixtures. Finite comparisons do not prove
universal semantic equivalence.

On the pinned payment capture this candidate ran at 39,195,660 global clocks
versus 41,794,750 before the change, with the same 873 public bytes. This is
an executor measurement, not a proof or universal performance claim.

## SP1 Keccak absorb

On SP1 RV64, tiny-keccak's `Buffer::xorin` uses aligned 64-bit XORs only
when the source and destination have the same alignment. It scans the
prefix and tail bytewise and retains the original bytewise path when
alignments differ. Both slices are bounds-checked before the operation; the
word path only reads and writes fully contained aligned words. Non-SP1 targets
retain the original loop.

On the pinned capture this changed 42,836,602 to 41,794,750 global clocks
(2.43% fewer), with identical public bytes. This gain is workload-dependent:
an isolated mixed short-update parity workload increased from 37,833,929 to
41,306,988 clocks (9.18% more). The `tiny-keccak-parity` guest tests SHA3,
SHAKE and Keccak over streaming, empty-update, alignment and rate-boundary
cases; its SHA3/SHAKE results are compared to Python `hashlib`.

## Guest byte comparison

On the SP1 RV64 target, the payment guest links `src/memcmp.s` instead of the
byte-at-a-time compiler-builtins implementation. The replacement scans the
prefix until both pointers are aligned, compares complete aligned 8-byte words,
and scans the first differing word and remaining bytes in address order. It
returns the first unsigned-byte difference, and only loads words when at least
eight bytes remain. Differently aligned pointers use an eight-byte unrolled
byte-comparison loop, followed by a byte tail. The length counter and loop
bounds are unsigned; callers must provide valid ranges, as for `memcmp`
generally. Other targets do not link this override.

The SP1 `memcmp-parity` guest executes 756,045 comparisons, covering pointer
alignments, empty and dangling zero-length inputs, matching and unequal data,
first mismatch positions in both argument orders, overlapping/identical
ranges, mixed mismatches, and lengths around 4 KiB and 8 KiB. Its exact-end
cases do not constitute an inaccessible guard-page test; the no-overread
argument also relies on inspection of the assembly. The pinned payment capture
produced identical 873 public bytes at 42,836,602 global clocks. The first
aligned-word version used 44,428,338; the earlier compiler-builtins version
used 47,664,843. These are executor measurements, not proofs or universal
performance claims.

## Ed25519 strict verification on SP1

For this guest, the locally patched `ed25519-dalek` 1.0.1 routes
`verify_strict` to `ranvier-ed25519-core` on the SP1 target. The helper uses
`curve25519-dalek` 4.1.3 SP1 patch commit
`9fad7289094280e236796f1743a008dc081a09ba` for point operations. Native code keeps the original dalek 1 implementation. Aptos
still performs its normal signature and public-key parsing and S-malleability
check before calling strict verification.

The helper checks canonical S, decompresses A and R, rejects small-order A
and R, hashes their original encoded bytes, and compares the cofactorless
verification equation as curve points. It does not add canonical A or R
rejection: the pinned dalek 1 strict path does not impose that rule. The local
`ed25519-parity` harness compares actual Aptos wrapper results with both the
native helper and an SP1 guest using the production Aptos wrappers over 1,689
cases, including speccheck, Wycheproof, deterministic generated/mutated
cases, and named encoding boundaries. The SP1 public result streams matched
the native results byte-for-byte. Separate diagnostics compare point
decompression and raw challenge hashes, plus MultiEd25519 and signature-trait
batch verification. This finite test is not a
proof of equivalence. An earlier wrapper test guest produced a five-shard
core proof that was locally verified (verification key
`0x0023bfe71af348dd1882173963c38844313c3504196ba909064514d80dd19ddf`,
proof SHA-256
`7f2bfb15de6f9006220682198ae1c36d74b386027fd710ff6f1c6294f22be5ae`).
The full payment guest was not proved.

On the pinned payment capture the changed guest produced 873 identical public
bytes (SHA-256
`ead41f43550dfb40a795f8f382f69b1359db5041152329633a66e42b41f7558a`)
at 47,664,843 global clocks, compared with 55,338,863 before the change. This
measurement uses the local SP1 6.10 executor and is not a proving benchmark.

## Allocator: SP1 bump allocator

The guest enables the `bump` feature of `sp1-zkvm`, replacing the default
embedded TLSF allocator with SP1's bump allocator (`sys_alloc_aligned`).
The bump allocator never frees, so its memory use is the cumulative
allocation total; on the pinned payment capture the final heap position is
`0x798225c9` against a heap base of `_end = 0x78e4be58`, i.e. **10.44 MB
cumulative allocated** for the whole two-payment window, against the
2^48-byte zkVM memory budget of the bump allocator (and far below the
~131 GB region the TLSF mode would reserve). Byte-identical public output
confirms the allocator swap is behavior-neutral; guest programs that
allocate proportionally to batch size should re-measure before relying on
the bump budget.

## Skipping bytecode re-verification of authenticated modules

The guest warms the Move VM's verified-module cache with SHA-3 digests of all
module-byte rows authenticated by the sparse parent witness. Authentication
proves which bytes the parent state contains; **it does not prove that those
bytes passed the Move verifier**. This optimization therefore assumes that
every authenticated parent-state module was verified under the relevant
verifier configuration. That assumption is justified only when an audited,
pinned genesis establishes it and every subsequent accepted transition is
proven to preserve it. The local capture and a caller-supplied parent root do
not establish that history by themselves.

This fixed payment profile pins its feature and gas inputs, runs in a fresh
zkVM execution, and rejects module and configuration writes in every output.
Those restrictions avoid the cross-configuration and accepted publication
cases for this profile; they do not establish the provenance of the initial
module bytes. No independent genesis verification is claimed here.

The current warm-up is **not a general verify-once implementation**. Generic
use requires all of the following, which are not yet implemented by this
payment guest:

* Bind the warmed entries to the complete effective verifier configuration
  and verifier implementation identity; a mismatch or cache flush must not
  reuse stale pins and must fall back to verification.
* Always run full local verification and the normal dependency/linking and
  upgrade checks for modules staged or published inside the proven range,
  including byte-identical republishes.
* Reject privileged/direct/system module writes unless they are independently
  verified by the proven transition. Do not infer verification from a state
  root or the transaction type alone.
* Pin the audited genesis root and verifier identity as an explicit deployment
  trust anchor, and require predecessor-linked proven transitions that
  preserve the invariant. Configuration migration needs a separately proven
  re-verification or another explicitly sound migration rule.

Until those conditions are implemented and qualified, this optimization must
not be reused for arbitrary parent states, changing configurations, or module
publication. Any changed guest still requires a new program key and full
qualification.

## Later build, run, and sizing (not executed)

Obtain explicit resource authorization and review the supervisors first. Use
an exclusively owned target and scratch directory; enforce the 13 GiB floor
for the *whole build process group*. Use the toolchain/environment and reviewed
build supervisor specified in `../chain184-sparse-qualification/README.md`.
The commands below show exact guest arguments, but no supervisor or fixture has
been validated for this variant. The three input records are raw witness BCS,
canonical envelope bytes, and Context BCS; expected output is never guest input.

```sh
ROOT=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/settlement-guest
G="$ROOT/proofs/chain184-settlement-draft"
# Set approved RUSTC, RUSTFLAGS, CC/AR, CARGO_TARGET_DIR and offline flags as in sparse README.
cd "$G"
cargo build --release --offline --locked --target riscv64im-succinct-zkvm-elf
python3 "$G/encode.py" context "$INPUT_JSON" > "$CONTEXT_BCS"
python3 "$G/encode.py" public "$INPUT_JSON" > "$EXPECTED_PUBLIC"
ELF="$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-chain184-settlement-draft"
python3 "$G/guarded_interpreter.py" positive "$RUNNER" "$ELF" "$ELF_SHA" "$WITNESS" "$WITNESS_SHA" "$ENVELOPE" "$ENVELOPE_SHA" "$CONTEXT_BCS" "$EXPECTED_PUBLIC" - "$NEW_POSITIVE_DIR"
python3 "$G/guarded_sizing.py" "$PROBE" "$ELF" "$ELF_SHA" "$WITNESS" "$WITNESS_SHA" "$ENVELOPE" "$ENVELOPE_SHA" "$CONTEXT_BCS" "$PASSING_CLOCKS" 67108864 "$NEW_SIZING_DIR"
```

The copied supervisors are modified for three records and unreviewed/unrun;
validate their process-tree, hash, clock, resource and rejection handling before
use. Pin ELF, witness, envelope, context and independent expected bytes. Run
negative controls for publication fields, predecessor, old cursor/supply,
root/version, envelope/order, signature, module/config/cursor writes and
witness mutations. Never infer qualification from a size or an unreviewed
positive run. Input `read_vec` allocates before the guest length check.

## Reconstructing the guest dependency overlays

From a clean clone, supply an Aptos git checkout at commit
`e33e3c1b9e8c4780b488df66fed58ee990de8b16` and a Cargo registry cache
containing the four archive files listed in
`../signed-transition-check/guest-graph/README.md`. The Ranvier clone must
contain adapter commit `334fcf49f0b3ff0da02819908cfed9bdc5eab214`; use a
full clone or fetch that commit before preparing. The preparer archives
pinned Git trees, verifies registry and tree digests, and applies the
chain184-specific layers. It refuses to overwrite an existing output.
The generated `.chain184-guest/` directory is not checked in.

```sh
# Set CARGO_TARGET_DIR to an existing directory outside the temporary stage.
# With a populated Cargo cache, the pinned SP1 6.10 RV64 rustc and cross tools:
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \
  proofs/chain184-settlement-draft/build_guest.sh \
  "$APTOS_CHECKOUT" "$CARGO_REGISTRY_CACHE" "$SP1_RUSTC"
```

The build script requires committed tracked files. It archives `HEAD`, stages
and verifies the overlays under `/tmp/ranvier-chain184-guest-build`, and removes
that temporary directory on exit. It refuses to overwrite an existing stage.
The ELF remains at `$CARGO_TARGET_DIR/riscv64im-succinct-zkvm-elf/release/ranvier-chain184-settlement-draft`.
Builds at the same canonical path on this Mac matched with a warm shared Cargo
target; cold-build and cross-machine identity have not been established.
SP1 also offers `cargo prove build --docker` for container-based reproducible
builds, but the installed CLI defaults to an SP1 v5.2.2 image; no SP1 6.10
image was locally available or tested for this guest. Do not substitute it
without pinning and qualifying the matching image and guest environment.

See `overlays/README.md`, `reproducible-overlays/README.md`, and
`repro-move-vm-metrics/README.md` for the chain184 layer provenance and
digests. Preparation and compilation are not proof qualification. The
payment capture, expected public bytes, cycle measurement and negative
controls must still be checked separately.
