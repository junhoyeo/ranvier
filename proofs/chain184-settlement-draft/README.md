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
transaction must expire strictly after that timestamp. The authenticated parent
`CurrentTimeMicroseconds` must equal the timestamp multiplied by 1,000,000;
the multiplication is performed in u128 after rejecting timestamps outside u64.
This provisional zero-microsecond lag is intentionally strict and may reject the
fixture. A reviewed time policy may define a different bound in a new program.
The pinned payment vault's `execute_payment` checks capability expiry using
`timestamp::now_seconds()` and records its execution time; an unbounded lag is
therefore unsafe. `AptosExecutor::execute` wraps only supplied signed inputs
as UserTransaction, with no block metadata transaction, and executes against
the witness state. The qualification now rejects clock writes in every output,
so all transactions observe the authenticated parent clock. This source audit
must be verified on the pinned VM build. The sparse witness must open the clock. The Python reference accepts separately
exported `parent_clock_microseconds` and `expiration_timestamp_secs` fields;
it does not authenticate them. The source vectors cover equality, expiration,
and a parent clock one microsecond after publication.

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
