# Withdrawal prototype v2 — pre-burn delivery qualification

Derivative of `../tao-withdraw-prototype` (v1). v1 stays byte-for-byte
unchanged: it is the module embedded in the combined-experiment patch and the
recorded five-test unit run, so every historical fixture, framework digest
(`1f6d96ba...`), bundle, genesis root and the pinned v9→v10 replay stay
reproducible. v2 is a new version, not a relabel: any future qualified genesis
that adopts it must be built as a separate framework/genesis overlay with its
own bundle and root, exactly as the zero-genesis handoff requires for any
derivative.

Like v1, this source is **not installed or endowed in any candidate genesis**.
It is a prototype for a new zero-supply profile. Its test-only minting cannot
establish L1 backing or spend rights. No redeemable balance, accepted proof, or
withdrawal is asserted here.

## What v2 adds

v1's `withdraw` only length-checks the beneficiary (32 bytes). The frozen L1
leaf admission rejects more than that: `ranvier-core`
`tao_statement::Obligation::bytes` returns `None`, `contracts/tao-proof`
`TaoProofStatement.encodeLeaf` reverts `InvalidLeaf()`, and `contracts/tao-local`
`TaoInclusion.verify` returns false for a leaf with a zero amount or the
all-zero AccountId32 beneficiary ("missing beneficiary"). The deposit intake
fixtures reject the zero beneficiary at deposit time for the same reason.

So under v1 a user could sign a withdrawal with the all-zero AccountId32
beneficiary: the VM would burn the coins and emit the event, and the derived
obligation leaf would be permanently inadmissible — a burn that can never be
delivered. v2 closes that mismatch inside the entry, before any state change:

- `amount > 0` (unchanged, E_AMOUNT)
- `vector::length(&beneficiary) == 32` (unchanged, E_BENEFICIARY)
- **new:** the 32 bytes must not all be zero (E_BENEFICIARY), checked before
  the `Requests` resource is created, before the nonce is consumed, and before
  `coin::withdraw`/`coin::burn`.

The guard mirrors the L1 "missing beneficiary" sentinel only. It deliberately
does **not** prohibit any other native account: any nonzero AccountId32 is
accepted, including one whose first 31 bytes are zero (the valid control uses
exactly that), so no valid user is unnecessarily excluded.

The ordering is pinned by `rejects_missing_beneficiary_before_burn`: the
requested amount exceeds the funded balance, so a module whose burn preceded
the beneficiary guard would abort with the coin/fungible-asset
insufficient-balance code instead of `E_BENEFICIARY`.

## Reported, not prohibited: the vault/source destination

The abstract claim engine (`contracts/tao-local/test/AbstractTaoClaims.sol`)
pays from the mapped native AccountId32 of the claims contract itself and
reverts `InvalidClaim()` when `source == beneficiary`. A withdrawal whose
beneficiary is that mapped vault account therefore burns on the L2 side but
can never be claimed on the L1 side — an issued, undeliverable liability that
fails closed (the leaf stays unspent; the vault balance keeps backing it).

That bound is **instance-specific**: the vault's native account depends on the
deployed claims contract's address and its native mapping, which the Move
module cannot know at compile time. Guessing or hardcoding a value here would
unnecessarily prohibit valid users, so v2 does not attempt it. A funded
instance must instead fix this by instance policy at admission or claim time;
the abstract engine already fails closed on it. This residual liability class
is reported in the qualification handoff, not silently ignored.

## Isolated Move unit tests

The fixture mints test-only balances with no L1 spend rights. Prepare it from
the pinned Aptos Git commit into a new path, then run the upstream test runner
with the pinned native toolchain and an existing warm Cargo target:

```sh
python3 tools/prepare_tao_withdraw_tests.py --upstream /path/to/aptos-core \
  --out /path/to/new-private-fixture \
  --module move-profiles/tao-withdraw-prototype-v2/sources/tao_withdraw.move
cd crates/ranvier-aptos-executor
CARGO_TARGET_DIR=/path/to/warm-target cargo +1.90.0 run --locked --offline \
  --example tao_withdraw_compile -- /path/to/new-private-fixture/tao-withdraw-package
```

The v2 suite is the v1 five tests (zero amount, malformed beneficiary, nonce
gap, replay, paired supply burn with a valid near-sentinel beneficiary) plus:

- `missing_beneficiary_guard_unit` — guard semantics: true only for the exact
  all-zero 32-byte value; false for a nonzero AccountId32 and for wrong
  lengths.
- `rejects_missing_beneficiary` — entry rejection of the sentinel at a
  fundable amount.
- `rejects_missing_beneficiary_before_burn` — the same rejection with the
  amount exceeding the funded balance, pinning guard-before-burn ordering.

These Move unit tests execute without signed transactions or gas charges.
They do not establish sponsored transaction behavior, gas exclusion, proof
binding, or L1 backing. The generated test sources are isolated from the
historical profile and are never deployed.

The key-free signed transaction replay is documented in
`fixtures/tao-withdraw-linear/README.md`; it pins v1 bytecode and is unaffected
by this derivative. It uses a captured private local post-payment snapshot and
is not a guest proof or a payout authorization.
