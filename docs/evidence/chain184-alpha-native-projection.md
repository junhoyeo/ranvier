# Chain184 Alpha native projection (local qualification)

**In short.** This note asks whether the chain-184 two-transaction payment window (one success, one kept abort 204) re-executes natively to exactly the recorded outputs, and what fee and Alpha effects it has. It does: outputs and post-state match the independent recordings, the payer lost 146,100 and then 700 rao, the holding account received the same amounts, and the Alpha vault and grant went from 100 to 83. The parent root, genesis context and pins are supplied by the caller, so this is a local replay and not a proof of lineage or an accepted head. *Last checked against commit `63def1e` (2026-12-06).*

This is a separate, unbacked local chain-184 fixture, not chain83 relabeled, a
funded profile, an accepted head, or a proof. Feature 36 is disabled in its
actual on-chain features config. The adapter reuses the restricted Alpha
executor but requires chain ID 184, feature 36 disabled, exact independently
measured features and gas bytes, framework and application module digests, and
holding address. It checks explicit caller-supplied parent/root and genesis
context. A matching claimed genesis root does **not** prove that a parent
descends from that genesis; acceptance and lineage must come independently.
No previous cumulative accounting, proof key or L1 context is fabricated.

Measured qualification inputs (SHA-256):

| File | SHA-256 |
| --- | --- |
| parent.bcs | `bdad7e79af2941fb29ef696e525ccfb88101624c87655f3a0e7869800891fa89` |
| transactions.bcs | `0a205f72cc49f074d794dab17adf5b893eac8aeca43da189f4ec1b0aa9f7fd33` |
| outputs.bcs | `df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9` |
| poststate.bcs | `fc5a0dfde9d7eff2e3fcf5de697a302bb1066501c0fc7f0ffbc5075ccafbad19` |

Parent v7 root `9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917`,
post v9 root `a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1`.
The signed **vector** SHA3 is
`6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872`;
complete VM outputs SHA3 is
`573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35`.
The vector digest is not #123 ordered-inputs envelope or a statement.

Genesis root `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26`,
framework digest `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf`,
features bytes SHA3 `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316`,
gas bytes SHA3 `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc`,
fixture module SHA3 `5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f`,
vault module SHA3 `5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb`.
The genesis value is an externally qualified context pin; the adapter verifies
parent state and does not prove historical parent ancestry.

The observed complete transaction outputs match the independent recordings.
TAO supply remains 1,000,100,000 rao (coin 0, FA 1,000,100,000). The payer
loses 146,100 then 700 rao; the holding account receives the same amounts.
The first transaction adds refundable storage principal of 120,000 slot plus
24,320 byte rao; the second adds zero. Thus total holding inflow 146,800
includes 144,320 newly stored principal, leaving 2,480 non-storage remainder.
These are physical per-window observations, not authorized cumulative
fee/escrow counters: counting all 146,800 as earned while separately crediting
144,320 principal would double count. Both storage refunds are zero; unsupported
refund attribution is rejected. Alpha vault and grant go 100→83; provider
balance goes 0→17; nonce 0 and one receipt are recorded. The second transaction
is the kept vault abort 204 and changes no Alpha state. Alpha global supply
view returns `None`, not zero. The restricted direct payment's exact validated
event set creates zero TAO withdrawal obligations and its canonical empty
outbox root; this says nothing about other kinds of input.

## Reproduce

The two absolute paths in the commands are machine-local, unpublished evidence; not in this repository. `identity-target` was only a warm cargo target directory and no longer existed on the originating machine on 2026-12-06; any `CARGO_TARGET_DIR` works. Three of the four inputs are tracked, with SHA-256 values equal to the table above (compared on 2026-12-06): `parent.bcs` is [`fixtures/chain184-payment-envelope/parent.bcs`](../../fixtures/chain184-payment-envelope/parent.bcs), `transactions.bcs` is [`fixtures/chain184-payment-envelope/signed.bcs`](../../fixtures/chain184-payment-envelope/signed.bcs), and `outputs.bcs` is [`fixtures/taocoin-combined-local-observations/alpha-payment-outputs.bcs`](../../fixtures/taocoin-combined-local-observations/alpha-payment-outputs.bcs). `poststate.bcs` is not tracked.

From `crates/ranvier-aptos-executor`, with the pinned native cache already local:

```sh
export RUSTUP_TOOLCHAIN=1.90.0 CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/taocoin-qualification-9hlr9jb9/identity-target
cargo build --offline --locked --example chain184_alpha_qualification
P=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/delayed-field-payment-artifacts
"$CARGO_TARGET_DIR/debug/examples/chain184_alpha_qualification" "$P/parent.bcs" "$P/transactions.bcs" "$P/outputs.bcs" "$P/poststate.bcs"
```

The example rejects changed chain ID, genesis/root/module, reordered signed
transactions, a changed signature, feature 36 re-enabled, and altered gas bytes before
execution. It executes the exact signed inputs sequentially and compares its
full native outputs and poststate with independent fixture recordings.
The reusable return contains measured fee/principal/service effects and ordered
Alpha effect rows; the example emits each row in the existing canonical field
order and checks it against the existing Alpha digest implementation with a
separate test-only context. No resulting test digest is an accepted statement.
The return has no accepted predecessor or cumulative reserve fields.
No public statement is constructed. The separate namespace-erased SP1
experiment must be independently qualified; this native result does not prove
that all delayed-ID consumers are safely guarded. The chain184 withdrawal and
this payment fixture are separate local forks, not a single linear history. A
later deposit-paid parent needs separate root/profile verification and replay.
