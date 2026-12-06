# Chain83 Alpha: native execution bridge (not a proof)

**In short.** This note asks whether the chain-83 v7 to v9 payment window re-executes natively to the recorded outputs under a restricted adapter that checks its pins before running the VM, and what it measures. It does: outputs and the final parent match the separate recordings, fee transfers were 146,100 and 700 rao, the vault and grant went from 100 to 83, and the second transaction was a kept abort 204. The example takes its actor and module pins from the fixture itself, so the result is a diagnostic comparison and not an authentication. *Last checked against commit `63def1e` (2026-12-06).*

This is a local, restricted native qualification of the v7→v9 window from
#139. It is not the chain79 profile, a production execution identity, an
accepted head, a statement, or a proof. The adapter takes explicit trusted pins;
its caller must authenticate the parent root/version, framework and module
identities, actors, holding address, execution and fee policy. The example
extracts actor and module pins from the fixture itself for **diagnostic comparison
only**, so its result does not authenticate those pins. Never infer a program
VK, accepted predecessor or cumulative history from this example.

## Reproduce on the local fixture

The fixture is not committed. From the executor directory, with its pinned
Aptos dependency cache already available:

*Checked at `63def1e`:* the two absolute paths below are machine-local, unpublished evidence; not in this repository, and
`identity-target` no longer existed on the originating machine on 2026-12-06.
Three of the four inputs have since been tracked with the SHA-256 values in
the table below: `payment-transactions.bcs` and `payment-outputs.bcs` as
`fixtures/taocoin-combined-local-observations/alpha-payment-{transactions,outputs}.bcs`,
and `parent.bcs` as `fixtures/tao-withdraw-linear/parent.bcs`.
`payment-parent.bcs` is still not tracked.

```sh
export RUSTUP_TOOLCHAIN=1.90.0 CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/taocoin-qualification-9hlr9jb9/identity-target
cargo build --offline --locked --example chain83_alpha_qualification
P=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/combined-alpha-output-1
"$CARGO_TARGET_DIR/debug/examples/chain83_alpha_qualification" "$P/payment-parent.bcs" "$P/payment-transactions.bcs" "$P/payment-outputs.bcs" "$P/parent.bcs"
```

The example re-executes the signed transactions via `AptosExecutor` in
`SequentialOnly`, compares the complete generated output BCS and final parent
BCS against the separate recordings, and checks rejection of wrong framework,
wrong payer, wrong module, reversed order and a modified signature. The
executor does not consume the recorded outputs. Four input SHA-256 values:

| File | SHA-256 |
| --- | --- |
| payment-parent.bcs | `b3d981572b2e2562c476b7dc3cfb195663c514f4d92a11c3fbe1bc590f84795b` |
| payment-transactions.bcs | `fcdfeacd39727cf45ab25189927d21e82f76bdc0e198c2f97b3807f2705471f4` |
| payment-outputs.bcs | `df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9` |
| parent.bcs | `f0b150db31576fcc08fed5a5a6bc0aef14592d968c648c285292fe23a786e2bf` |

Observed parent root `8e8c7a4f42c3aaeb36bf2a13677845422836a2d075e57802d48d43da30fad57c`,
post root `4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9`.
SHA3-256 of canonical signed **vector**, not the #123 batch envelope, is
`d6bfc435d6d4748cc989dcef6d6111aa6023c5ba7d272e1aacf27f9ce384abc7`;
SHA3-256 of complete outputs is
`573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35`.
Pinned framework digest is `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf`.
Fixture and vault module SHA3-256 values are respectively
`5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f` and
`5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb`.

TAO supply remained 1,000,100,000 rao, with Coin branch 0 and FA branch
1,000,100,000. Payer balances were 999,201,200 → 999,055,100 → 999,054,400;
fee-holding balances were 798,800 → 944,900 → 945,600. Fee transfers were
146,100 and 700 rao; the first added 120,000 slot and 24,320 byte refundable
principal, leaving 1,780 non-storage fee. The second had 700 non-storage fee.
No storage refund or removed principal occurred. Vault and grant balances
were 100 → 83 → 83; provider balance 0 → 17 → 17. The first transaction
created one receipt and consumed nonce 0; the second is the pinned vault's
kept abort 204 and did not alter Alpha state. Alpha total supply returned
`None`, not zero.

## Remaining bridge

`wire::chain83_alpha::execute` checks the parent, chain, module pins, restricted
Ed25519 sender/fee-payer shape and direct entry **before** the VM. It verifies
the actual typed grant, event set and Alpha state, as well as supply, payer and
holding effects. Unknown authenticators and entry functions are rejected. The
restricted event set has no TAO withdrawal-obligation event; this is not a
validation of unrelated transactions. Refunds and removed storage principal
are rejected until their historical attribution is authenticated.

The canonical signed vector digest above is **not** #123 `ordered_inputs`.
That field requires the exact canonical batch envelope with an independently
pinned chain83 execution identity. Do not substitute this digest or invent
that identity. The adapter now returns ordered Alpha effect rows derived from native execution,
but does not construct their digest because the canonical batch envelope and
trusted statement context are not yet supplied. It does not construct
the #123 statement, authenticate a predecessor or compute historical accounting
counters. The independently implemented v9→v10 withdrawal projection needs
explicit authenticated old boundary context. No guest entry point invokes this
adapter yet. (*Update, checked at `63def1e`:* the interpreter-only diagnostic
`proofs/chain83-rv64-no-output/` from PR #168 now calls
`chain83_alpha_envelope::execute`, which uses this adapter's pins. Its README
marks it as a non-authorizing experiment that must never be proven or
registered, so the rest of this paragraph still holds.) The shared RV64 graph still contains explicit hard stops around
randomness-dependent VM paths; no guest proof or successful guest execution is
claimed. These must be resolved with the compiler owner without substituting
unsafe randomness before any proof selection.
