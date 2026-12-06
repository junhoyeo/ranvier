# Local deposit system-dispatch qualification

> **Status: implemented as a local offline experiment.** The `combined_deposit_qualification` example is on main (PR #136, merged 2026-12-03). It is not an authenticated deposit transition. Last verified against commit `63def1e` (2026-12-06).

**In short.** This note asks whether two recorded private-runtime deposits can be applied to the chain-83 local genesis by calling `0x1::tao_deposit::consume` through a real MoveVM system session, and whether the result is reproducible. Both dispatches were kept as successes, supply rose from zero to 100,000 and then 1,000,100,000 rao, and a second run reproduced the output files byte for byte. The deposit records come from an isolated local chain, so this shows the Move-side mechanics only: not L1 backing, not finality, and not the behaviour of a signed user transaction.

**Needed but not in this repository:** the chain-83 genesis `PARENT.bcs` is built by following `move-profiles/taocoin-combined-experiment/README.md`. The recorded outputs are tracked: `fixtures/taocoin-combined-local-observations/deposit-outputs.bcs` has the SHA3-256 `26f366dd...` quoted below.

This is an offline experiment, not an authenticated deposit transition, settlement proof, funded activation, withdrawal payout, or production execution API. A real guest and L1 acceptance path must independently bind every consumed historical record and both prefix endpoints to the correct eligible vault and accepted predecessor. The examples expose no network endpoint.

## Reproduce the retained private-runtime run

The independently reproducible Move framework and zero genesis are provided by [PR #137](https://github.com/junhoyeo/ranvier/pull/137), `move-profiles/taocoin-combined-experiment/README.md`. Use its chain-83 genesis with parent SHA3 `5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee`, state root `16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2`, and framework digest `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf`. The #133 retained isolated runtime provides `docs/evidence/tao-loop-live-498.json` and `docs/evidence/tao-loop-live-readback-498.json`; its earlier discarded capture is not a live endpoint. The second-process readback checks receipt events, transaction calldata, historical prefixes and native vault balance. RPC observations do not prove finality.

With that genesis and two distinct report/readback JSON files, build from the standalone executor directory, using the pinned Rust toolchain and the machine's existing target cache. Run:

```text
cargo +1.90.0 run --locked --example combined_deposit_qualification -- PARENT.bcs REPORT.json INDEPENDENT_READBACK.json NEW_OUTPUT_DIR
```

The output directory must not already exist. The example checks canonical parent bytes, chain, version, hash, root and framework against fixed pins. It compares each record and endpoint with the separate readback, recomputes the ordered suffix using `ranvier_core::tao_deposits`, dispatches only `0x1::tao_deposit::consume` through a genuine MoveVM system session, and checks real supply and recipient FA balances. Replay and out-of-order input must abort in that Move module with code 3. The session produces a VMOutput; V1 deltas are materialized, and V2 delayed fields fail closed instead of applying incomplete writes. This does not establish the behaviour of a signed transaction or prove a user-call rejection.

## Measured local result

With two retained runtime records, both system outputs were `Keep(Success)` and each contained four materialized writes and one event. Each had one V1 delta and no V2 delayed fields. The cumulative supply rose from zero to 100,000 and then 1,000,100,000 rao; receiver FA balances were 100,000 and 1,000,000,000 rao. Move cursor digests matched the separately read historical prefixes: `dfdaa2993f069a7a0809f63dafad07fd560d6b92f18f60898570eb916c1940a0` and `c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec`.

The issued version-2 parent SHA3 is `7676edaa245a01c7fad05aa3f0d551ab4a23a4b8d3ae790b26797057b0aa9306`; its root is `e81a3a60a45e125b31b5956a446e3b2931bb3b1d8a578b2d46d3c300821fd5d4`. The materialized `Vec<TransactionOutput>` SHA3 is `26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52`. Repeating from the same genesis and records reproduced both files byte-for-byte. These numbers describe only this local provisional experiment, not spendable collateral or proof of L1 backing.
