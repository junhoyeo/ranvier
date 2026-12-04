# Local provisional deposit-consumer genesis (chain 81)

This is a value-free system-dispatch test input, **not a funded profile**. It starts with zero tracked TaoCoin in both the Coin and paired FA representations. Compared to the inert chain-80 experiment, genesis installs a `MintCapability<TaoCoin>` in a separate resource at `0x1::tao_deposit`. The module has no signing key, public mint entry, or public capability accessor. Only the genesis module can initialize it; its private non-entry `consume(receiver, refund, index, rao)` is for a fixed MoveVM system call. There is no L1 proof, fee reserve, or native payout in this fixture. Do not add its root to an operational verifier and do not treat locally produced balances as claims on TAO.

`consume` checks the nonzero amount and next index and updates the receiver balance, next index, cumulative rao, and SHA-256 prefix in the same Move transaction. It does **not** authenticate the L1 endpoint. Canonical acceptance additionally requires that the guest derive the contiguous suffix and the L1 verifier match its endpoints to independently held eligible deposit records. The bound instance is the private [donation-tolerant inbox](../../docs/evidence/tao-forwarded-inbox-498.json), not a public chain. Recipient changes affect the digest; the framework’s `is_account_registered` compatibility helper is not used as authorization. The fixture retains the inert baseline’s governance limitations and is not qualified as an immutable instance.

## Reproduce from the pinned upstream checkout

Use a new directory outside any checkout, the pinned upstream revision from the [test framework instructions](../taocoin-local-test/README.md), and the repository’s locked standalone executor. Use a compatible existing `CARGO_TARGET_DIR` if available.

```sh
python3 tools/materialize_zero_taocoin_framework.py --upstream "$APTOS_CORE" --out "$OUT"
git -C "$OUT/aptos-move/framework" apply --no-index "$PWD/move-profiles/taocoin-private-deposit-probe/issuer.patch"
(cd crates/ranvier-aptos-executor && cargo +1.90.0 run --locked --example ranvier_framework_build -- "$OUT")
(cd crates/ranvier-aptos-executor && cargo +1.90.0 run --locked --example zero_tao_boot -- "$OUT/ranvier-test.mrb" "$OUT/genesis")
```

The boot probe checks the complete framework digest and root as well as all three native supply views, the installed issuer capability, and the initially empty cursor. Existing chain-79 and chain-80 bundles remain distinct and unchanged.

| Commitment | Value |
|---|---|
| Release bundle SHA3-256 | `57744b4818a7d9f9c5c71b0cade8654f48d9bc198a9397aef3e2b010707acdab` |
| Framework modules | `d17e61ec20e448df6ba1a51702a4d7060a01ac0a6f445a85e7dc2af02591fbe6` |
| Genesis state root | `de4258cccb64ded61e3fed458a80c1371e653046468eabd499b45e3b45be3c54` |
| Encoded genesis snapshot SHA3-256 | `0374b7e1394a0fb6b487f772b8b45087b8e962d387b12bbd40ca5d785e16bf30` |

A native system-session replay using the separately recorded private 498 input credited 100,000 and then 100,001 provisional rao to the recorded receiver. The Move total supply and receiver’s balance went from zero to 100,000 to 200,001; the final native state root was `3c1e070c6b9e3c4d1af9b49c9164db9b9b6e7ea2e25221b12bcb0bf8ab862226`. Replaying an index or skipping one was rejected. Changing the receiver changed the expected deposit prefix; it was not a Move account-registration check. This differential is **not** an L1 finality proof or an accepted rollup head. The receiver in that dataset is a fixture address with no known signer, so it does not demonstrate a subsequent signed spend.
