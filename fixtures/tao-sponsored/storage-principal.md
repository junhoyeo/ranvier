# Storage principal measured from native payment outputs

The `observe_storage_principal` example executes the signed batch with the pinned test TaoCoin serial VM, reads the native fee statement, and compares the full output bytes with the independently recorded serial/Block-STM oracle. For each materialized write it compares slot and byte deposits in the authenticated `StateValue` metadata before and after that transaction. It sums increases and decreases separately for each key and each component. Deletion removes the *prior* value’s principal; changing one key does not cancel a change at another. A reader must independently trust the starting snapshot and verify the ordered execution. This observer is not a proof, a redemption right, or a payment instruction.

| Test operation | Gross charge (rao) | Added slot + byte principal | Released principal |
|---|---:|---:|---:|
| Successful Alpha payment | 146,100 | 120,000 + 24,320 | 0 |
| Kept refusal, budget exceeded | 700 | 0 | 0 |
| Create 4 KiB resource | 208,100 | 40,000 + 167,240 | 0 |
| Delete that resource | 500 | 0 | 40,000 + 167,240 |

In the ten measured transactions ([complete observations](storage-principal.json)), added principal equals the VM storage charge, released principal equals the VM refund, and added principal never exceeds gross. **These are measurements for this corpus, not universal VM identities.** Do not treat the remaining gross amount as funded revenue on the existing test genesis; its fee policy burns net charges/mints excess refunds. A funded verifier would also need to enforce an exact rounding policy, a previously funded escrow and the corresponding payer, holding-account, escrow and supply changes from the same canonical transition. A storage write can contribute to gross charge only once.

Generate the sponsored export with `--refund` as in [the fixture README](README.md). From `crates/ranvier-aptos-executor`:

```sh
RANVIER_TAO_FIXTURES="$EXPORT" cargo +1.90.0 test --locked --test storage_principal -- --ignored
cargo +1.90.0 run --locked --example observe_storage_principal -- \
  "$EXPORT/final.bcs" "$EXPORT/refund/batch.bcs" "$EXPORT/refund/outputs.bcs"
```
