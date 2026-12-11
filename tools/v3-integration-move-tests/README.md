<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# v3 integration Move unit tests

`run.py` materializes a fresh copy of the `taocoin-v3-integration` recipe,
adds the upstream friend test modules from the same pinned Aptos revision, and
splices [`tao_deposit_tests.move`](tao_deposit_tests.move) and
[`transaction_fee_tests.move`](transaction_fee_tests.move) into that private
copy of `0x1::tao_deposit` and `0x1::transaction_fee`. The tracked genesis recipe, its compiled bundle and
the candidate root are unchanged. The private bind, consume and refund
functions are exercised directly, since only the build-owned system dispatcher
can call them on chain.

```sh
python3 tools/v3-integration-move-tests/run.py \
  --upstream "$APTOS_SOURCE" --aptos "$APTOS_CLI" --out "$NEW_DIR"
```

It runs the `tao_deposit` (8), `tao_withdraw` (8) and `transaction_fee` (16)
filters and the `exit-recipient` package's own tests (5). It fails unless each
run passes exactly that many tests. The `transaction_fee` filter is a substring
match: it selects 13 tests in `0x1::transaction_fee` and 3 `0x1::stake` fee
tests. `receipt.json` records the CLI hash, the original module hash and each
pass count. The tests cover:

- one bind, then a contiguous minted deposit and a refunded deposit advancing
  the same instance-bound prefix digest (the refund mints nothing);
- rebinding with the same or a different instance, a short instance, and
  consume or refund before binding all abort;
- non-contiguous indices and zero amounts abort;
- the secondary fee holder rejects public FA transfer and withdrawal and
  object transfer, and a TAO transfer to its address credits a distinct
  primary store while the frozen holder and escrow stay zero.

These are Move unit tests of framework source. Native/guest execution of the
actual system dispatch is covered by the generic v3 executor captures.
