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
filters, the `transaction_validation::v3_legacy_` (6) and
`aptos_governance::v3_` (2) filters, and the `exit-recipient` package's own
tests (5). It fails unless each run passes exactly that many tests. For the
two module-qualified filters it also requires the passing names to equal the
expected set below, so a rename or an extra match fails the run. The `transaction_fee` filter is a substring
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

The module-qualified filters select tests that live in the tracked patches, not
in this directory:

- `0x1::transaction_validation::v3_legacy_` (6, from `secondary.patch`):
  `payer_zero_rejected`, `payer_equal_rejected`, `payer_simulation_rejected`,
  `unified_zero_rejected`, `unified_equal_rejected` and
  `unified_simulation_rejected`. They show that the legacy
  `epilogue_gas_payer_extended` and `unified_epilogue_v2` fee writers abort
  with `EV3_LEGACY_EPILOGUE_DISABLED` for gas equal to, and for gas above,
  the refund, and in simulation.
- `0x1::aptos_governance::v3_` (2, from `governance-hardening.patch`):
  `testnet_signer_is_disabled` and `force_end_epoch_testnet_path_is_disabled`.
  The testnet core-resources signer path aborts with permission denied.

These are Move unit tests of framework source. Native/guest execution of the
actual system dispatch is covered by the generic v3 executor captures.
