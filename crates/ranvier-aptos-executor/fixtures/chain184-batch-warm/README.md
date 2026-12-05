<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Captured one-payment batch witness

These are copies of `batch-settlement-evidence/batch-1` from the local #187
measurement capture. They support a deterministic native cold/warm regression;
they do not establish an accepted parent or prior module verification.

- Parent root: `093ca30c7397760039de7f22b83946b4273a4684578219bf7d54eae3ed7ca9cc`; version 7.
- `witness.bcs`: 59 authenticated rows, 186,874 bytes, SHA-256
  `2b5fa15b19eb083b70aa9f369105b60c62f83cbe1e9f10e9b1d7b9b204909093`.
- `transactions.bcs`: one signed payment, 436 bytes, SHA-256
  `612c09423acfc561510db3b4e4620866e95ed867c7aad886a1eee467d121326d`.
- `outputs.bcs`: full-state reference output captured by the #187 fixture generator,
  SHA-256 `7adf1b6ca1d83dbc6cc40d1b2c5232b8f2f7e8e4f619fade83e80f5b873952b2`.
  Its recorded post root is `a160f32c073480cf59701d42b19d8fba39ca9f0e9ed02e6fa941cf215fdde480`.

The local capture is documented in #187's batch profiling evidence. The test
compares the complete transaction-output BCS and derived roots in separate
cold and assumed-warm executions; the warm run is diagnostic only.
