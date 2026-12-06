<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Synthetic chain-4 verifier fixture

These bytes are copied from the #273 direct limit capture at commit `8430c63`.
They are diagnostic local evidence, not a production genesis, independently
authenticated state, or an approved execution profile. The witness is checked
against the independently supplied synthetic root
`a0b492e09410f2cd7b00eb8ac33176caa672b6321ddfe9da3f1900dff5fd3841`
at version 0. The spec deliberately leaves genesis and other fields
uncalibrated and cannot qualify for finalization. Its feature flags 50 and 67
are on, so it does not satisfy the selected v3 genesis feature requirements.

`verifier.bcs` is the observed effective full verifier config, not an inferred
production pin. SHA-256: `cc3e026acaaea9a961ddfbd875a597857f659ab91f9fb94c610eef358f25a311`.
`features.bcs` SHA-256: `9f320b621f2d193e27508b56fce86ad7b325a218889e43765b3adcc7c0777933`.
`gas-v2.bcs` SHA-256: `d2e247ca8d365f7f46ebe859fa7750b1e69978789dbf904c9a24b635d5153c31`.
`witness.bcs` SHA-256: `4c7d9f097864e2c1c79cd342ce8040e4735a9e3b777ea3f0fa23581eec110b49`.

Run `python3 generate.py` in this directory to rebuild `spec.bcs` and its
32-byte `spec-digest.bin` from those hash-checked inputs. The digest uses the
execution-spec domain and is only for this synthetic vector. Tests must still
verify canonical decoding, the witness opening, and the actual runtime config.
