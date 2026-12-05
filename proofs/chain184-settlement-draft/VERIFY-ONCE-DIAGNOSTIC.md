<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Payment verify-once diagnostic

This standalone test guest executes the signed payment transactions against
the authenticated sparse witness, using either the normal cold executor or the
explicit assumed-parent warm path. It commits the complete BCS
`Vec<TransactionOutput>` followed by the hashes recorded at the local module
verifier entrypoint. It does not construct the 873-byte settlement statement,
prove ancestry, or establish that a parent module was previously verified.

Input records are: the witness bytes, the sparse envelope bytes, and a single
selector byte (`0` cold, `1` warm). The output is little-endian `u32` output
length, the output bytes, little-endian `u32` recorded-hash count, then that
many 32-byte hashes. The recorder is capped at 4,096 entries and counts this
local module-verifier call site only; it does not count script or linking
checks. Use fresh processes and compare the entire decoded output vector, not
the raw diagnostic streams, which deliberately include different counts.

The measured inputs were
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/fresh-payment-capture-test-1/capture/witness.bcs`
(SHA-256 `95b2d1c0b644b3befc554c2535737c1ce8134b91cfbd25392bf5ed70d4de8068`)
and
`/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/fresh-payment-envelope-1.bcs`
(SHA-256 `d325ec71ff3f9a193fdd040249ee5c135fb43bbd26a29979c6838d4d8d9283b4`).
The diagnostic pins root/version, but computes its envelope digest from the
supplied input; it is not an independent publication commitment.

A detached 40b48b3 checkout plus this exact source and the direct runtime
dependency in its manifest produced one diagnostic ELF:

- Source SHA-256 `bb5bf537b75ee7e5abae20a37a6beb66a72f1377f31f59a6779af790836a817e`.
- ELF SHA-256 `31fb887154a2668d3ed8324ea4cba14c742496dd25b31b1d840924aee7874867`.
- Cold and warm both exit 0; their complete 4,709-byte transaction output
  vectors match (SHA-256
  `df1e3e884a7bd9980f283ba183892cc11a25f7ca3c7682ebe81df2c7dd2123d9`).
- Cold records 31 distinct local-verifier hashes, all matched to module rows
  authenticated by `WitnessState::new` against the pinned parent root; warm
  records zero. `examples/verify_once_parent_hashes.rs` reproduces the parent
  hash listing from an explicitly supplied root/version/witness. Matching
  bytes to a state root does not establish prior verification.
- The local SP1 execution estimator measured cold 122,336,066 cycles /
  122,892,852 PGU and warm 35,323,164 cycles / 42,030,596 PGU. These numbers
  are for this diagnostic ELF and fixture only, not a proof or proving cost.

A separate unmodified publication guest built from 40b48b3 produced the exact
873-byte expected public stream (SHA-256
`ead41f43550dfb40a795f8f382f69b1359db5041152329633a66e42b41f7558a`)
at 38,814,369 cycles / 45,671,246 PGU. This diagnostic does not establish
production readiness. See `docs/design/VERIFY-ONCE.md` for the missing audited
genesis and spec binding, and for publish/write restrictions.
