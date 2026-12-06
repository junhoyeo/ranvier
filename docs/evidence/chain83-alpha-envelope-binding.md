# Chain83 Alpha envelope composition: local native evidence

**In short.** This note asks whether the chain-83 payment window can be executed from its canonical batch envelope, so that the Alpha-effects digest is bound to the exact ordered inputs. It can, natively: the envelope is checked against an explicit anchor and the real parent, execution reaches the expected v9 root, and the digest is computed. Mismatched parent and envelope pairs are rejected. The instance, epoch and height are illustrative inputs, so no settlement statement is built and nothing is proven. *Last checked against commit `63def1e` (2026-12-06).*

This stacks the #152 native Alpha adapter with the #158 chain83 local envelope.
`wire::chain83_alpha_envelope::execute` independently checks the envelope
against an explicit `LocalBatchAnchor` and the actual parent snapshot, matches
that parent against explicit Alpha pins, extracts its exact signed order, and
runs the signed VM path. It derives output bytes, fee observations, post root
and ordered Alpha effects from that execution. It then computes the existing
Alpha-effects commitment using the validated full envelope hash and explicitly
supplied instance, epoch and height. It does **not** build a #123 settlement
statement or authenticate any of that external context. No proof or funded
instance is claimed.

## Local replay

The two absolute paths in the commands are machine-local, unpublished evidence; not in this repository; `identity-target` no longer existed on the originating machine on 2026-12-06 and any `CARGO_TARGET_DIR` works. Of the three `$P` inputs, `payment-outputs.bcs` and `parent.bcs` are tracked as [`fixtures/taocoin-combined-local-observations/alpha-payment-outputs.bcs`](../../fixtures/taocoin-combined-local-observations/alpha-payment-outputs.bcs) and [`fixtures/tao-withdraw-linear/parent.bcs`](../../fixtures/tao-withdraw-linear/parent.bcs) (same SHA-256, compared on 2026-12-06). `payment-parent.bcs` is not tracked.

With the existing fixture and pinned native cache, from
`crates/ranvier-aptos-executor`:

```sh
export RUSTUP_TOOLCHAIN=1.90.0 CARGO_NET_OFFLINE=true CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
export CARGO_TARGET_DIR=/Users/junhoyeo/ranvier-worktrees/taocoin-qualification-9hlr9jb9/identity-target
cargo build --offline --locked --example chain83_alpha_envelope_qualification
P=/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/combined-alpha-output-1
V=../../fixtures
"$CARGO_TARGET_DIR/debug/examples/chain83_alpha_envelope_qualification" \
  "$P/payment-parent.bcs" "$P/payment-outputs.bcs" "$P/parent.bcs" \
  "$V/chain83-local-envelope/payment-envelope.bcs" "$V/chain83-local-envelope/withdrawal-envelope.bcs" \
  "$V/taocoin-combined-local-observations/withdrawal-outputs.bcs" \
  888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb 0 1
```

The instance above is present in the local native Consumed resource. Epoch 0
and height 1 are illustrative inputs, **not authenticated L1 context**. Under
those explicitly supplied values, the observed Alpha-effects digest is
`6531f60cb883ffd670b50fc6f39b72530d317dc9836fb80035337f90c26a4585`.
The validated envelope digest is
`75bf86f6558aea4de735c4e1af94147db62173f190b82576734111d278af102e`;
the complete output BCS SHA3-256 is
`573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35`.
Execution yields v9 root
`4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9`;
it matches the independently pinned v9 withdrawal envelope's starting root
and version. The separately recorded v9 parent and the withdrawal projection
fixture parent also have the same SHA-256
`f0b150db31576fcc08fed5a5a6bc0aef14592d968c648c285292fe23a786e2bf`.
The example validates the withdrawal envelope against this generated parent.

Negative controls check that an independently valid v9 withdrawal envelope
cannot be paired with the v7 parent, that the v7 payment envelope cannot be
paired with the v9 parent, and that the canonical recorded withdrawal output
is not the output of the payment execution. The fee, TAO supply, and Alpha
supply measurements are printed; see `chain83-alpha-native-bridge.md` for
their meaning and fixture hashes. `None` for Alpha global supply is retained.

The context instance/epoch/height must eventually be authenticated by the
receiving verifier. Accepted predecessor, program VK and old cumulative
boundary remain unavailable here. The local envelope identities are not
production identities. The full RV64 execution path and actual proof remain
unqualified; do not select the experimental scratch ELF as a verifier program.
