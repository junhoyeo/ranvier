<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Preparing bind inputs before vault creation

For the current v3 candidate, the height-one bind context and envelope can be
prepared from a **public plan**, without querying a vault or paying its
existential-deposit reserve. This is an offline diagnostic, not a deployment,
proof, funding instruction or recovery mechanism.

## Inputs and assumptions

[`plan.json`](plan.json) names the **host** chain ID (42 in this fixture), the
CREATE deployer and nonce, the 32-byte aggregate verification-key commitment, and an anchor block.
The builder takes the genesis root and version from the canonical `TrustedProfile`
checked against the [committed profile pin](../../proofs/general-move-v3/profile/profile-sha3.bin).
The plan cannot supply a replacement root, instance, queue or checkpoint. The
example accepts a nonzero `u64` host chain ID, a `u64` anchor, a CREATE nonce
below `2^64 - 1`, and a nonzero 32-byte aggregate key. It does not authenticate
the key, reserve the nonce, or predict a CREATE2 or different factory layout.

The predictions assume ordinary EVM CREATE, an unchanged deployer nonce and
the current constructor order. A CREATE address commits to the creator and
nonce, **not** to the code or constructor arguments. The vault creates the queue first (nonce 1)
and the inbox second (nonce 2). The instance commits to the domain, host chain,
vault, aggregate key and genesis root. The empty queue checkpoint commits to
the host chain and queue. The [concrete-vault Forge test](../../contracts/v3-settlement/test/AggregateNativeAtomicVaultV3.t.sol)
checks the CREATE and domain formulas against the constructor's actual getters
in a local EVM. It is independent of the retained private-chain fixture.
Verifier/native precompiles in the test harness are not target-runtime evidence.

## Run offline

From the repository root, use the [generated native inputs](../../tools/v3-integration-native/README.md#compile-check)
and set `PARENT` to the generated candidate `parent.bcs`.

```sh
set -eu
: "${PARENT:?Set PARENT to the local candidate parent.bcs}"
repo=$PWD
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
profile=proofs/general-move-v3/profile/profile.bcs
manifest=tools/v3-integration-native/Cargo.toml
work=$(mktemp -d)
cargo +1.97.1 build --locked --offline --manifest-path "$manifest" \
  --example prebind_context --bin ranvier-v3-integration-native
"$CARGO_TARGET_DIR/debug/examples/prebind_context" "$profile" \
  qualification/prebind-context/plan.json "$work/inputs"
"$CARGO_TARGET_DIR/debug/ranvier-v3-integration-native" capture "$profile" "$PARENT" \
  "$work/inputs/context.json" "$work/inputs/envelope.bcs" "$work/capture"
(cd "$work/capture" && shasum -a 256 -c "$repo/qualification/prebind-context/expected.sha256")
```

The builder refuses an existing output directory. `capture` compares full-state
and sparse execution and checks the post-root. CI is configured to run this
example against a freshly generated genesis and check the portable SHA-256
record; it does not fetch private receipts or run a prover. Linux can use
`sha256sum -c` in place of `shasum -a 256 -c`.

## What the retained fixture establishes

The public plan was assembled **retrospectively** from the local qualification.
The archived, signed creation transactions encode nonces 0, 1 and 2 for the
verifier, composer and vault. Offline checks matched each transaction hash and
recovered sender to its receipt, and each CREATE address to the recorded contract
address. This does not establish a nonce reservation before deployment. The observed vault, queue, inbox, instance and checkpoint
were comparisons, not predictor inputs. A separate offline Foundry `cast` 1.5.1
calculation matched all five; the vault was `0x3ed62137c5db927cb137c26455969116bf0c23cb`.

| Case | Anchor | Request SHA-256 | 906 public bytes, SHA-256 |
| --- | ---: | --- | --- |
| Recorded bind, used as the control | 102 | `02fcfbfb…cf14` | `d78c60f7…e453` |
| Counterfactual plan, using a block before vault creation | 85 | `6f8c3230…be5a` | `fc40a8f8…df93` |

The verifier, composer and vault were included at blocks **84, 85 and 86**; the
bind was included at **509**. Anchor 102 was *after* vault creation and cannot
be evidence of predeployment preparation. Anchor 85 was earlier, and its age
of 424 blocks at the recorded inclusion height is within that deployment's
10,000-block limit. This is an arithmetic check, not a finality or future
inclusion guarantee.

Using the public inputs and anchor 102 reproduced the recorded bind request.
For anchor 85 the witness, writes and post-parent matched the control. The
decoded public values differed only in `anchorBlock`. Both requests reproduced
the native public bytes on the retained generic guest (`4664d52f…`, execute-only).
The committed [digests](expected.sha256) are for the counterfactual, not a proof
that it was submitted or accepted on a chain.

A different nonce or constructor key can produce a **self-consistent plan for
a different vault or instance**. Before any real use, independently check the
actual deployment and constructor configuration, verifier/composer identities,
nonce, domain and anchor validity. This work neither establishes that a proof
will finish in time nor adds an ED refund, pre-bind escape or payer. Those
[release decisions remain open](https://github.com/junhoyeo/ranvier/issues/329).
