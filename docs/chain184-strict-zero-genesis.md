<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# Historical chain-184 strict-zero genesis

`chain184_strict_zero_genesis` reproduces a **local, non-redeemable**
chain-184 candidate from the combined experimental framework bundle. It is not
an audited production genesis, an accepted head, a proof, or evidence that a
later parent descends from this state.

The builder fixes chain ID 184 and disables feature 36. It checks three
zero-supply views, the holding store and deposit initializer, and certain
known top-level authority resources. These checks are not a complete
capability inventory or a proof of authority confinement. The source and
bundle still need independent review, and matching a root does not establish
source-to-bytecode provenance or a production verifier configuration.

## Historical same-host measurements

Before this split, two runs on the same host and toolchain produced identical
`parent.bcs` bytes. A later local rebuild and run passed the builder's digest
assertions. These are not independent machine reproductions and were **not**
run on this main tip.

| Input or result | SHA3-256 |
| --- | --- |
| Combined release bundle | `6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384` |
| Framework module digest | `1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf` |
| Version-zero state root | `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26` |
| Encoded `parent.bcs` | `927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923` |
| On-chain Features bytes | `20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316` |
| On-chain gas schedule bytes | `55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc` |

The combined bundle recipe is in
[`taocoin-combined-experiment/README.md`](../move-profiles/taocoin-combined-experiment/README.md).
With its exact bundle, the builder's candidate command from
`crates/ranvier-aptos-executor` is:

```sh
cargo +1.97.1 run --locked --offline --example chain184_strict_zero_genesis -- /absolute/path/to/ranvier-test.mrb /absolute/path/to/new-output-directory
```

The output directory must not exist. Compare the new `parent.bcs` byte for
byte with independently retained inputs and check every digest above. Run the
project's relevant build and test gates on the exact source tip. The historical
runs used a different dependency graph and do not by themselves verify the
current patched VM and verifier graph. Investigate any mismatch without
silently changing the pins.
