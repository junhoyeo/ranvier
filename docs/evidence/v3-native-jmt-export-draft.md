# Draft: v3 candidate genesis JMT export

This is an unqualified exporter, not an exit proof or a funded-state fixture. It
accepts only the canonical version-zero parent whose SHA3-256 is
`35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e` and
whose state root is `a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5`.
It rejects any other parent. The #222 v3 candidate at commit `800842e` generated
this parent using a release bundle with SHA3-256
`60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1`.
That bundle and reproduction depend on the #222 branch; they are not shipped
here and this exporter does not independently reproduce genesis. Two process
runs using the same frozen builder on the same machine yielded identical parent
bytes. This is not an independent source/build audit. Features 36, 50, 67 and
68 are required off. Historical parent `de4f2915...` belongs to the superseded
profile and is explicitly rejected.

The exporter is intended to build the pinned Aptos `aptos-jellyfish-merkle` tree from all
snapshot rows, check its root against Ranvier's full-state commitment and the
pin, then obtain and verify upstream membership/non-membership proofs. Keys
are `StateKey::encoded()` physical bytes and present values are BCS-serialized
`StateValue` including persisted metadata. The JSON includes root-to-leaf
siblings and neighbor leaf hashes. The sampled owner `0xa11ce` is the immutable
publisher, not an assertion that its recipient is registered or owns funds. The
holding object is included to expose the known genesis primary store.

From `crates/ranvier-aptos-executor`, with the #222 parent already reproduced:

```sh
cargo run --example v3_genesis_jmt_export -- /path/to/parent.bcs /new/path/genesis-jmt.json
```

## Incomplete qualification

No generated JSON is committed yet. No compilation or tests have been run for
this draft. It does not execute a signed recipient registration, deposit, coin
conversion or transfer. It therefore cannot establish a present registered
recipient, funded CoinStore, funded primary balance, concurrent balance, or
nonzero inline balance. No expected balance, synthetic row or proof is
presented as native evidence. Authentic operation capture, output review,
Solidity cross-checks and frozen-commit tests remain required. Genesis is a local
candidate, not a chain deployment or authority to pay funds.
