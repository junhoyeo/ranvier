# Draft: v3 candidate genesis JMT export

**Obsolete profile:** The owner has since required features 36, 50, 67 and 68
to be disabled. The genesis pins below predate that decision. Do not use this
exporter or its output as evidence for the new profile until it is updated and
verified against the independently reproduced new genesis.

This is an unqualified exporter, not an exit proof or a funded-state fixture. It
accepts only the canonical version-zero parent whose SHA3-256 is
`de4f2915aaaf62d2a2212745c5048afc50aa6816fd1caadce2cec81335c124de` and
whose state root is `11bdb3999021f0c2194d9ca8a0935bce46ce3f74295320589ce60dccff8dbac1`.
It rejects any other parent. The #222 v3 candidate at commit `790c40a` generated
this parent using a release bundle with SHA3-256
`60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1`.
That bundle and reproduction depend on the #222 branch; they are not shipped
here and this exporter does not independently reproduce genesis.

The exporter builds the pinned Aptos `aptos-jellyfish-merkle` tree from all
snapshot rows, checks its root against Ranvier's full-state commitment and the
pin, then obtains and verifies upstream membership/non-membership proofs. Keys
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
