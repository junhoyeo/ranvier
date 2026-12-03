# Isolated signed withdrawal replay

These files contain a private, value-free experimental VM snapshot and already
signed transactions. They contain no private keys. They do not authorize an
L1 claim or represent a validity proof or finality.

The input is the actual post-Alpha-payment version 9 of the documented local
chain, not a freshly invented state. `transaction.bcs` burns 40,000 raw rao;
`replay-transaction.bcs` repeats its withdrawal request. The expected output
files were captured from the original run. The parent and successful poststate
roots are hard-pinned by the replay executable.

From `crates/ranvier-aptos-executor`, with Rust 1.90.0 and its locked pinned
Aptos dependencies:

```sh
cargo +1.90.0 run --locked --offline --example tao_withdraw_receipt_replay -- \
  ../../fixtures/tao-withdraw-linear
```

This re-executes both real signatures without a private key or network. It
compares each full `TransactionOutput`, checks success and replay abort code 4,
and checks the state root after the burn. A matching local replay does not
prove that the input snapshot is backed, that the guest verified the transition,
or that L1 accepted any outbox. See the prototype README for separate Move
unit tests and the PR for measured Coin, FA, sponsor and fee-holding deltas.
