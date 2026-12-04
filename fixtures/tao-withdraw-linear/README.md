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

The replay also derives an outbox leaf from the actual typed Move event. It checks the signed call’s sender, nonce, amount and native beneficiary, and reads the full TaoCoin supply before and after execution. It rejects a successful burn without an exactly matching, deliverable request, and emits no leaf for the kept replay abort. For the root comparison only, the test sets the instance to the recorded private inbox, epoch to 0 and settlement heights to 1 and 2. These heights are test inputs, **not** the native versions or L1-accepted headers. This is a deterministic native reference for the guest, not a guest proof or authority to pay.
