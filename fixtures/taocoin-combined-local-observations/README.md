# Combined TaoCoin local observations

Signed transactions and complete native outputs recorded from one retained,
network-isolated private chain and local native VM, for the
[combined TaoCoin experiment](../../move-profiles/taocoin-combined-experiment/README.md).

**These are local observations, not settlement evidence.** They do not show L1
finality, an accepted proof, a payout or an activation. The harnesses and
private test keys that produced them are not in the repository, so the files
are not reproducible from the repository alone. The roots, amounts and the
sequence of states they correspond to are described in
[`LOCAL-OBSERVATIONS.md`](../../move-profiles/taocoin-combined-experiment/LOCAL-OBSERVATIONS.md).

| Files | Step |
| --- | --- |
| `deposit-outputs.bcs` | Outputs of the two system deposits. |
| `alpha-setup-transactions.bcs`, `alpha-setup-outputs.bcs` | The signed setup transactions and their outputs. |
| `alpha-payment-transactions.bcs`, `alpha-payment-outputs.bcs`, `alpha-readback.json` | The sponsored Alpha payment and the budget kept-abort, with a readback. |
| `withdrawal-transactions.bcs`, `withdrawal-outputs.bcs`, `withdrawal-event.bcs` | The signed withdrawal, its output and its event. |
| `withdrawal-replay-transaction.bcs`, `withdrawal-replay-output.bcs` | The replayed withdrawal request and its output. |
| `sha3-256.json` | SHA3-256 of each file above. |

There is no verifier script in this directory. `sha3-256.json` records the
digests; nothing in the repository checks the files against it automatically.

Read by `crates/ranvier-aptos-executor` (tests `chain83_deposit_transition`
and `withdrawal_effects`, example `chain83_deposit_witness`). Added in PR #137.
