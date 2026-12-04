# Fresh chain184 local withdrawal qualification

`observed.json` is stdout from native replay of the fresh local v9 → v10 → v11 history, using the explicitly selected `fresh178` profile and local test publication seconds 0, epoch 1 and burn height 1. These context values are **not** an authenticated publication. The native replay verifies the canonical parent and pinned root, exact singleton signed bytes and full output vectors, applies the VM writes, checks the next two full snapshots and roots, and checks the consumed resource at each boundary. The VM output's withdrawal event is matched to the signed sender, nonce, amount and beneficiary, and the full Coin+FA supply decrease is checked before the single obligation is encoded. The replay checks a kept nonce abort, no withdrawal event and unchanged supply; its outbox is empty. This is local qualification, not an SP1 proof, accepted head, L1 publication, payout, or proof of deposit ancestry.

The fresh parent and consumed prefix are separately pinned from the historical provisional history. The prefix `c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec` is the one used by the #178-bound local development inputs; checking it in this local state does not independently authenticate #178 or L1 eligibility. The signed transaction/output hashes happen to match the historical corpus, but the roots and prefix do not. The same sender/request/instance also gives the same withdrawal intent across these histories: a settlement verifier must consume that intent once, and must not accept both histories as separate claims.

Inputs were read from the separately retained `/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/verified-issuance-1` and were not copied here. Reproduce from `crates/ranvier-aptos-executor` with the appropriate local corpus path:

```sh
cargo +1.90.0 run --locked --offline --example chain184_linear_receipt_replay -- fresh178 "$CORPUS" 0 1 1
```

At this explicitly chosen epoch and height, the burn outbox root matches the independently encoded leaf in `fixtures/chain184-withdrawal-statement-reference/reference.py`. That script is an encoding reference, not an execution oracle. No cumulative fee/escrow derivation or settlement statement is produced here.
