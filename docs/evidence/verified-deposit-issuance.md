# Verified deposit issuance into the fresh chain184 lineage

**Local, value-free experiment on private fixture keys. No L1 acceptance, GRANDPA
finality, proof, or payout is claimed.** This run wires the #178 trie-checked
deposit records into the strict-zero chain184 genesis and rebuilds the local
lineage through issuance, setup, payments and a withdrawal. It demonstrates, with
lightweight in-program checks, that the issued state is spendable and that each
deposit credits exactly once.

## Trust boundary

The record producer (`qualification/verified-deposit-records`, binary
`subtensor-local-trie-qualification`) reads #178's frozen manual-seal header and
independent `sp-trie` proof. Storage membership is proven **relative to that
separately supplied dev-chain root** (`028ba9ab4ba46618f1b6aba58a1f491b319760ef63317fb7cddca70acd14bc83`
at block `719b0b7b1e694ef95471d44cd646487ab302c43ad67e52fc1afee4d056dcbc90`).
That root is a manual-seal header, **not finalized L1 trust**: no GRANDPA
justification, deployed-code identity (`EVM.AccountCodes`), signed-transaction
inclusion, or receipt inclusion is established. The captured receiver, amount
and fixed refund are preimage witnesses; the trie commits their digest only
under the assumed inbox semantics. See the crate README for the full limits.

## What ran

1. `cargo +1.90.0 test --locked --offline` in `qualification/verified-deposit-records`:
   1 trie-qualification test and 5 SHA-256 tests passed (trie-db 0.30.0 emits the
   known future-incompatibility warning, as in #178).
2. The producer binary wrote `records-v1.json` (899 bytes; sha3-256
   `2bcb2beddedf051a7f1fa77044c4affa5148106c96c42b5d6fb67fd538db630b`). The
   producer refuses to overwrite an existing output. A second run reproduced it
   byte-for-byte.
3. `cargo +1.90.0 build --locked --offline --example verified_l1_fresh_lineage`
   from `crates/ranvier-aptos-executor` (29 s incremental against the warm
   native target). The run then executed three times (exit 0 each, the third
   after a rustfmt-only rebuild of all three examples); **every run's 16
   artifacts are byte-identical**, as are both fact-export re-runs.

Run 1 evidence (retained outside the repository, as for the earlier lineage
runs):

- Output dir `/Users/junhoyeo/ranvier-worktrees/tao-proof-settlement-dec3/verified-issuance-1/`
- Log `…/verified-issuance-1.log`; re-runs `…/verified-issuance-2/` and
  `…/verified-issuance-3/` + logs (run 3 used the rustfmt-rebuilt binary)
- Records `…/verified-issuance-records-1.json` (sha256
  `f8b25e3678bd821eb0e3d6f14ceeb8a7fa93d32307228f9a8bd1f8fafce17b57`; second
  invocation `-2.json` byte-identical)
- Inputs: strict-zero chain184 genesis `…/delayed-field-boot/parent.bcs`
  (SHA3 `927b5d84…`), setup vector
  `fixtures/taocoin-combined-local-observations/alpha-setup-transactions.bcs`
  (sha3 `2a9f631a…`), payment directory `…/delayed-field-payment-artifacts/`
  (signed vector SHA3 `6991b647…`), local fixture keys
  `…/private-withdraw-probe-dec3/{sender,sponsor}.key`. No key material is
  logged or committed.

## Observed lineage (fresh #178 records, actual refund `a02a00e5…`)

| Version | Event | State root |
| --- | --- | --- |
| 0 | strict-zero genesis | `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26` |
| 1 | consume record 0 (100,000 rao to the sender) | `17099a5ff4b0c338…` (trace) |
| 2 | consume record 1 (1,000,000,000 rao to the sponsor) | `379e2974eec8598b6686a24d6e10ead75c32ea63971222cfc1eac892daa26d3e` |
| 7 | five re-signed setup transactions | `d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0` |
| 9 | payment success + kept abort 204 | `daa0838b18d63747e86c7f5e9c60fd0e4e95c5fe1013b7365679b570da057c7d` |
| 10 | signed 40,000-rao withdrawal burn | `5f5378b75da3fcf82e7777e3a5e9c0244869a2bdf2ad7aeac8c799a4856bf58d` |
| 11 | same request rejected (code 4) | `d46ad369ff885545ac63935c98e0962262a26750f620e54886848dd981786c12` |

Issuance accounting: consumed count 2, cumulative 1,000,100,000 rao, end prefix
digest `c2e312bac85759202426d13beabfdaac042bec83fc9619b53c59c2a64c65e8ec`,
matching the trie-proved inbox slots (record 0 prefix
`dfdaa2993f069a7a0809f63dafad07fd560d6b92f18f60898570eb916c1940a0`) and the
native vault free balance. Total supply 1,000,100,000 → 1,000,060,000 →
1,000,060,000 (Coin branch 0, FA branch equal); sender 100,000 → 60,000 →
60,000; sponsor 999,054,400 → 999,009,100 → 999,008,700; fee holding 945,600 →
990,900 → 991,300; physical transfers 45,300 and 400 rao.

### Once-only credit

After each successful dispatch the program re-dispatches the identical record
and requires the Move session to reject it (`tao_deposit` replay protection)
while total supply stays equal to the cursor's cumulative amount. The
record-loading step additionally rejects the older refund=receiver preimage and
any altered receiver before accepting each record.

### Spendable state

The issued balances are spent in the same run: the five setup transactions pay
real fees from the sponsor's issued balance, the retained payment succeeds
against the vault funded by issuance (and a second payment aborts with the
expected `E_BUDGET_EXCEEDED` 204), and the sender's 40,000-rao withdrawal burns
from its issued balance, emitting one `WithdrawalRequested` event (nonce 0,
beneficiary `[01; 32]`, still unpaid locally).

## Typed window facts

Two additional examples decode the retained artifacts into fail-closed JSON
facts for the settlement line (both committed as fixtures and retained outside):

- `examples/payment_window_facts.rs` (input: `v7-parent.bcs`,
  `payment-transactions.bcs`, `setup-outputs.bcs`) →
  `verified-issuance-payment-facts-1.json` and
  `fixtures/verified-deposit-issuance/payment-window-facts-1.json`. Reports the
  parent clock (`CurrentTimeMicroseconds` = 0 in this zero-genesis), both signed
  expiration timestamps (4,000,000 s), the authenticated pre-state capability
  (id 1, expiry `u64::MAX`, budget 100 rao, spent 0, nonce window [0, 2), not
  revoked, vault custody 100, receipts 0, nonces 0/1 unused — the table read and
  the `fixture_alpha::payment_state` view agree), the same fields derived from
  the setup `CapabilityIssued` event, and the replay protectors: the agent's
  account is absent in v7 (the sponsored transaction performs the prologue's
  deferred creation at sequence 0, then sequence 1), while the sponsor fee payer
  also has no `AccountResource` in v7 yet holds a 999,201,200-rao balance. The
  capability is read a second time, independently, at the intermediate state
  after the first payment, and each export is bound to its own state:
  `capability_authenticated_at_v7` (version 7, root `d7177616…`) and
  `capability_authenticated_after_payment_0` (version 8, root `cf066b1d…`, which
  the exporter recomputes and pins against the runner's v8 root) — at v8 the
  budget spent is 17, vault custody 83, receipts 1 and nonce 0 used, nonce 1
  unused, expiry still `u64::MAX` as freshly read from that state.
- `examples/withdrawal_window_facts.rs` (input: `v9-parent.bcs`,
  `withdraw-transaction.bcs`, `withdraw-outputs.bcs`) →
  `verified-issuance-withdrawal-facts-1.json` and
  `fixtures/verified-deposit-issuance/withdrawal-window-facts-1.json`. Applies
  the signed burn once, recomputes the v10 root (pinned) and checks conservation:
  status `Keep(Success)`, gas 453 at price 100, net fee 45,300 rao, supply
  1,000,100,000 → 1,000,060,000, sender 100,000 → 60,000, holding 945,600 →
  990,900, request nonce 0 amount 40,000 beneficiary `0x0101…01`.

Both writers refuse to overwrite an existing output. The capability facts are
read from the pre-state before any payment output is applied; the replay
protector loop applies outputs in order so `stored_sequence_before` reflects
execution order. Each was re-run after the rustfmt-only rebuild and again after
the intermediate-capability extension; the JSON facts are byte-identical
(`…-payment-facts-{2,4}.json`, `…-withdrawal-facts-2.json`).
`cargo fmt --check` covers the qualification crate's own sources; the
`#[path]`-included `ranvier-core/src/sha256.rs` module keeps the workspace's
pre-existing formatting and is not reformatted here.

## Reproduced retained digests, new roots

The freshly signed withdrawal and replay transactions are byte-identical to the
retained pins (SHA3 `c177f128dff3a80269c9eecd87d3e5db4cc3d3ab2340efd8cf47bf9023197562`
and `026b507ef75fb62b1566025b6701a90899e8de292a39f33f8a05b26414ce6681`), and
the materialized output vectors match the retained corpus digests (payments
SHA3 `573c8c364df82dbff2f873b0aab50c36cfd2e12928e9039dac9f1f804db13a35`,
issuance `26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52`,
setup `721d94f25ab1cd93f2688771573407d6c7c1d795b12a004a15793114f11b61b6`).
**Every parent/root above is new** relative to the refund=receiver provisional
corpus (`cf3d3d1d…`, `9b6b22ed…`, `a36f4934…`, `6314e27a…`, `c14f7544…`) and to
the #173 fixtures: the actual #178 refund changes the consumed prefix and all
downstream state. Never relabel the old corpus as this history.

## Typed window facts

Two additional examples decode the retained artifacts into fail-closed JSON
facts for the settlement line (both committed as fixtures and retained outside):

- `examples/payment_window_facts.rs` (input: `v7-parent.bcs`,
  `payment-transactions.bcs`, `setup-outputs.bcs`) →
  `verified-issuance-payment-facts-1.json` and
  `fixtures/verified-deposit-issuance/payment-window-facts-1.json`. Reports the
  parent clock (`CurrentTimeMicroseconds` = 0 in this zero-genesis), both signed
  expiration timestamps (4,000,000 s), the authenticated pre-state capability
  (id 1, expiry `u64::MAX`, budget 100 rao, spent 0, nonce window [0, 2), not
  revoked, vault custody 100, receipts 0, nonces 0/1 unused — the table read and
  the `fixture_alpha::payment_state` view agree), the same fields derived from
  the setup `CapabilityIssued` event, and the replay protectors: the agent's
  account is absent in v7 (the sponsored transaction performs the prologue's
  deferred creation at sequence 0, then sequence 1), while the sponsor fee payer
  also has no `AccountResource` in v7 yet holds a 999,201,200-rao balance. The
  capability is read a second time, independently, at the intermediate state
  after the first payment, and each export is bound to its own state:
  `capability_authenticated_at_v7` (version 7, root `d7177616…`) and
  `capability_authenticated_after_payment_0` (version 8, root `cf066b1d…`, which
  the exporter recomputes and pins against the runner's v8 root) — at v8 the
  budget spent is 17, vault custody 83, receipts 1 and nonce 0 used, nonce 1
  unused, expiry still `u64::MAX` as freshly read from that state.
- `examples/withdrawal_window_facts.rs` (input: `v9-parent.bcs`,
  `withdraw-transaction.bcs`, `withdraw-outputs.bcs`) →
  `verified-issuance-withdrawal-facts-1.json` and
  `fixtures/verified-deposit-issuance/withdrawal-window-facts-1.json`. Applies
  the signed burn once, recomputes the v10 root (pinned) and checks conservation:
  status `Keep(Success)`, gas 453 at price 100, net fee 45,300 rao, supply
  1,000,100,000 → 1,000,060,000, sender 100,000 → 60,000, holding 945,600 →
  990,900, request nonce 0 amount 40,000 beneficiary `0x0101…01`.

Both writers refuse to overwrite an existing output. The capability facts are
read from the pre-state before any payment output is applied; the replay
protector loop applies outputs in order so `stored_sequence_before` reflects
execution order. Each was re-run after the rustfmt-only rebuild and again after
the intermediate-capability extension; the JSON facts are byte-identical
(`…-payment-facts-{2,4}.json`, `…-withdrawal-facts-2.json`).
`cargo fmt --check` covers the qualification crate's own sources; the
`#[path]`-included `ranvier-core/src/sha256.rs` module keeps the workspace's
pre-existing formatting and is not reformatted here.

## Reproduce

```sh
cd qualification/verified-deposit-records
cargo +1.90.0 test --locked --offline
cargo +1.90.0 run --locked --offline -- NEW_RECORDS.json
cd ../crates/ranvier-aptos-executor
cargo +1.90.0 run --locked --offline --example verified_l1_fresh_lineage --   "$GENESIS" "$SETUP" "$PAYMENT_DIR" "$LOCAL_SENDER_KEY" "$LOCAL_SPONSOR_KEY"   "$NEW_RECORDS.json" "$NEW_OUTPUT_DIR"
```

The output directory and records file must not already exist. Use only local
fixture keys; never funded keys or a live chain. This local replay does not
prove that the inbox records are final, that the guest verified the transition,
or that L1 accepted any outbox.
