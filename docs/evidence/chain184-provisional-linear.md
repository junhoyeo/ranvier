# Provisional chain184 linear native history

**Local unbacked experiment; no L1 acceptance, finality, proof or payout.** The strict-zero chain184 instance value is the same encoded `888aae77…b9bdb` used by other local experiments, but these are different records and histories. In particular, these two provisional issuance records use `refund = receiver`; they do not equal the mapped-refund records or prefix from #178. No old #133 or #178 record is imported or claimed as authority. A funded verifier would need independently authenticated deposit eligibility, accepted head and a proof, none of which this example supplies.

The native program [`chain184_linear_withdrawal.rs`](../../crates/ranvier-aptos-executor/examples/chain184_linear_withdrawal.rs) requires the pinned strict-zero chain184 genesis and local fixture signer files. It rejects any other chain, root or signer addresses. It executes two fixed local system issuance calls, reconstructs the five chain184 signed setup transactions from retained setup inputs, and executes the retained payment success plus kept abort. It verifies the signed payment vector and complete outputs against independent retained #173 artifacts and requires byte-equal v7 and v9 snapshots. It then reads the sender's actual v9 sequence number, signs the direct fee-payer withdrawal on chain184, executes it, and signs a fresh account-sequence transaction repeating the same withdrawal request. It verifies success and the exact request fields, the `0x1::tao_withdraw` replay abort code 4, and that the replay emits no withdrawal request. No fixture private keys are copied to this repository or passed to a network.

The separate [`chain184_linear_receipt_replay.rs`](../../crates/ranvier-aptos-executor/examples/chain184_linear_receipt_replay.rs) needs **no keys**. It verifies the recorded signed v9 withdrawal and replay, re-executes the same pinned native VM, and compares each complete output and full v10/v11 poststate byte-for-byte. It does not separately read balances or constitute an independent VM implementation.

## Observed roots and balances

| Version | Event | State root |
| --- | --- | --- |
| 0 | strict-zero genesis | `6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26` |
| 2 | two provisional local issuances | `cf3d3d1de0e3f212aa89161397aadc8aee33cb26cab93855a855a965fafc9052` |
| 7 | five setup transactions | `9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917` |
| 9 | Alpha payment success and kept abort | `a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1` |
| 10 | new signed withdrawal | `6314e27a1a5c5e08450311ffe15c041c952021a9e60f311c29105f944bc9bba4` |
| 11 | same request rejected | `c14f754416a0e64927603cfe191227dff9d9444b3a646dd18811ace426ab6838` |

The v9 sender account sequence was **4**; the withdrawal request nonce was **0**, amount **40,000 rao**, and beneficiary `[01; 32]`. The local consumed count remained 2, cumulative amount 1,000,100,000, digest `72e29d38cc95870de36e7a8963855ff90fe7ac851e8f5608724871d3c78bbd71`; it is independently folded from the two local records, not an L1 proof. No earlier output in this local history contained a withdrawal request. The following values are native local readbacks, not an accepted reserve boundary:

| Boundary | Total supply | Coin branch | FA branch | Sender | Sponsor | Fee holding |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| v9 | 1,000,100,000 | 0 | 1,000,100,000 | 100,000 | 999,054,400 | 945,600 |
| v10 | 1,000,060,000 | 0 | 1,000,060,000 | 60,000 | 999,009,100 | 990,900 |
| v11 | 1,000,060,000 | 0 | 1,000,060,000 | 60,000 | 999,008,700 | 991,300 |

The payer/holder physical transfers were 45,300 and 400 rao respectively. The local 40,000 request remains unpaid in this isolated run; it is not a redeemable claim.

## Reconstructed local prior fee/principal observations

[`lineage-observations.json`](../../fixtures/chain184-provisional-linear/lineage-observations.json) gives the version/root, full supply, sponsor and holder balances, and metadata principal changes **after every issuance, setup and payment output**. Full BCS vectors of all five setup inputs/outputs and both payment inputs/outputs are in the same fixture directory. With zero holder balance at local genesis, through v7 total physical holder inflow was 798,800 rao, including slot principal additions 440,000 and byte principal additions 353,400 (793,400 total), with 0 removed, leaving 5,400. Through v9 inflow was 945,600, including slot 560,000 and byte 377,720 (937,720 total), with 0 removed, leaving 7,880. Principal and non-storage remainder are **not additive to the full holder inflow**. The source state is a local fixture; physical commingled balance and metadata changes alone do not authenticate a historical L1 boundary or prove that #123's distinct escrow/fee counters have these values.

Two separately executed runs of the same native program yielded identical 14 BCS artifacts; the strengthened run additionally produced the per-output JSON trace. The independently pinned retained #173 v7/v9 parents and payment outputs matched exactly. The key-free replay matched both withdrawal outputs and full v10/v11 states. No guest interpreter, cryptographic proof, published head or paid prover was used.

## Local reproduce

From `crates/ranvier-aptos-executor`, use the separately retained exact strict genesis, setup vector, #173 payment directory, and the two **local-only** private fixture key files. Output directory must not exist. Never use funded keys or point this experiment at a live chain:

```sh
cargo +1.90.0 run --locked --offline --example chain184_linear_withdrawal -- \
  "$GENESIS" "$SETUP" "$PAYMENT_DIR" "$LOCAL_SENDER_KEY" "$LOCAL_SPONSOR_KEY" "$NEW_OUTPUT_DIR"
cargo +1.90.0 run --locked --offline --example chain184_linear_receipt_replay -- historical "$NEW_OUTPUT_DIR" "$PUBLICATION_SECONDS" "$EPOCH" "$HEIGHT"
```

The extended replay was built and run locally with publication seconds `0`, epoch `1` and height `1`. It produced burn outbox root `cd6618ca5151c972c68fa165f6aa2be95d057f2fb34fd40d6b6202df6196aeb0`, equal to the independently encoded leaf from `fixtures/chain184-withdrawal-statement-reference/reference.py`, and the replay produced the empty outbox root. The complete outputs and poststates matched the retained v10 and v11 artifacts. A separate run with publication seconds `1796328000` rejected the expired signed transaction. The time `0` is a local test value, not an actual publication.

The replay's publication time, epoch and height arguments are explicit local test inputs, not authenticated L1 context. The time check rejects a parent clock after the supplied time and signed expiry at or before it. The epoch and height determine the locally computed outbox leaf; they are not inferred from native version numbers. This qualification is neither an SP1 guest nor a settlement statement, and does not authenticate a publication, accepted head, prior counters or L1 deposit history. The local prefix remains distinct from #178.

The files in `fixtures/chain184-provisional-linear` contain signed transactions, output vectors and measured trace only; **no private keys**. The large native parent snapshots are retained separately, not committed. The source uses one worker, local chain ID 184 and fee gas price 100 rao/unit; all are qualification constants, not funded policy.
