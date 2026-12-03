# Sponsored Alpha payment on local TaoCoin genesis

This qualification uses a real `TransactionAuthenticator::FeePayer` and the pinned VM. Test Alpha is a separate nine-decimal coin, not a bridge claim. The fixture mints 100 **raw Alpha units** at publication and destroys its mint capability. The production `payment_vault.move` is compiled without modification. No transaction leaves the local process and there are no wallet credentials or redeemable assets.

## Run

Build the [local framework](../../move-profiles/taocoin-local-test/README.md) first. Both `PACKAGE` and `EXPORT` below must be new directories. Put `PACKAGE` next to `aptos-framework`; the temporary manifest uses a relative path so the published metadata does not depend on the user's home directory. The fixture compiles the test package with the pinned compiler; it does not need a second Aptos CLI.

```sh
# From the repository root. Use an existing compatible CARGO_TARGET_DIR if available.
FRAMEWORK=/tmp/ranvier-taocoin-test
PACKAGE="$FRAMEWORK/aptos-move/framework/sponsor-qualification"
EXPORT=/tmp/ranvier-sponsored-export
(cd crates/ranvier-aptos-executor && cargo +1.90.0 run --locked --example tao_sponsored -- \
    "$FRAMEWORK/ranvier-test.mrb" "$PACKAGE" "$EXPORT")
cargo +1.90.0 build --locked -p ranvier-node --features aptos-backend --bin ranvier-native-ledger
python3 fixtures/tao-sponsored/verify_restart.py \
    "${CARGO_TARGET_DIR:-target}/debug/ranvier-native-ledger" "$EXPORT"
```

## What must agree

Only the sponsor receives the genesis fixture allocation. It also sponsors package publication, provider registration, vault creation, deposit and grant issuance. The owner and provider sign their own setup transactions. The agent holds neither a funded gas store nor custody of the service asset. The grant allows payments to the provider from the owner's Alpha vault. Both the TaoCoin and paired FA metadata at `0xa` are checked before any fee is attributed to the sponsor; each actor is checked for absence of a legacy AptosCoin store.

1. The agent signs a payment for 17 raw Alpha using nonce 0. The sponsor signs the same transaction as fee payer. The provider receives 17, vault and remaining budget decrease to 83, and one `PaymentExecuted` event is emitted.
2. With fresh nonce 1 the agent tries to pay 84. The VM keeps the budget abort (204). The provider balance, vault, grant, consumed nonces and receipt count are unchanged. The write-set check allows only the agent's protocol account, sponsor's gas store and gas metadata group. Agent sequence advances; sponsor sequence does not.
3. For each transaction the exact sponsor debit in rao equals `FeeStatement.gas_used() * signed gas_unit_price - FeeStatement.storage_fee_refund()`. The storage charge is already in total gas used. Both sampled transactions debit the sponsor and have zero storage refund. The example uses signed arithmetic and explicitly requires a positive debit for these two cases. This two-payment window does not cover a net credit. The separate optional workload below qualifies an actual storage refund larger than the charge. The local test policy extinguishes the net charge; it is not L1 revenue or a promise of a funded refund. An Alpha payment or policy abort cannot mint a withdrawal entitlement.
4. The single-worker run and two-worker Block-STM run must produce identical full output BCS, state and roots. The verifier starts a local SQLite ledger at the pinned version-zero root with the TaoCoin execution-spec domain, submits both setup and payment windows, then uses separate processes to read the complete state and replay the request. Both SQLite output vectors and both full snapshots must match serial execution byte for byte.

`evidence.json` retains the pre-rename candidate. `evidence-renamed-genesis.json` pins the observed readback, raw fixture file hashes (SHA3-256) and root for this exact local profile. It is compared against a fresh execution, not loaded as VM results.

`setup.bcs` and `batch.bcs` are tagged for the TaoCoin execution spec, not interchangeable with legacy Aptos batches. `readback.json` contains the execution-spec and fee-policy IDs, measured balances, raw fees and sequence numbers. The exported BCS files are local test inputs/outputs, not an authenticated state proof, public-network transaction request, or bridge deposit. Do not reuse any test key on a funded network.

## Optional separate success and abort windows

Append `--split` to the example command. `EXPORT/split/success.bcs` is the single success anchored to the original `EXPORT/parent.bcs` (version 5). `EXPORT/split/abort.bcs` is anchored to `EXPORT/split/success.post.bcs` (version 6). For each window, the example **re-executes** its signed transaction as a one-item block with the serial native VM; it never slices the combined outputs. The resulting full output vectors and complete post-state snapshots are named `{success,abort}.outputs.bcs` and `{success,abort}.post.bcs`. `windows.json` records all three versions and roots. The combined batch and its existing oracle remain unchanged.

With the exported `split/` directory present, run the three native roles on loopback. The ledger admin binary must be beside the service binary:

```sh
python3 tools/taocoin_http_acceptance.py /path/to/ranvier-native-http /path/to/EXPORT
```

The verifier initializes a fresh temporary database from the pinned branded genesis, submits setup and success through the roles, stops all roles, and retries success with only the coordinator running. It then starts the workers, commits the kept abort, and restarts the coordinator alone to retry both receipts. It checks output bytes and complete SQLite snapshot bytes against the independent serial export for each commit. Role and client keys are generated only for this local test.

## Optional storage refund

Append `--refund` to **both** commands that run the example and the Python verifier. Use fresh paths. This publishes a separate fixture package *after* the two-payment oracle, at the same post-payment state. The agent creates a single resource containing exactly 4,096 bytes, then deletes it. The sponsor signs and pays for both transactions. Deletion uses the live minimum gas price, or one rao if the minimum is zero. Neither the gas schedule nor VM features are modified.

The test reads the resource's persisted native storage deposit, checks that deletion removed it, and compares the actual refund in `FeeStatement` with that deposit. It requires a **negative signed net fee** for deletion and a matching increase in the sponsor's TaoCoin primary store. A write whitelist excludes Alpha changes; the separate vault view independently confirms that the provider balance, custody, grant, receipt count and nonces are unchanged. SQLite replays the extra three transactions and reopens the post-refund state. The actual results are under `EXPORT/refund/`; they are not mixed into the two-payment oracle. In the pinned run, the 4 KiB slot held a deposit of 207,240 rao. Deletion cost 5 gas units at the schedule minimum of 100 rao/unit. The signed net fee was `500 - 207240 = -206740` rao; the sponsor’s balance increased by 206,740 rao. This is the test framework's excess-refund mint path, not a funded reserve or an L1 entitlement.

## Optional admission and agent-owned Alpha cases

Append `--admission` to the example command. The companion forks the original post-payment state in memory, without changing the baseline or refund workload. The provider transfers its 17 raw Alpha to the agent. The agent funds its own vault with 12, retains five in its wallet, and authorizes itself to pay the provider. The agent has zero TaoCoin. All setup transactions use the normal native VM; no raw state is patched.

Three runs use the **same signed payment** for seven raw Alpha:

| Fee payer at admission | VM output | Effect of payment |
| --- | --- | --- |
| Funded, current key | `Keep(Success)` | Agent vault 12 → 5, agent wallet stays 5, provider 0 → 7. Original owner vault stays 83. Sponsor pays 43,500 rao. |
| After a normal transfer leaves the payer 949,200 rao | `Discard(INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE)` | Below the signed maximum charge of 50,000,000 rao. No effects. |
| After successful rotation to a different synthetic key | `Discard(INVALID_AUTH_KEY)` | The original signatures still verify, but the fee-payer key no longer authorizes the account. No effects. |

Each discard requires zero gas, no fee statement, writes or events, unchanged agent and sponsor sequences and balances, and an identical full state map. These comparisons start **after** the branch setup transaction. Setup itself pays fees and advances its sender sequence. Each single-transaction output must match byte for byte in serial and two-worker Block-STM execution. `EXPORT/admission` contains the signed payment, pinned parents and batches, complete native output vectors, the successful post-state, and `readback.json` with all four wallet balances and both vault balances. This is local native-VM evidence; it does not test mempool policy, consensus, proof verification, or a live network.

## Full TaoCoin supply, not just the sponsor store

`coin::supply<TaoCoin>()` includes **both** the `Coin<TaoCoin>` supply and the paired FA supply at `0xa`. At the pinned test genesis the two Move views return 100,000,000 and 1,000,000,000 rao, respectively, for 1,100,000,000 total. The genesis builder also creates a test validator with 100,000,000 raw stake. Neither form of TaoCoin is AptosCoin; neither backs a claim on L1. Counting only the sponsor or the paired FA would understate the test supply. In a backed profile the verifier must bind the full supply to the accepted state and read it as zero at genesis, including any stake.

After generating the signed fixture with `--split --refund`, compare the actual framework view results to the recorded rows:

```sh
(cd crates/ranvier-aptos-executor && cargo +1.90.0 run --locked --example tao_supply_readback -- \
    "$EXPORT/genesis.bcs" "$EXPORT/parent.bcs" "$EXPORT/split/success.post.bcs" \
    "$EXPORT/split/abort.post.bcs" "$EXPORT/refund/final.bcs") > /tmp/ranvier-tao-supply.jsonl
diff -u fixtures/tao-sponsored/total-supply.jsonl /tmp/ranvier-tao-supply.jsonl
```

The v5→v6 and v6→v7 supply decreases are 146,100 and 700 rao, the two sponsor fees. The v7→v10 decrease is 72,860 rao: the three signed charges `71,500 + 208,100 − 206,740`. This is the historical **test burn/refund** policy, not a qualified funded fee policy. These snapshot readbacks do not authorize minting or withdrawals.
