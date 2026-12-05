//! Replay legacy #108 fixture outputs into an independent accounting reserve.
//! This does not turn the legacy burn/mint profile into a funded chain.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use ranvier_aptos_executor::{
    apply_outputs,
    fee_allocation::{reconcile, AllocationState},
    StateSnapshot,
};
use std::{env, fs, path::PathBuf};
#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
#[derive(serde::Deserialize)]
struct Batch {
    tag: [u8; 8],
    build_identity: String,
    chain_id: u8,
    parent_version: u64,
    parent_root: HashValue,
    transactions: Vec<Vec<u8>>,
}
fn main() -> Result<()> {
    let dir = PathBuf::from(
        env::args_os()
            .nth(1)
            .context("usage: reconcile_fee_fixture EXPORTED_FIXTURE")?,
    );
    run(dir)
}

pub fn run(dir: PathBuf) -> Result<()> {
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../fixtures/tao-sponsored/storage-principal.json"
    ))?;
    let mut accounting = AllocationState::default();
    let mut running_state: Option<StateSnapshot> = None;
    let mut count = 0;
    for (name, p, b, o) in [
        ("setup", "genesis.bcs", "setup.bcs", "setup.outputs.bcs"),
        ("payment", "parent.bcs", "batch.bcs", "outputs.bcs"),
        (
            "refund",
            "final.bcs",
            "refund/batch.bcs",
            "refund/outputs.bcs",
        ),
    ] {
        let parent_bytes = fs::read(dir.join(p))?;
        let batch_bytes = fs::read(dir.join(b))?;
        let outputs_bytes = fs::read(dir.join(o))?;
        let parent: Parent = bcs::from_bytes(&parent_bytes)?;
        let batch: Batch = bcs::from_bytes(&batch_bytes)?;
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(&outputs_bytes)?;
        ensure!(
            parent.tag == *b"RVAPAR01" && batch.tag == *b"RVRBAT01",
            "wrong fixture tags"
        );
        ensure!(
            !batch.build_identity.is_empty() && batch.chain_id > 1,
            "invalid fixture domain"
        );
        ensure!(
            batch.parent_version == parent.version
                && batch.parent_root == ranvier_aptos_executor::state_commitment(&parent.values)?,
            "wrong batch parent"
        );
        let (transition, observations) =
            ranvier_aptos_executor::wire::observe_test_storage_fees(&parent_bytes, &batch_bytes)?;
        ensure!(
            transition.outputs_bcs == outputs_bytes,
            "native replay output mismatch"
        );
        ensure!(
            serde_json::json!({"charges":observations,"parent_root":transition.parent_root,"final_root":transition.final_root,"outputs_digest":transition.outputs_digest})
                == expected[name],
            "fixture observation mismatch"
        );
        ensure!(
            batch.transactions.len() == outputs.len(),
            "output count mismatch"
        );
        if let Some(previous) = running_state.as_ref() {
            ensure!(*previous == parent.values, "non-contiguous parent state");
        }
        let mut state = parent.values;
        for (raw, output) in batch.transactions.iter().zip(&outputs) {
            let txn: SignedTransaction = bcs::from_bytes(raw)?;
            let mut corrupt_holding = accounting.clone();
            corrupt_holding.holding_rao = corrupt_holding.holding_rao.checked_add(1).unwrap();
            ensure!(
                reconcile(&corrupt_holding, &state, &txn, output).is_err(),
                "accepted incorrect old holding"
            );
            if !accounting.tracked.is_empty() {
                let mut untracked = accounting.clone();
                let key = untracked.tracked.keys().next().unwrap().clone();
                untracked.tracked.remove(&key);
                ensure!(
                    reconcile(&untracked, &state, &txn, output).is_err(),
                    "accepted untracked principal"
                );
            }
            if output
                .try_extract_fee_statement()?
                .context("no fee")?
                .storage_fee_refund()
                != 0
            {
                let mut short = accounting.clone();
                short.escrow_rao = 0;
                ensure!(
                    reconcile(&short, &state, &txn, output).is_err(),
                    "accepted insufficient prior escrow"
                );
            }
            if count == 0 {
                use aptos_types::{contract_event::ContractEvent, fee_statement::FeeStatement};
                let statement = output.try_extract_fee_statement()?.context("no fee")?;
                let tag: move_core_types::language_storage::TypeTag =
                    "0x1::transaction_fee::FeeStatement".parse()?;
                let mut events = output.events().to_vec();
                let position = events
                    .iter()
                    .position(|event| event.type_tag() == &tag)
                    .context("no fee event")?;
                let wrong = FeeStatement::new(
                    statement.gas_used(),
                    statement.execution_gas_used(),
                    statement.io_gas_used(),
                    statement.storage_fee_used() + 1,
                    statement.storage_fee_refund(),
                );
                events[position] = ContractEvent::new_v2(tag, bcs::to_bytes(&wrong)?)?;
                let mismatch = TransactionOutput::new(
                    output.write_set().clone(),
                    events,
                    output.gas_used(),
                    output.status().clone(),
                    output.auxiliary_data().clone(),
                );
                ensure!(
                    reconcile(&accounting, &state, &txn, &mismatch).is_err(),
                    "accepted mismatched storage fee"
                );
            }
            let next = reconcile(&accounting, &state, &txn, output)
                .with_context(|| format!("{name} transaction {count}"))?;
            println!("{name} tx={count} gross={} storage={} refund={} holding={} earned={} escrow={} slots={}", output.gas_used()*txn.gas_unit_price(), output.try_extract_fee_statement()?.context("no fee")?.storage_fee_used(), output.try_extract_fee_statement()?.context("no fee")?.storage_fee_refund(),next.holding_rao,next.earned_rao,next.escrow_rao,next.tracked.len());
            apply_outputs(&mut state, std::slice::from_ref(output));
            accounting = next;
            count += 1;
        }
        running_state = Some(state);
    }
    ensure!(count == 10, "expected ten kept outputs");
    ensure!(
        (
            accounting.holding_rao,
            accounting.earned_rao,
            accounting.escrow_rao,
            accounting.deposited_rao,
            accounting.refunded_rao,
            accounting.tracked.len()
        ) == (967_360, 9_880, 957_480, 1_164_720, 207_240, 14),
        "unexpected independently accumulated reserve"
    );
    println!(
        "FINAL accounting-only holding={} earned={} escrow={} deposited={} refunded={} tracked={}",
        accounting.holding_rao,
        accounting.earned_rao,
        accounting.escrow_rao,
        accounting.deposited_rao,
        accounting.refunded_rao,
        accounting.tracked.len()
    );
    Ok(())
}
