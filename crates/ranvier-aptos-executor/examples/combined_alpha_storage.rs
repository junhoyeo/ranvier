//! Local observation of storage deposits in the actual signed Alpha run. Not an escrow proof.
use anyhow::{ensure, Context, Result};
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use ranvier_aptos_executor::{apply_outputs, state_commitment, StateSnapshot};
use std::fs;
#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
#[path = "support/combined_alpha_storage_principal.rs"]
mod principal;
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    ensure!(args.len() == 3, "expected parent transactions outputs");
    let parent: Parent = bcs::from_bytes(&fs::read(&args[0])?)?;
    ensure!(parent.tag == *b"RVAPAR01", "wrong parent");
    let mut state = parent.values;
    let tx: Vec<SignedTransaction> = bcs::from_bytes(&fs::read(&args[1])?)?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&fs::read(&args[2])?)?;
    ensure!(tx.len() == outputs.len(), "mismatched counts");
    for (i, (t, o)) in tx.iter().zip(&outputs).enumerate() {
        let changes = principal::storage_principal(&state, o);
        let fee = o.try_extract_fee_statement()?.context("missing fee")?;
        let added = changes.slot.added_rao + changes.bytes.added_rao;
        let removed = changes.slot.removed_rao + changes.bytes.removed_rao;
        let gross = u128::from(fee.gas_used()) * u128::from(t.gas_unit_price());
        ensure!(
            added == u128::from(fee.storage_fee_used()),
            "storage charge mismatch at {i}"
        );
        ensure!(
            removed == u128::from(fee.storage_fee_refund()),
            "refund mismatch at {i}"
        );
        ensure!(added <= gross, "gross below storage at {i}");
        println!(
            "{}",
            serde_json::json!({"version_before":parent.version+i as u64,"slot":changes.slot,"bytes":changes.bytes,"gross_rao":gross,"storage_fee_used":fee.storage_fee_used(),"refund":fee.storage_fee_refund(),"status":format!("{:?}",o.status())})
        );
        apply_outputs(&mut state, std::slice::from_ref(o));
    }
    println!("root={:x}", state_commitment(&state)?);
    Ok(())
}
