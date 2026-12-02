//! Compare only an abort-fee checkpoint with a separate native executor output.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    fee_statement::FeeStatement,
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress, language_storage::ModuleId, vm_status::AbortLocation,
};
use std::{env, fs};

type Checkpoint = (
    [u8; 8],
    [u8; 32],
    [u8; 32],
    AccountAddress,
    ModuleId,
    u64,
    u64,
    FeeStatement,
);

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [root, signed, checkpoint, outputs] = args.as_slice() else {
        anyhow::bail!(
            "usage: compare_abort_fee ROOT.bin SIGNED.bcs ABORT_FEE.bcs NATIVE_OUTPUTS.bcs"
        );
    };
    let (domain, parent, digest, sender, id, code, remaining, fee): Checkpoint =
        bcs::from_bytes(&fs::read(checkpoint)?)?;
    let signed = fs::read(signed)?;
    let tx = bcs::from_bytes::<SignedTransaction>(&signed)?.check_signature()?;
    ensure!(
        domain == *b"RVABFE01"
            && fs::read(root)? == parent
            && HashValue::sha3_256_of(&signed).as_ref() == &digest
            && sender == tx.sender(),
        "wrong checkpoint context"
    );
    let native: Vec<TransactionOutput> = bcs::from_bytes(&fs::read(outputs)?)?;
    let [output] = native.as_slice() else {
        anyhow::bail!("requires one native output");
    };
    ensure!(
        matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort {location: AbortLocation::Module(m), code: c, ..}) if *m == id && *c == code),
        "native abort differs"
    );
    ensure!(
        output
            .try_extract_fee_statement()?
            .context("missing native FeeStatement event")?
            == fee
            && output.gas_used() == fee.gas_used()
            && remaining.checked_add(fee.gas_used()) == Some(tx.max_gas_amount()),
        "native gas or FeeStatement differs"
    );
    println!(
        "native kept {}::{}; remaining={} fee={:?}",
        id, code, remaining, fee
    );
    Ok(())
}
