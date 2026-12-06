// SPDX-License-Identifier: AGPL-3.0-or-later
//! Offline decoding of retained native outputs, not a proof of execution.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{SignedTransaction, TransactionOutput};
use ranvier_aptos_executor::strict_fee_statement;
use std::fs;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [outputs_path, signed_path, expected_sha3, expected_signed_sha3] = args.as_slice() else {
        anyhow::bail!("usage: v3_diagnostic_fee_decode OUTPUTS_BCS SIGNED_BCS EXPECTED_OUTPUT_SHA3_HEX EXPECTED_SIGNED_SHA3_HEX");
    };
    let bytes = fs::read(outputs_path)?;
    let digest = format!("{:x}", HashValue::sha3_256_of(&bytes));
    ensure!(digest == expected_sha3.to_string_lossy().to_lowercase(), "output digest mismatch");
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&bytes).context("decode outputs")?;
    ensure!(bcs::to_bytes(&outputs)? == bytes, "noncanonical outputs");
    let signed_bytes = fs::read(signed_path)?;
    let signed_digest = format!("{:x}", HashValue::sha3_256_of(&signed_bytes));
    ensure!(signed_digest == expected_signed_sha3.to_string_lossy().to_lowercase(), "signed digest mismatch");
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes).context("decode signed transactions")?;
    ensure!(bcs::to_bytes(&txs)? == signed_bytes && txs.len() == outputs.len() && !txs.is_empty(), "invalid signed vector");
    let mut rows = Vec::new();
    for (index, (tx, output)) in txs.iter().zip(&outputs).enumerate() {
        tx.verify_signature().map_err(|_| anyhow::anyhow!("invalid signature at {index}"))?;
        let fee = strict_fee_statement::extract(output)?;
        rows.push(serde_json::json!({"index":index,"gas_unit_price":tx.gas_unit_price(),
            "gas_used":fee.gas_used(),"execution_gas_used":fee.execution_gas_used(),
            "io_gas_used":fee.io_gas_used(),"storage_fee_used":fee.storage_fee_used(),
            "storage_fee_refund":fee.storage_fee_refund()}));
    }
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({"outputs_sha3":digest,
        "signed_sha3":signed_digest,
        "diagnostic_only":true,"transactions":rows}))?);
    Ok(())
}
