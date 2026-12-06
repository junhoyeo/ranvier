use anyhow::{ensure, Context, Result};
use aptos_types::{contract_event::FEE_STATEMENT_EVENT_TYPE, fee_statement::FeeStatement, transaction::TransactionOutput};
use std::{env, fs};

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().context("expected single or vector")?;
    ensure!(mode == "single" || mode == "vector", "expected single or vector");
    let expectation = args.next().context("expected present or optional")?;
    ensure!(expectation == "present" || expectation == "optional", "expected present or optional");
    let paths: Vec<_> = args.collect();
    ensure!(!paths.is_empty(), "expected at least one path");
    for path in paths {
        let bytes = fs::read(&path)?;
        let outputs: Vec<TransactionOutput> = match mode.as_str() {
            "single" => vec![bcs::from_bytes(&bytes)?],
            "vector" => bcs::from_bytes(&bytes)?,
            _ => unreachable!(),
        };
        ensure!(!outputs.is_empty(), "empty outputs: {path}");
        let encoded = match mode.as_str() {
            "single" => bcs::to_bytes(&outputs[0])?,
            "vector" => bcs::to_bytes(&outputs)?,
            _ => unreachable!(),
        };
        ensure!(encoded == bytes, "non-canonical output encoding: {path}");
        for (i, output) in outputs.iter().enumerate() {
            let mut fee: Option<FeeStatement> = None;
            for event in output.events() {
                if event.type_tag() == &*FEE_STATEMENT_EVENT_TYPE {
                    ensure!(fee.is_none(), "duplicate FeeStatement: {path} [{i}]");
                    ensure!(event.is_v2(), "FeeStatement is not V2: {path} [{i}]");
                    let decoded: FeeStatement = event.try_v2_typed(&FEE_STATEMENT_EVENT_TYPE)?.context("typed FeeStatement missing")?;
                    ensure!(bcs::to_bytes(&decoded)? == event.event_data(), "noncanonical FeeStatement");
                    ensure!(decoded.gas_used() == output.gas_used(), "FeeStatement gas_used mismatch: {path} [{i}]");
                    fee = Some(decoded);
                }
            }
            ensure!(expectation != "present" || fee.is_some(), "missing FeeStatement: {path} [{i}]");
            println!("{path} [{i}] status={:?} gas_used={} fee={fee:?}", output.status(), output.gas_used());
        }
    }
    Ok(())
}
