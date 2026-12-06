use anyhow::{Context, Result};
use aptos_types::transaction::TransactionOutput;
use std::{env, fs};

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().context("expected single or vector")?;
    for path in args {
        let bytes = fs::read(&path)?;
        let outputs: Vec<TransactionOutput> = match mode.as_str() {
            "single" => vec![bcs::from_bytes(&bytes)?],
            "vector" => bcs::from_bytes(&bytes)?,
            _ => anyhow::bail!("expected single or vector"),
        };
        let encoded = match mode.as_str() {
            "single" => bcs::to_bytes(&outputs[0])?,
            "vector" => bcs::to_bytes(&outputs)?,
            _ => unreachable!(),
        };
        anyhow::ensure!(encoded == bytes, "non-canonical output encoding: {path}");
        for (i, output) in outputs.iter().enumerate() {
            println!("{path} [{i}] status={:?} gas_used={} fee={:?}", output.status(), output.gas_used(), output.try_extract_fee_statement()?);
            for event in output.events() {
                println!("  event_type={:?}", event.type_tag());
            }
        }
    }
    Ok(())
}
