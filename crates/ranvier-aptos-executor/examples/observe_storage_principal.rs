//! Re-execute the native fixture and report storage principal changes with each fee statement.
use anyhow::{ensure, Result};
use std::{env, fs};
fn main() -> Result<()> {
    let a = env::args_os().skip(1).collect::<Vec<_>>();
    ensure!(
        a.len() == 3,
        "usage: observe_storage_principal PARENT.bcs BATCH.bcs EXPECTED_OUTPUTS.bcs"
    );
    let (transition, rows) = ranvier_aptos_executor::wire::observe_test_storage_fees(
        &fs::read(&a[0])?,
        &fs::read(&a[1])?,
    )?;
    ensure!(
        transition.outputs_bcs == fs::read(&a[2])?,
        "native replay output bytes differ"
    );
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({"parent_root":transition.parent_root,
    "outputs_digest":transition.outputs_digest,"final_root":transition.final_root,"charges":rows}))?
    );
    Ok(())
}
