mod verify;
mod vm_verify;
use anyhow::{anyhow, Context, Result};
use ranvier_aptos_executor::wire::execute_native;
use ranvier_core::Mode;
use std::{fs, io::Write, path::PathBuf};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let [parent, batch, output] = args.as_slice() else {
        anyhow::bail!("expected parent.bcs signed-batch.bcs new-output.bcs")
    };
    let parent = fs::read(parent)?;
    let batch = fs::read(batch)?;
    verify::require_supported_inputs(&parent, &batch)?;
    ranvier_inventory_capture::begin().map_err(|e| anyhow!(e))?;
    let native = execute_native(&parent, &batch, Mode::SequentialOnly, 1)?;
    ranvier_inventory_capture::observe_internal(
        serde_json::json!({"op":"seal","bytes":native.outputs_bcs,"root":native.final_root}),
    );
    let events = ranvier_inventory_capture::finish().map_err(|e| anyhow!(e))?;
    verify::verify(&parent, &batch, &native, &events)?;
    let mut file = fs::File::create_new(output).context("create output only after verification")?;
    file.write_all(&native.outputs_bcs)?;
    println!(
        "verified {} complete bytes, root {}",
        native.outputs_bcs.len(),
        native.final_root
    );
    Ok(())
}
