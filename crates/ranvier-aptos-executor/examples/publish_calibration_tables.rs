// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inspect compiled module table counts for local calibration.
use anyhow::Result;
use move_binary_format::CompiledModule;
use std::{env, fs};

fn main() -> Result<()> {
    let path = env::args().nth(1).expect("expected module path");
    let bytes = fs::read(path)?;
    let module = CompiledModule::deserialize(&bytes)?;
    let instructions: usize = module
        .function_defs
        .iter()
        .filter_map(|f| f.code.as_ref())
        .map(|c| c.code.len())
        .sum();
    println!(
        "module={} bytes={} function_defs={} function_handles={} signatures={} instructions={}",
        module.self_id(),
        bytes.len(),
        module.function_defs.len(),
        module.function_handles.len(),
        module.signatures.len(),
        instructions
    );
    Ok(())
}
