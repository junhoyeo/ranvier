//! Replay a native wire batch independently of the RV64 envelope checker.
use anyhow::Result;
use ranvier_aptos_executor::wire;
use ranvier_core::Mode;
use std::{env, fs};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, batch] = args.as_slice() else {
        anyhow::bail!("usage: native_batch_oracle PARENT.bcs BATCH.bcs");
    };
    println!(
        "{}",
        wire::execute(
            &fs::read(parent)?,
            &fs::read(batch)?,
            Mode::SequentialOnly,
            1
        )?
    );
    Ok(())
}
