//! Export an inclusion witness for one module in a canonical native parent.
mod read_witness;
use anyhow::Result;
use aptos_types::state_store::state_key::StateKey;
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, expected_root, module, output] = args.as_slice() else {
        anyhow::bail!(
            "usage: module_read_witness PARENT.bcs ROOT_HEX ADDRESS::MODULE NEW_WITNESS.bcs"
        );
    };
    let (_, witness) =
        read_witness::make(parent, expected_root, StateKey::module_id(&module.parse()?))?;
    fs::File::create_new(output)?.write_all(&witness)?;
    Ok(())
}
