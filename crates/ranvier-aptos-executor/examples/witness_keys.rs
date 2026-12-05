// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local measurement helper: dump the keys of a sparse witness.
//! Reads the canonical BCS witness and prints every row with presence and size.
use anyhow::Result;
use ranvier_aptos_executor::authenticated_state::WitnessRow;
use std::{env, fs};

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let witness_path = args.next().expect("usage: witness_keys WITNESS.bcs");
    let bytes = fs::read(witness_path)?;
    let rows: Vec<WitnessRow> = bcs::from_bytes(&bytes)?;
    println!("rows={} bytes={}", rows.len(), bytes.len());
    for (i, row) in rows.iter().enumerate() {
        let key = format!("{:?}", row.key);
        match &row.value {
            Some(value) => {
                let hex: String = value.bytes().iter().map(|b| format!("{b:02x}")).collect();
                println!(
                    "{i:3} present len={} sha3={:x} {key}\n     {hex}",
                    value.bytes().len(),
                    aptos_crypto::HashValue::sha3_256_of(value.bytes())
                );
            }
            None => println!("{i:3} absent            {key}"),
        }
    }
    Ok(())
}
