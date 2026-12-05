// SPDX-License-Identifier: AGPL-3.0-or-later
//! Compare the real witness mirror with upstream BCS on supplied witness files.
use ranvier_aptos_executor::authenticated_state::{self, WitnessRow};
#[path = "../src/fast_witness.rs"]
mod fast_witness;

fn compare(input: &[u8]) -> Result<usize, String> {
    let original = bcs::from_bytes::<Vec<WitnessRow>>(input);
    let fast = fast_witness::decode(input);
    match (original, fast) {
        (Ok(original), Ok(fast)) => {
            if original.len() != fast.len() {
                return Err("row count differs".into());
            }
            for (index, (a, b)) in original.iter().zip(&fast).enumerate() {
                if a.key != b.key
                    || a.value != b.value
                    || a.proof != b.proof
                    || a.internal_children != b.internal_children
                {
                    return Err(format!("row {index} differs"));
                }
            }
            let a = bcs::to_bytes(&original).map_err(|e| e.to_string())?;
            let b = bcs::to_bytes(&fast).map_err(|e| e.to_string())?;
            if a != b || (a == input) != (b == input) {
                return Err("reserialization differs".into());
            }
            Ok(original.len())
        }
        (Err(a), Err(b)) if a == b => Ok(0),
        (Err(a), Err(b)) => Err(format!("error differs: {a:?} versus {b:?}")),
        _ => Err("acceptance differs".into()),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let names: Vec<_> = std::env::args().skip(1).collect();
    if names.is_empty() {
        return Err("supply one or more witness paths".into());
    }
    for name in names {
        let input = std::fs::read(&name)?;
        let rows = compare(&input)?;
        if rows == 0 {
            return Err(format!("{name}: witness rejected or empty").into());
        }
        let decoded = bcs::from_bytes::<Vec<WitnessRow>>(&input)?;
        if bcs::to_bytes(&decoded)? != input {
            return Err(format!("{name}: noncanonical witness").into());
        }
        for cut in [
            0,
            1,
            2,
            3,
            4,
            8,
            16,
            31,
            32,
            33,
            input.len() / 4,
            input.len() / 2,
            input.len().saturating_sub(33),
            input.len().saturating_sub(32),
            input.len().saturating_sub(1),
        ] {
            compare(&input[..cut.min(input.len())])?;
        }
        let mut trailing = input.clone();
        trailing.push(0);
        compare(&trailing)?;
        for index in [
            0,
            1,
            2,
            32,
            64,
            128,
            input.len() / 2,
            input.len().saturating_sub(1),
        ] {
            if index < input.len() {
                let mut altered = input.clone();
                altered[index] ^= 0x80;
                compare(&altered)?;
            }
        }
        println!(
            "{name}: {rows} rows, {} bytes; structural, serialization and malformed controls match",
            input.len()
        );
    }
    Ok(())
}
