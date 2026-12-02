//! Add a claimed lookup to a BCS read directory. Only the guest verifies it against the selected root.
use ranvier_sp1_move_core_session::payment_state::Witnesses;
use std::{env, fs, io::Write};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [base, kind, address, key, witness, out] = args.as_slice() else {
        return Err(
            "usage: extend_witnesses BASE resource|table ADDRESS TAG|KEY_FILE WITNESS NEW_BUNDLE"
                .into(),
        );
    };
    let mut rows: Witnesses = bcs::from_bytes(&fs::read(base)?)?;
    let addr = address.parse()?;
    let proof = bcs::from_bytes(&fs::read(witness)?)?;
    let prev = match kind.as_str() {
        "resource" => rows.resources.insert((addr, key.parse()?), proof),
        "table" => rows.tables.insert((addr, fs::read(key)?), proof),
        _ => return Err("unknown key type".into()),
    };
    if prev.is_some() {
        return Err("duplicate key".into());
    }
    fs::File::create_new(out)?.write_all(&bcs::to_bytes(&rows)?)?;
    Ok(())
}
