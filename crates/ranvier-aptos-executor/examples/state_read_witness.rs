//! Export a typed resource or table read under a pinned native parent root.
#[path = "read_witness/lookup.rs"]
mod read_witness;
// Share the wire enum without adding the SP1 guest dependency graph to the native crate.
#[path = "../../../proofs/authenticated-module-read/src/read_witness.rs"]
mod wire;
use anyhow::Result;
use aptos_types::state_store::{state_key::StateKey, table::TableHandle};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use std::{env, fs, io::Write};
use wire::StateReadWitness;

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, kind, address, argument, output] = args.as_slice() else {
        anyhow::bail!("usage: state_read_witness PARENT ROOT resource|group ADDRESS STRUCT_TAG OUT | PARENT ROOT table HANDLE KEY_BCS_FILE OUT");
    };
    let address = address.parse::<AccountAddress>()?;
    let key = match kind.as_str() {
        "resource" => StateKey::resource(&address, &argument.parse::<StructTag>()?)?,
        "group" => StateKey::resource_group(&address, &argument.parse::<StructTag>()?),
        "table" => StateKey::table_item(&TableHandle(address), &fs::read(argument)?),
        _ => anyhow::bail!("expected resource, group or table"),
    };
    let (value, proof) = read_witness::lookup(parent, root, key)?;
    let siblings = read_witness::hashes(&proof);
    let depth = siblings.len();
    let (kind, witness) = match value {
        Some(v) => (
            "present",
            StateReadWitness::Present(bcs::to_bytes(&v)?, siblings),
        ),
        None => {
            let neighbor = proof
                .leaf()
                .map(|l| (*l.key().as_ref(), *l.value_hash().as_ref()));
            let kind = if neighbor.is_some() {
                "absent: neighbor"
            } else {
                "absent: empty"
            };
            (kind, StateReadWitness::Absent(neighbor, siblings))
        }
    };
    let encoded = bcs::to_bytes(&witness)?;
    fs::File::create_new(output)?.write_all(&encoded)?;
    println!("{kind}, {} siblings, {} bytes", depth, encoded.len());
    Ok(())
}
