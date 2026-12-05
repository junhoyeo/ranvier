//! Typed inventory of the retained local issuance output. Not a proof or authority audit.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::ObjectGroupResource, state_store::state_key::inner::StateKeyInner,
    transaction::TransactionOutput, write_set::TransactionWrite,
};
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
};

const OUTPUTS_SHA3: &str = "26f366ddb91bd36fb78ff6c18d30c92c6fd9f5978326ded5b9928fc8aab72f52";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn inventory(bytes: &[u8]) -> Result<Value> {
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(bytes)) == OUTPUTS_SHA3,
        "wrong issuance output digest"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(bytes)?;
    ensure!(
        outputs.len() == 2 && bcs::to_bytes(&outputs)? == bytes,
        "noncanonical or wrong output count"
    );
    let mut result = Vec::new();
    for (index, output) in outputs.iter().enumerate() {
        let mut writes = Vec::new();
        for (key, op) in output.write_set().write_op_iter() {
            let (kind, path, members) = match key.inner() {
                StateKeyInner::AccessPath(path) => {
                    let group = if path.is_resource_group() {
                        match op.bytes() {
                            Some(bytes) => {
                                let value: ObjectGroupResource =
                                    bcs::from_bytes(bytes).context("invalid resource group")?;
                                Some(
                                    value
                                        .group
                                        .keys()
                                        .map(|tag| format!("{tag:?}"))
                                        .collect::<Vec<_>>(),
                                )
                            }
                            None => None,
                        }
                    } else {
                        None
                    };
                    ("access_path", format!("{path:?}"), group)
                }
                StateKeyInner::TableItem { .. } => {
                    ("table_item", format!("{:?}", key.inner()), None)
                }
                StateKeyInner::Raw(_) => ("raw", format!("{:?}", key.inner()), None),
            };
            writes.push(
                json!({"key_bcs_hex": hex(&bcs::to_bytes(key)?), "key_kind": kind,
                "key_debug": path, "op": format!("{:?}", op.write_op_kind()),
                "value_sha3": op.bytes().map(|b| format!("{:x}", HashValue::sha3_256_of(b))),
                "resource_group_members": members}),
            );
        }
        let events: Vec<_> = output.events().iter().map(|event| json!({
            "type_tag": format!("{:?}", event.type_tag()),
            "event_bcs_sha3": format!("{:x}", HashValue::sha3_256_of(&bcs::to_bytes(event).expect("event encoding"))),
            "data_sha3": format!("{:x}", HashValue::sha3_256_of(event.event_data())),
        })).collect();
        result.push(
            json!({"index": index, "status": format!("{:?}", output.status()),
            "gas_used": output.gas_used(), "events": events, "writes": writes}),
        );
    }
    Ok(
        json!({"scope": "local typed output observation, not proof or general authority",
        "outputs_sha3": OUTPUTS_SHA3, "outputs": result}),
    )
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        anyhow::bail!("usage: fresh_issuance_typed_inventory OUTPUTS_BCS NEW_JSON")
    };
    let observed = inventory(&fs::read(input)?)?;
    let mut dest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    dest.write_all(&serde_json::to_vec_pretty(&observed)?)?;
    dest.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_empty_or_modified_input() {
        assert!(inventory(&[]).is_err());
        let bytes =
            include_bytes!("../../../fixtures/chain184-fresh-issuance-sparse/issuance-outputs.bcs");
        let mut changed = bytes.to_vec();
        changed[0] ^= 1;
        assert!(inventory(&changed).is_err());
        let report = inventory(bytes).unwrap();
        assert_eq!(report["outputs"].as_array().unwrap().len(), 2);
    }
}
