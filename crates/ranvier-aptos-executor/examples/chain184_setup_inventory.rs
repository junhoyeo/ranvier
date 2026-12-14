// SPDX-License-Identifier: AGPL-3.0-or-later
//! Inventory all differences between canonical full-state snapshots. No authority claim.
use anyhow::{bail, ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::ObjectGroupResource,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
};
use ranvier_aptos_executor::StateSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::BTreeSet, env, fs};

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn value(key: &StateKey, v: Option<&StateValue>) -> serde_json::Value {
    let Some(v) = v else {
        return serde_json::Value::Null;
    };
    let group = match key.inner() {
        StateKeyInner::AccessPath(path) if path.is_resource_group() => {
            bcs::from_bytes::<ObjectGroupResource>(v.bytes())
                .ok()
                .map(|g| {
                    g.group
                        .iter()
                        .map(|(k, v)| {
                            json!({"tag":format!("{k:?}"),
                    "sha3":format!("{:x}", HashValue::sha3_256_of(v))})
                        })
                        .collect::<Vec<_>>()
                })
        }
        _ => None,
    };
    json!({"value_sha3":format!("{:x}", HashValue::sha3_256_of(v.bytes())),
        "metadata":format!("{:?}", v.metadata()), "group":group})
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [before_path, after_path] = args.as_slice() else {
        bail!("usage: chain184_setup_inventory BEFORE AFTER")
    };
    let b = fs::read(before_path)?;
    let a = fs::read(after_path)?;
    let before: Parent = bcs::from_bytes(&b)?;
    let after: Parent = bcs::from_bytes(&a)?;
    ensure!(
        before.tag == *b"RVAPAR01"
            && after.tag == before.tag
            && bcs::to_bytes(&before)? == b
            && bcs::to_bytes(&after)? == a,
        "noncanonical parent"
    );
    let keys: BTreeSet<_> = before.values.keys().chain(after.values.keys()).collect();
    let rows: Vec<_> = keys
        .into_iter()
        .filter_map(|k| {
            let old = before.values.get(k);
            let new = after.values.get(k);
            (old != new).then(|| {
                json!({"key_bcs_hex":hex(&bcs::to_bytes(k).unwrap()),
            "key_debug":format!("{:?}", k.inner()), "before":value(k, old), "after":value(k, new)})
            })
        })
        .collect();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"before_version":before.version,
        "after_version":after.version, "changed":rows}))?
    );
    Ok(())
}
