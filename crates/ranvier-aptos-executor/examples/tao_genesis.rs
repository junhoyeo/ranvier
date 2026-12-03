//! Export a local test genesis. Refuses to overwrite an existing directory.
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use ranvier_aptos_executor::{state_commitment, wire::encode_parent};
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        args.len() == 2,
        "usage: tao_genesis <ranvier-test.mrb> <new export directory>"
    );
    let snapshot = tao_genesis::build(&args[0])?.to_btree_map();
    let root = state_commitment(&snapshot)?;
    let mut modules = std::collections::BTreeMap::new();
    for key in snapshot.keys() {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(id) = path.try_get_module_id() {
                *modules.entry(id.address().to_hex_literal()).or_insert(0u32) += 1;
            }
        }
    }
    let parent = encode_parent(0, snapshot)?;
    let manifest = serde_json::json!({
        "profile": "ranvier-local-test-taocoin-v1",
        "chain_id": tao_genesis::CHAIN_ID,
        "framework_bundle_sha3_256": tao_genesis::bundle_sha3()?,
        "genesis_state_root": format!("{root:x}"),
        "parent_bcs_sha3_256": format!("{:x}", HashValue::sha3_256_of(&parent)),
        "module_counts_by_address": modules,
        "native_gas_type": "0x1::tao_coin::TaoCoin",
        "decimals": 9, "base_unit": "test rao", "redeemable": false,
    });
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../move-profiles/taocoin-local-test/genesis.json"
    ))?;
    ensure!(
        manifest == expected,
        "test genesis differs from pinned manifest: {manifest}"
    );
    fs::create_dir(&args[1]).context("create a new output directory")?;
    fs::write(args[1].join("parent.bcs"), parent)?;
    let text = serde_json::to_string_pretty(&manifest)?;
    fs::write(args[1].join("genesis.json"), format!("{text}\n"))?;
    println!("{text}");
    Ok(())
}
