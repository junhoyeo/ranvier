// SPDX-License-Identifier: AGPL-3.0-or-later
//! Export native JMT openings from the pinned *candidate genesis*, not a funded state.
//! Usage: cargo run --example v3_genesis_jmt_export -- PARENT.bcs OUTPUT.json
use anyhow::{ensure, Context, Result};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_jellyfish_merkle::{
    node_type::{LeafNode, Node, NodeKey},
    JellyfishMerkleTree, TreeReader,
};
use aptos_storage_interface::Result as DbResult;
use aptos_types::{
    account_address::{create_derived_object_address, AccountAddress},
    state_store::{state_key::StateKey, table::TableHandle},
    transaction::Version,
};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, fs, sync::RwLock};

#[derive(serde::Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

#[derive(Default)]
struct Store(RwLock<HashMap<NodeKey, Node<StateKey>>>);
impl TreeReader<StateKey> for Store {
    fn get_node_option(&self, key: &NodeKey, _tag: &str) -> DbResult<Option<Node<StateKey>>> {
        Ok(self.0.read().unwrap().get(key).cloned())
    }
    fn get_rightmost_leaf(
        &self,
        _version: Version,
    ) -> DbResult<Option<(NodeKey, LeafNode<StateKey>)>> {
        unreachable!("not used by the native batch writer or proof reader")
    }
}
fn hex(bytes: &[u8]) -> String {
    let mut result = String::from("0x");
    for byte in bytes {
        use std::fmt::Write;
        write!(result, "{byte:02x}").unwrap();
    }
    result
}
fn row(
    tree: &JellyfishMerkleTree<'_, Store, StateKey>,
    parent: &Parent,
    root: HashValue,
    label: &str,
    key: StateKey,
) -> Result<Value> {
    let expected = parent.values.get(&key);
    let (found, proof) = tree.get_with_proof(key.hash(), 0)?;
    ensure!(
        found.as_ref().map(|(h, (k, _))| (*h, k)) == expected.map(|v| (v.hash(), &key)),
        "JMT read does not match snapshot for {label}"
    );
    proof.verify(root, key.hash(), expected)?;
    let leaf = proof.leaf();
    Ok(json!({"label": label, "exists": expected.is_some(),
        "physical_key": hex(key.encoded()),
        "persisted_state_value": expected.map(|v| bcs::to_bytes(v)).transpose()?.map(|v| hex(&v)),
        "proof": {"hasLeaf": leaf.is_some(),
            "leafKey": leaf.as_ref().map(|v| hex(v.key().as_ref())),
            "leafValueHash": leaf.as_ref().map(|v| hex(v.value_hash().as_ref())),
            "siblings": proof.siblings().iter().map(|h| hex(h.as_ref())).collect::<Vec<_>>()}}))
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: v3_genesis_jmt_export PARENT.bcs NEW_OUTPUT.json"
    );
    let bytes = fs::read(&args[0])?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e",
        "wrong v3 parent bytes"
    );
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == bytes,
        "noncanonical v3 genesis parent"
    );
    let expected_root = state_commitment(&parent.values)?;
    ensure!(
        format!("{expected_root:x}")
            == "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5",
        "wrong genesis root"
    );
    use aptos_types::on_chain_config::{FeatureFlag, Features};
    let feature_key = StateKey::on_chain_config::<Features>()?;
    let feature_bytes = parent
        .values
        .get(&feature_key)
        .context("missing feature configuration")?
        .bytes();
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(feature_bytes))
            == "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0",
        "unexpected features"
    );
    let features: Features = bcs::from_bytes(feature_bytes)?;
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        ensure!(
            !features.is_enabled(flag),
            "forbidden genesis feature enabled"
        );
    }
    let store = Store::default();
    let tree = JellyfishMerkleTree::new(&store);
    let entries: Vec<_> = parent
        .values
        .iter()
        .map(|(k, v)| (k.hash(), (v.hash(), k.clone())))
        .collect();
    let mut shard_roots = Vec::new();
    for shard in 0..16 {
        let values = entries
            .iter()
            .filter(|(key, _)| key.nibble(0) == shard)
            .map(|(key, value)| (*key, Some(value)))
            .collect();
        let (node, batch) = tree.batch_put_value_set_for_shard(shard, values, None, None, 0)?;
        store
            .0
            .write()
            .unwrap()
            .extend(batch.node_batch.into_iter().flatten());
        shard_roots.push(node);
    }
    let (root, _, batch) = tree.put_top_levels_nodes(shard_roots, None, 0)?;
    store
        .0
        .write()
        .unwrap()
        .extend(batch.node_batch.into_iter().flatten());
    ensure!(
        root == expected_root && tree.get_root_hash(0)? == expected_root,
        "native JMT root mismatch"
    );
    let owner: AccountAddress = "0xa11ce".parse()?;
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let conversion = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::coin::CoinConversionMap".parse()?,
    )?;
    let handle: TableHandle = bcs::from_bytes(
        parent
            .values
            .get(&conversion)
            .context("missing conversion map")?
            .bytes(),
    )?;
    let mut type_info = bcs::to_bytes(&AccountAddress::ONE)?;
    type_info.extend(bcs::to_bytes(&b"tao_coin".to_vec())?);
    type_info.extend(bcs::to_bytes(&b"TaoCoin".to_vec())?);
    let group = "0x1::object::ObjectGroup".parse()?;
    let metadata_key = StateKey::resource_group(&AccountAddress::TEN, &group);
    let metadata_group = parent
        .values
        .get(&metadata_key)
        .context("missing metadata object group")?
        .bytes();
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(metadata_group))
            == "108682c9927f946cbccfa026be93c2986bea65c091581f8e19512f9250753523",
        "unexpected metadata group bytes"
    );
    let members: std::collections::BTreeMap<move_core_types::language_storage::StructTag, Vec<u8>> =
        bcs::from_bytes(metadata_group)?;
    let metadata = members
        .get(
            &"0x1::fungible_asset::Metadata"
                .parse::<move_core_types::language_storage::StructTag>()?,
        )
        .context("missing Metadata member")?;
    ensure!(
        hex(metadata) == "0x0854616f20436f696e0354414f090000",
        "unexpected Metadata member"
    );
    ensure!(
        !members.contains_key(
            &"0x1::fungible_asset::DispatchFunctionStore"
                .parse::<move_core_types::language_storage::StructTag>()?
        ),
        "dispatch functions present at genesis"
    );
    let primary = create_derived_object_address(owner, AccountAddress::TEN);
    let holding_primary = create_derived_object_address(holding, AccountAddress::TEN);
    let keys = vec![
        (
            "recipient",
            StateKey::resource(&owner, &"0xa11ce::exit_recipient::ExitRecipient".parse()?)?,
        ),
        (
            "coin_store",
            StateKey::resource(
                &owner,
                &"0x1::coin::CoinStore<0x1::tao_coin::TaoCoin>".parse()?,
            )?,
        ),
        ("conversion", conversion),
        ("mapping", StateKey::table_item(&handle, &type_info)),
        ("primary", StateKey::resource_group(&primary, &group)),
        (
            "holding_primary",
            StateKey::resource_group(&holding_primary, &group),
        ),
        ("metadata", metadata_key),
    ];
    let rows = keys
        .into_iter()
        .map(|(label, key)| row(&tree, &parent, root, label, key))
        .collect::<Result<Vec<_>>>()?;
    let output = json!({"kind": "pinned-v3-candidate-genesis-only", "aptos_revision": "e33e3c1b9e8c4780b488df66fed58ee990de8b16",
        "bundle_sha3_256": "60173a813bce5f687375cd27e041c1fc3fe40016bda18ea0a866c78dde336de1",
        "parent_sha3_256": "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e",
        "root": hex(root.as_ref()), "owner": hex(owner.as_ref()), "primary": hex(primary.as_ref()),
        "holding": hex(holding.as_ref()), "holding_primary": hex(holding_primary.as_ref()),
        "conversion_handle": hex(handle.0.as_ref()),
        "metadata_member": hex(metadata),
        "metadata_member_sha3_256": hex(HashValue::sha3_256_of(metadata).as_ref()),
        "metadata_group_data": hex(metadata_group),
        "metadata_group_data_sha3_256": hex(HashValue::sha3_256_of(metadata_group).as_ref()),
        "rows": rows});
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;
    file.write_all(serde_json::to_string_pretty(&output)?.as_bytes())?;
    file.write_all(b"\n")?;
    Ok(())
}
