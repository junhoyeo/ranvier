// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only inventory of the retained local #222 v3 genesis snapshot.
//! Not an admission check, proof of authority absence, or live-chain claim.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    access_path::Path as AccessPathKind,
    account_config::{FungibleStoreResource, ObjectGroupResource, TypeInfoResource},
    chain_id::ChainId,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        table::TableHandle,
    },
};
use move_binary_format::CompiledModule;
use move_core_types::{
    account_address::AccountAddress, language_storage::StructTag, move_resource::MoveStructType,
};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::{Deserialize, Serialize};
use std::{env, fs};

#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

const EXPECTED_PARENT_SHA3: &str =
    "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e";
const EXPECTED_ROOT: &str = "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5";

#[derive(Deserialize)]
struct Metadata {
    name: String,
    symbol: String,
    decimals: u8,
    icon_uri: String,
    project_uri: String,
}
#[derive(Deserialize)]
struct CoinInfo {
    name: Vec<u8>,
    symbol: Vec<u8>,
    decimals: u8,
    supply: Option<OptionalAggregator>,
}
#[derive(Deserialize)]
struct OptionalAggregator {
    aggregator: Option<Aggregator>,
    integer: Option<Integer>,
}
#[derive(Deserialize)]
struct Aggregator {
    handle: AccountAddress,
    key: AccountAddress,
    limit: u128,
}
#[derive(Deserialize)]
struct Integer {
    value: u128,
    limit: u128,
}

fn hash(bytes: &[u8]) -> String {
    format!("{:x}", HashValue::sha3_256_of(bytes))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().collect();
    ensure!(
        args.len() == 2,
        "usage: v3_genesis_alpha_inventory <parent.bcs>"
    );
    let bytes = fs::read(&args[1])?;
    ensure!(hash(&bytes) == EXPECTED_PARENT_SHA3, "wrong parent bytes");
    let snapshot: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        snapshot.tag == *b"RVAPAR01" && snapshot.version == 0 && bcs::to_bytes(&snapshot)? == bytes,
        "invalid parent encoding"
    );
    let root = state_commitment(&snapshot.values)?;
    ensure!(format!("{root:x}") == EXPECTED_ROOT, "wrong root");
    let chain_value = snapshot
        .values
        .get(&StateKey::on_chain_config::<ChainId>()?)
        .context("missing chain ID")?;
    let chain: ChainId = bcs::from_bytes(chain_value.bytes())?;
    ensure!(chain.id() == 184, "wrong chain ID");
    let rows = snapshot.values;
    println!(
        "parent_sha3={} root={} chain=184 version=0 rows={}",
        EXPECTED_PARENT_SHA3,
        EXPECTED_ROOT,
        rows.len()
    );
    let group_tag: StructTag = ObjectGroupResource::struct_tag();
    let metadata_tag: StructTag = "0x1::fungible_asset::Metadata".parse()?;
    let pair_tag: StructTag = "0x1::coin::PairedCoinType".parse()?;
    let store_tag = FungibleStoreResource::struct_tag();
    let conversion_tag: StructTag = "0x1::coin::CoinConversionMap".parse()?;
    let mut conversion_handle: Option<TableHandle> = None;
    let mut counts = [0usize; 5];
    let mut pairs = Vec::new();
    for (key, value) in &rows {
        let key_hash = hash(&bcs::to_bytes(key)?);
        let value_hash = hash(value.bytes());
        match key.inner() {
            StateKeyInner::AccessPath(ap) => {
                let path: AccessPathKind =
                    bcs::from_bytes(&ap.path).context("invalid access path")?;
                match path {
                    AccessPathKind::Code(id) => {
                        counts[0] += 1;
                        let module = CompiledModule::deserialize(value.bytes())
                            .context("invalid module bytecode")?;
                        ensure!(
                            module.self_id() == id && id.address() == &ap.address,
                            "module identity mismatch"
                        );
                        println!(
                            "module address={} id={} key_sha3={} value_sha3={}",
                            ap.address, id, key_hash, value_hash
                        );
                    }
                    AccessPathKind::Resource(tag) => {
                        counts[1] += 1;
                        println!(
                            "resource address={} tag={} key_sha3={} value_sha3={}",
                            ap.address,
                            tag.to_canonical_string(),
                            key_hash,
                            value_hash
                        );
                        if tag == conversion_tag {
                            ensure!(
                                ap.address == AccountAddress::ONE && conversion_handle.is_none(),
                                "invalid conversion map owner or duplicate"
                            );
                            conversion_handle = Some(bcs::from_bytes(value.bytes())?);
                        }
                        if tag.address == AccountAddress::ONE
                            && tag.module.as_str() == "coin"
                            && tag.name.as_str() == "CoinInfo"
                        {
                            let info: CoinInfo = bcs::from_bytes(value.bytes())?;
                            let form = match info.supply {
                                None => "untracked",
                                Some(OptionalAggregator {
                                    aggregator: Some(a),
                                    integer: None,
                                }) => {
                                    let state_key = StateKey::table_item(
                                        &TableHandle(a.handle),
                                        a.key.as_ref(),
                                    );
                                    let cell = rows
                                        .get(&state_key)
                                        .context("missing aggregator supply cell")?;
                                    let supply: u128 = bcs::from_bytes(cell.bytes())?;
                                    ensure!(supply <= a.limit, "aggregator exceeds limit");
                                    println!(
                                        "coin_aggregator handle={} key={} limit={} value={}",
                                        a.handle, a.key, a.limit, supply
                                    );
                                    "aggregator"
                                }
                                Some(OptionalAggregator {
                                    aggregator: None,
                                    integer: Some(i),
                                }) => {
                                    println!("coin_integer value={} limit={}", i.value, i.limit);
                                    "integer"
                                }
                                _ => anyhow::bail!("invalid coin supply representation"),
                            };
                            println!("coin_info address={} type={} name={:?} symbol={:?} decimals={} supply={}", ap.address, tag.to_canonical_string(), String::from_utf8(info.name)?, String::from_utf8(info.symbol)?, info.decimals, form);
                        }
                    }
                    AccessPathKind::ResourceGroup(tag) => {
                        counts[2] += 1;
                        // Aptos resource groups serialize as a StructTag-to-BCS map.
                        // List members even for non-ObjectGroup types; their values
                        // remain opaque unless a known member is decoded below.
                        let group: ObjectGroupResource = bcs::from_bytes(value.bytes())?;
                        if tag != group_tag {
                            println!(
                                "non_object_group address={} tag={} member_values_opaque=true",
                                ap.address,
                                tag.to_canonical_string()
                            );
                        }
                        println!(
                            "group address={} tag={} members={} key_sha3={} value_sha3={}",
                            ap.address,
                            tag.to_canonical_string(),
                            group.group.len(),
                            key_hash,
                            value_hash
                        );
                        for (member, data) in &group.group {
                            println!(
                                "member address={} tag={} value_sha3={}",
                                ap.address,
                                member.to_canonical_string(),
                                hash(data)
                            );
                            if member == &metadata_tag {
                                let m: Metadata = bcs::from_bytes(data)?;
                                println!("fa_metadata address={} name={:?} symbol={:?} decimals={} icon_sha3={} uri_sha3={}", ap.address, m.name, m.symbol, m.decimals, hash(m.icon_uri.as_bytes()), hash(m.project_uri.as_bytes()));
                            }
                            if member == &store_tag {
                                let store: FungibleStoreResource = bcs::from_bytes(data)?;
                                println!(
                                    "fa_store address={} metadata={} balance={} frozen={}",
                                    ap.address, store.metadata, store.balance, store.frozen
                                );
                            }
                            if member == &pair_tag {
                                let pair: TypeInfoResource = bcs::from_bytes(data)?;
                                println!(
                                    "reverse_pair metadata={} coin={}::{}::{}",
                                    ap.address,
                                    pair.account_address,
                                    String::from_utf8(pair.module_name.clone())?,
                                    String::from_utf8(pair.struct_name.clone())?
                                );
                                pairs.push((ap.address, pair));
                            }
                        }
                    }
                }
            }
            StateKeyInner::TableItem {
                handle,
                key: table_key,
            } => {
                counts[3] += 1;
                println!(
                    "table handle={} key_sha3={} table_key_sha3={} value_sha3={}",
                    handle.0,
                    key_hash,
                    hash(table_key),
                    value_hash
                );
            }
            StateKeyInner::Raw(_) => {
                counts[4] += 1;
                println!("raw key_sha3={} value_sha3={}", key_hash, value_hash);
            }
        }
    }
    let handle = conversion_handle.context("missing conversion map")?;
    let mut forward_pairs = Vec::new();
    for (key, value) in &rows {
        if let StateKeyInner::TableItem {
            handle: h,
            key: table_key,
        } = key.inner()
        {
            if h == &handle {
                let coin: TypeInfoResource = bcs::from_bytes(table_key)?;
                let metadata: AccountAddress = bcs::from_bytes(value.bytes())?;
                println!(
                    "forward_pair coin={}::{}::{} metadata={}",
                    coin.account_address,
                    String::from_utf8(coin.module_name.clone())?,
                    String::from_utf8(coin.struct_name.clone())?,
                    metadata
                );
                ensure!(
                    pairs
                        .iter()
                        .any(|(addr, reverse)| *addr == metadata && *reverse == coin),
                    "unmatched reverse pairing"
                );
                forward_pairs.push((metadata, coin));
            }
        }
    }
    ensure!(
        pairs.iter().all(|pair| forward_pairs.contains(pair)),
        "unmatched forward pairing"
    );
    println!(
        "counts modules={} resources={} groups={} table_items={} raw={}",
        counts[0], counts[1], counts[2], counts[3], counts[4]
    );
    println!("SCOPE: inventory only; opaque table values and capability custody/creator/upgrade authority are not classified");
    Ok(())
}
