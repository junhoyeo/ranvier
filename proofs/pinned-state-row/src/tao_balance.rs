// SPDX-License-Identifier: AGPL-3.0-only
//! SOURCE-ONLY EXPERIMENT: not yet built, tested, proof eligible, or L1 authority.
//! Experimental authenticated TaoCoin balance projection. Not an exit claim.
use crate::{
    account_address::AccountAddress, hash::HashValue, read_state_value, StateKey, TableHandle,
};
use anyhow::{ensure, Context, Result};
use move_core_types::language_storage::StructTag;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Deserialize)]
struct EventKey {
    _creation_number: u64,
    _account_address: AccountAddress,
}
#[derive(Deserialize)]
struct EventHandle {
    _count: u64,
    _key: EventKey,
}
#[derive(Deserialize)]
struct CoinStore {
    coin: u64,
    _frozen: bool,
    _deposit_events: EventHandle,
    _withdraw_events: EventHandle,
}
#[derive(Deserialize)]
struct ConversionMap {
    coin_to_fungible_asset_map: AccountAddress,
}
#[derive(Deserialize)]
struct FungibleStore {
    metadata: AccountAddress,
    balance: u64,
    _frozen: bool,
}
#[derive(Deserialize)]
struct ConcurrentBalance {
    balance: Aggregator,
}
#[derive(Deserialize)]
struct Aggregator {
    value: u64,
    _max_value: u64,
}
#[derive(Deserialize)]
struct FunctionInfo {
    _module_address: AccountAddress,
    _module_name: Vec<u8>,
    _function_name: Vec<u8>,
}
#[derive(Deserialize)]
struct Dispatch {
    _withdraw: Option<FunctionInfo>,
    _deposit: Option<FunctionInfo>,
    derived_balance: Option<FunctionInfo>,
}

type Group = BTreeMap<StructTag, Vec<u8>>;

/// Proofs must come from the same frozen root. The expected state keys are
/// derived here, not supplied by the witness. The profile must separately
/// qualify its framework and this TaoCoin metadata address.
pub struct Witnesses<'a> {
    pub coin_store: &'a [u8],
    pub conversion_map: &'a [u8],
    pub conversion_item: &'a [u8],
    pub primary_group: &'a [u8],
    pub metadata_group: &'a [u8],
}

fn read<T: serde::de::DeserializeOwned>(
    root: &[u8; 32],
    key: &StateKey,
    proof: &[u8],
) -> Result<Option<T>> {
    read_state_value(root, key, proof)?
        .map(|v| bcs::from_bytes(v.bytes()).map_err(Into::into))
        .transpose()
}
fn member<T: serde::de::DeserializeOwned>(group: &Group, tag: &str) -> Result<Option<T>> {
    let tag: StructTag = tag.parse()?;
    group
        .get(&tag)
        .map(|v| bcs::from_bytes(v).map_err(Into::into))
        .transpose()
}

/// Matches the subset of `coin::balance<TaoCoin>` with the pinned 0xa pairing
/// and no derived balance hook. It does not authorize a recipient or payment.
pub fn balance(root: &[u8; 32], owner: AccountAddress, proofs: &Witnesses<'_>) -> Result<u64> {
    let coin_tag = "0x1::coin::CoinStore<0x1::tao_coin::TaoCoin>".parse()?;
    let coin = read::<CoinStore>(
        root,
        &StateKey::resource(&owner, &coin_tag)?,
        proofs.coin_store,
    )?
    .map_or(0, |v| v.coin);
    let map_tag = "0x1::coin::CoinConversionMap".parse()?;
    let map = read::<ConversionMap>(
        root,
        &StateKey::resource(&AccountAddress::ONE, &map_tag)?,
        proofs.conversion_map,
    )?
    .context("missing conversion map")?;
    let pair_key = bcs::to_bytes(&(
        AccountAddress::ONE,
        b"tao_coin".to_vec(),
        b"TaoCoin".to_vec(),
    ))?;
    let metadata = read::<AccountAddress>(
        root,
        &StateKey::table_item(&TableHandle(map.coin_to_fungible_asset_map), &pair_key),
        proofs.conversion_item,
    )?
    .context("missing TaoCoin pairing")?;
    ensure!(
        metadata == AccountAddress::TEN,
        "unsupported TaoCoin metadata"
    );
    let mut preimage = bcs::to_bytes(&owner)?;
    preimage.extend(bcs::to_bytes(&metadata)?);
    preimage.push(252); // Aptos DeriveObjectAddressFromObject
    let address = AccountAddress::from_bytes(HashValue::sha3_256_of(&preimage).as_ref())?;
    let group_tag = "0x1::object::ObjectGroup".parse()?;
    let group = read::<Group>(
        root,
        &StateKey::resource_group(&address, &group_tag),
        proofs.primary_group,
    )?;
    let Some(group) = group else {
        return Ok(coin);
    };
    let Some(store) = member::<FungibleStore>(&group, "0x1::fungible_asset::FungibleStore")? else {
        return Ok(coin);
    };
    ensure!(
        store.metadata == metadata,
        "primary store metadata mismatch"
    );
    let metadata_group = read::<Group>(
        root,
        &StateKey::resource_group(&metadata, &group_tag),
        proofs.metadata_group,
    )?;
    if let Some(group) = metadata_group {
        if let Some(dispatch) =
            member::<Dispatch>(&group, "0x1::fungible_asset::DispatchFunctionStore")?
        {
            ensure!(
                dispatch.derived_balance.is_none(),
                "dispatchable balance unsupported"
            );
        }
    }
    let amount = if store.balance != 0 {
        store.balance
    } else {
        member::<ConcurrentBalance>(&group, "0x1::fungible_asset::ConcurrentFungibleBalance")?
            .map_or(0, |v| v.balance.value)
    };
    coin.checked_add(amount).context("TaoCoin balance overflow")
}
