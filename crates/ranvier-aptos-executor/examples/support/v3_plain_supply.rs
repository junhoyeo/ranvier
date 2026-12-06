// SPDX-License-Identifier: AGPL-3.0-or-later
//! Plain-supply readback for the local v3 fixture; not an L1 assertion.
use anyhow::{ensure, Context, Result};
use aptos_types::{account_address::create_derived_object_address,
    account_config::{CoinInfoResource, CoinStoreResource, ConcurrentSupplyResource,
    ConcurrentFungibleBalanceResource, FungibleStoreResource, ObjectGroupResource,
    TypeInfoResource}, state_store::{state_key::StateKey, StateView}};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};
use ranvier_aptos_executor::profile::TaoCoinType;

fn read(state: &impl StateView, key: &StateKey) -> Result<Vec<u8>> {
    Ok(state.get_state_value(key)?.context("missing supply state")?.bytes().to_vec())
}

pub fn supply(state: &impl StateView) -> Result<u128> {
    let info: CoinInfoResource<TaoCoinType> = bcs::from_bytes(&read(
        state,
        &StateKey::resource_typed::<CoinInfoResource<TaoCoinType>>(&AccountAddress::ONE)?,
    )?)?;
    ensure!(
        info.decimals() == 9 && info.symbol()? == "TAO",
        "invalid gas metadata"
    );
    let track = info.supply().as_ref().context("untracked Coin supply")?;
    let coin: u128 = match (&track.aggregator, &track.integer) {
        (Some(a), None) => bcs::from_bytes(&read(state, &a.state_key())?)?,
        (None, Some(i)) => i.value,
        _ => anyhow::bail!("unsupported Coin supply representation"),
    };
    let group: ObjectGroupResource = bcs::from_bytes(&read(
        state,
        &StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag()),
    )?)?;
    let pair = TypeInfoResource::try_from_bytes(
        group
            .group
            .get(&"0x1::coin::PairedCoinType".parse()?)
            .context("no paired coin type")?,
    )?;
    ensure!(
        pair.account_address == AccountAddress::ONE
            && pair.module_name == b"tao_coin"
            && pair.struct_name == b"TaoCoin",
        "incorrect reverse pairing"
    );
    let map_handle = bcs::from_bytes(&read(
        state,
        &StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::coin::CoinConversionMap".parse()?,
        )?,
    )?)?;
    let mapped: AccountAddress = bcs::from_bytes(&read(
        state,
        &StateKey::table_item(&map_handle, &bcs::to_bytes(&pair)?),
    )?)?;
    ensure!(mapped == AccountAddress::TEN, "incorrect forward pairing");
    ensure!(group.group.get(&ConcurrentSupplyResource::struct_tag()).is_none(),
        "unexpected concurrent FA supply");
    let (current, maximum): (u128, Option<u128>) = bcs::from_bytes(
        group.group.get(&"0x1::fungible_asset::Supply".parse()?)
            .context("missing plain FA supply")?,
    )?;
    ensure!(maximum.map_or(true, |max| current <= max), "invalid supply maximum");
    coin.checked_add(current).context("supply overflow")
}
pub fn balance(state: &impl StateView, receiver: AccountAddress) -> Result<u64> {
    let key = StateKey::resource_typed::<CoinStoreResource<TaoCoinType>>(&receiver)?;
    let coin = state
        .get_state_value(&key)?
        .map(|s| bcs::from_bytes::<CoinStoreResource<TaoCoinType>>(s.bytes()))
        .transpose()?
        .map_or(0, |c| c.coin());
    let key = StateKey::resource_group(
        &create_derived_object_address(receiver, AccountAddress::TEN),
        &ObjectGroupResource::struct_tag(),
    );
    let Some(raw) = state.get_state_value(&key)? else {
        return Ok(coin);
    };
    let group: ObjectGroupResource = bcs::from_bytes(raw.bytes())?;
    ensure!(group.group.get(&ConcurrentFungibleBalanceResource::struct_tag()).is_none(),
        "unexpected concurrent FA balance");
    let Some(bytes) = group.group.get(&FungibleStoreResource::struct_tag()) else {
        return Ok(coin);
    };
    let store: FungibleStoreResource = bcs::from_bytes(bytes)?;
    ensure!(
        store.metadata == AccountAddress::TEN,
        "wrong receiver metadata"
    );
    let fa = store.balance;
    coin.checked_add(fa).context("balance overflow")
}
