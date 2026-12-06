// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict v3 plain-supply reads. Callers must authenticate the state and profile.
//! Adapted from the v3 genesis diagnostic; not settlement admission.
use crate::profile::TaoCoinType;
use anyhow::{ensure, Context, Result};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        CoinInfoResource, ConcurrentFungibleBalanceResource, ConcurrentSupplyResource,
        FungibleStoreResource, ObjectGroupResource, TypeInfoResource,
    },
    state_store::{state_key::StateKey, StateView},
};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};

fn read(state: &impl StateView, key: &StateKey) -> Result<Vec<u8>> {
    Ok(state
        .get_state_value(key)?
        .context("missing supply state")?
        .bytes()
        .to_vec())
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
    ensure!(
        group
            .group
            .get(&ConcurrentSupplyResource::struct_tag())
            .is_none(),
        "unexpected concurrent FA supply"
    );
    let (current, maximum): (u128, Option<u128>) = bcs::from_bytes(
        group
            .group
            .get(&"0x1::fungible_asset::Supply".parse()?)
            .context("missing plain FA supply")?,
    )?;
    ensure!(
        maximum.map_or(true, |max| current <= max),
        "invalid supply maximum"
    );
    coin.checked_add(current).context("supply overflow")
}
/// Require the actual plain primary FA store used by the v3 fee epilogue.
/// The legacy CoinStore balance is not backing for this purpose.
pub fn holding_fa_balance(state: &impl StateView, holder: AccountAddress) -> Result<u64> {
    let key = StateKey::resource_group(
        &create_derived_object_address(holder, AccountAddress::TEN),
        &ObjectGroupResource::struct_tag(),
    );
    let group: ObjectGroupResource = bcs::from_bytes(&read(state, &key)?)?;
    ensure!(
        group
            .group
            .get(&ConcurrentFungibleBalanceResource::struct_tag())
            .is_none(),
        "unexpected concurrent FA balance"
    );
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("missing holding FA store")?,
    )?;
    ensure!(
        store.metadata == AccountAddress::TEN,
        "wrong holding metadata"
    );
    Ok(store.balance)
}

/// The consumed deposit prefix read from the authenticated Move resource.
#[derive(Debug, PartialEq, Eq)]
pub struct ConsumedDeposits {
    pub count: u64,
    pub cumulative: u128,
    pub digest: [u8; 32],
}

#[derive(serde::Deserialize)]
struct ConsumedResource {
    instance: Vec<u8>,
    next_index: u64,
    cumulative_rao: u128,
    prefix_digest: Vec<u8>,
}

fn decode_consumed(bytes: &[u8], instance: &[u8; 32]) -> Result<ConsumedDeposits> {
    let cursor: ConsumedResource = bcs::from_bytes(bytes)?;
    ensure!(
        cursor.instance.as_slice() == instance,
        "deposit instance mismatch"
    );
    let digest = cursor
        .prefix_digest
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid deposit prefix digest"))?;
    Ok(ConsumedDeposits {
        count: cursor.next_index,
        cumulative: cursor.cumulative_rao,
        digest,
    })
}

/// Read the actual consumed prefix, not the visible deposit queue tail.
pub fn consumed_deposits(state: &impl StateView, instance: &[u8; 32]) -> Result<ConsumedDeposits> {
    let key = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    decode_consumed(&read(state, &key)?, instance)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn absent_state_is_not_zero() {
        let state = crate::wire::Parent {
            tag: crate::wire::PARENT_V1,
            version: 0,
            values: Default::default(),
        };
        assert!(supply(&state).is_err());
        assert!(holding_fa_balance(&state, AccountAddress::ONE).is_err());
        assert!(consumed_deposits(&state, &[1; 32]).is_err());
    }
    #[test]
    fn consumed_rejects_wrong_instance_digest_and_trailing_bytes() {
        let bytes = bcs::to_bytes(&(vec![1u8; 32], 3u64, 7u128, vec![2u8; 32])).unwrap();
        assert_eq!(
            decode_consumed(&bytes, &[1; 32]).unwrap(),
            ConsumedDeposits {
                count: 3,
                cumulative: 7,
                digest: [2; 32]
            }
        );
        assert!(decode_consumed(&bytes, &[3; 32]).is_err());
        let short = bcs::to_bytes(&(vec![1u8; 32], 3u64, 7u128, vec![2u8; 31])).unwrap();
        assert!(decode_consumed(&short, &[1; 32]).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(decode_consumed(&trailing, &[1; 32]).is_err());
    }
}
