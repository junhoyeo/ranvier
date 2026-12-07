// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict v3 plain-supply reads. Callers must authenticate the state and profile.
//! Adapted from the v3 genesis diagnostic; not settlement admission.
use crate::profile::TaoCoinType;
use anyhow::{ensure, Context, Result};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        CoinInfoResource, CoinStoreResource, ConcurrentFungibleBalanceResource,
        ConcurrentSupplyResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
        TypeInfoResource,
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
/// Return the plain primary FA store, if present. Sparse callers must provide
/// authenticated absence for a missing object group.
fn plain_fa_balance(state: &impl StateView, owner: AccountAddress) -> Result<Option<u64>> {
    let key = StateKey::resource_group(
        &create_derived_object_address(owner, AccountAddress::TEN),
        &ObjectGroupResource::struct_tag(),
    );
    let Some(raw) = state.get_state_value(&key)? else {
        return Ok(None);
    };
    let group: ObjectGroupResource = bcs::from_bytes(raw.bytes())?;
    ensure!(
        group
            .group
            .get(&ConcurrentFungibleBalanceResource::struct_tag())
            .is_none(),
        "unexpected concurrent FA balance"
    );
    let Some(bytes) = group.group.get(&FungibleStoreResource::struct_tag()) else {
        return Ok(None);
    };
    let store: FungibleStoreResource = bcs::from_bytes(bytes)?;
    ensure!(store.metadata == AccountAddress::TEN, "wrong FA metadata");
    Ok(Some(store.balance))
}

/// Read a receiver's CoinStore and plain primary FA balance. Callers must also
/// authenticate the TaoCoin pairing and profile, for example via `supply` on
/// the same state. Missing stores count as zero only when absence is proven.
pub fn tao_balance(state: &impl StateView, owner: AccountAddress) -> Result<u64> {
    let key = StateKey::resource_typed::<CoinStoreResource<TaoCoinType>>(&owner)?;
    let coin = state
        .get_state_value(&key)?
        .map(|value| bcs::from_bytes::<CoinStoreResource<TaoCoinType>>(value.bytes()))
        .transpose()?
        .map_or(0, |store| store.coin());
    coin.checked_add(plain_fa_balance(state, owner)?.unwrap_or(0))
        .context("receiver balance overflow")
}

/// Require a plain primary FA store in the earlier diagnostic profile.
/// This is not the named secondary store used by the draft #276 profile.
/// The legacy CoinStore balance is not backing for this purpose.
pub fn holding_fa_balance(state: &impl StateView, holder: AccountAddress) -> Result<u64> {
    plain_fa_balance(state, holder)?.context("missing holding FA store")
}

/// State readback for the draft #276 secondary-holder layout. The caller must
/// authenticate the state, framework and exact execution profile separately.
/// This does not prove that the holder cannot be changed by other paths.
#[derive(Debug, PartialEq, Eq)]
pub struct SecondaryEscrow {
    pub balance: u64,
    pub reserved: u64,
    pub earned: u64,
}

#[derive(serde::Deserialize)]
struct SecondaryEscrowResource {
    reserved: u64,
    earned: u64,
    holder: AccountAddress,
    transfer_ref: AccountAddress,
}

pub fn secondary_escrow(state: &impl StateView) -> Result<SecondaryEscrow> {
    let expected: AccountAddress =
        "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    let key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::transaction_fee::StorageEscrow".parse()?,
    )?;
    let escrow: SecondaryEscrowResource = bcs::from_bytes(&read(state, &key)?)?;
    ensure!(
        escrow.holder == expected && escrow.transfer_ref == AccountAddress::TEN,
        "wrong escrow authority identity"
    );
    let key = StateKey::resource_group(&expected, &ObjectGroupResource::struct_tag());
    let group: ObjectGroupResource = bcs::from_bytes(&read(state, &key)?)?;
    ensure!(
        group
            .group
            .get(&ConcurrentFungibleBalanceResource::struct_tag())
            .is_none(),
        "unexpected concurrent secondary balance"
    );
    let core: ObjectCoreResource = bcs::from_bytes(
        group
            .group
            .get(&ObjectCoreResource::struct_tag())
            .context("missing secondary object core")?,
    )?;
    let untransferable = "0x1::object::Untransferable".parse()?;
    ensure!(
        core.owner == AccountAddress::ONE
            && !core.allow_ungated_transfer
            && group.group.contains_key(&untransferable),
        "invalid secondary object ownership or transfer policy"
    );
    let store: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .context("missing secondary store")?,
    )?;
    ensure!(
        store.metadata == AccountAddress::TEN && store.frozen,
        "wrong secondary store metadata or frozen state"
    );
    ensure!(
        u128::from(store.balance) == u128::from(escrow.reserved) + u128::from(escrow.earned),
        "secondary allocation mismatch"
    );
    Ok(SecondaryEscrow {
        balance: store.balance,
        reserved: escrow.reserved,
        earned: escrow.earned,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Parent, PARENT_V1};
    use aptos_types::{
        account_config::TypeInfoResource,
        state_store::{state_value::StateValue, table::TableHandle},
    };

    fn put(state: &mut Parent, key: StateKey, value: Vec<u8>) {
        state
            .values
            .insert(key, StateValue::new_legacy(value.into()));
    }
    fn group_key(address: AccountAddress) -> StateKey {
        StateKey::resource_group(&address, &ObjectGroupResource::struct_tag())
    }
    fn fixture(
        coin: u128,
        fa: u128,
    ) -> (Parent, ObjectGroupResource, TypeInfoResource, TableHandle) {
        let mut state = Parent {
            tag: PARENT_V1,
            version: 0,
            values: Default::default(),
        };
        let aggregator: Option<(
            Option<(AccountAddress, AccountAddress, u128)>,
            Option<(u128, u128)>,
        )> = Some((None, Some((coin, u128::MAX))));
        put(
            &mut state,
            StateKey::resource_typed::<CoinInfoResource<TaoCoinType>>(&AccountAddress::ONE)
                .unwrap(),
            bcs::to_bytes(&(b"Tao".to_vec(), b"TAO".to_vec(), 9u8, aggregator)).unwrap(),
        );
        let pair = TypeInfoResource {
            account_address: AccountAddress::ONE,
            module_name: b"tao_coin".to_vec(),
            struct_name: b"TaoCoin".to_vec(),
        };
        let handle = TableHandle(AccountAddress::ONE);
        put(
            &mut state,
            StateKey::resource(
                &AccountAddress::ONE,
                &"0x1::coin::CoinConversionMap".parse().unwrap(),
            )
            .unwrap(),
            bcs::to_bytes(&handle).unwrap(),
        );
        put(
            &mut state,
            StateKey::table_item(&handle, &bcs::to_bytes(&pair).unwrap()),
            bcs::to_bytes(&AccountAddress::TEN).unwrap(),
        );
        let mut group = ObjectGroupResource::default();
        group.group.insert(
            "0x1::coin::PairedCoinType".parse().unwrap(),
            bcs::to_bytes(&pair).unwrap(),
        );
        group.group.insert(
            "0x1::fungible_asset::Supply".parse().unwrap(),
            bcs::to_bytes(&(fa, Some(u128::MAX))).unwrap(),
        );
        put(
            &mut state,
            group_key(AccountAddress::TEN),
            bcs::to_bytes(&group).unwrap(),
        );
        (state, group, pair, handle)
    }
    #[test]
    fn reads_aggregator_backed_coin_supply() {
        let (mut state, _, _, _) = fixture(17, 23);
        let handle = AccountAddress::ONE;
        let key = AccountAddress::TEN;
        let aggregator: Option<(
            Option<(AccountAddress, AccountAddress, u128)>,
            Option<(u128, u128)>,
        )> = Some((Some((handle, key, u128::MAX)), None));
        put(
            &mut state,
            StateKey::resource_typed::<CoinInfoResource<TaoCoinType>>(&AccountAddress::ONE)
                .unwrap(),
            bcs::to_bytes(&(b"Tao".to_vec(), b"TAO".to_vec(), 9u8, aggregator)).unwrap(),
        );
        put(
            &mut state,
            StateKey::table_item(&TableHandle(handle), key.as_ref()),
            bcs::to_bytes(&17u128).unwrap(),
        );
        assert_eq!(supply(&state).unwrap(), 40);
    }
    #[test]
    fn strict_supply_rejects_ambiguous_or_invalid_state() {
        let (mut state, mut group, pair, handle) = fixture(17, 23);
        assert_eq!(supply(&state).unwrap(), 40);
        let map_key = StateKey::table_item(&handle, &bcs::to_bytes(&pair).unwrap());
        put(
            &mut state,
            map_key.clone(),
            bcs::to_bytes(&AccountAddress::ONE).unwrap(),
        );
        assert!(supply(&state).is_err());
        put(
            &mut state,
            map_key,
            bcs::to_bytes(&AccountAddress::TEN).unwrap(),
        );
        let pair_tag = "0x1::coin::PairedCoinType".parse().unwrap();
        group.group.insert(
            pair_tag,
            bcs::to_bytes(&(AccountAddress::ONE, b"wrong".to_vec(), b"TaoCoin".to_vec())).unwrap(),
        );
        put(
            &mut state,
            group_key(AccountAddress::TEN),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(supply(&state).is_err());
        let (mut state, mut group, _, _) = fixture(17, 23);
        group
            .group
            .insert(ConcurrentSupplyResource::struct_tag(), vec![]);
        put(
            &mut state,
            group_key(AccountAddress::TEN),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(supply(&state).is_err());
        group.group.remove(&ConcurrentSupplyResource::struct_tag());
        let tag = "0x1::fungible_asset::Supply".parse().unwrap();
        group
            .group
            .insert(tag, bcs::to_bytes(&(24u128, Some(23u128))).unwrap());
        put(
            &mut state,
            group_key(AccountAddress::TEN),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(supply(&state).is_err());
        assert!(supply(&fixture(u128::MAX, 1).0).is_err());
        group.group.clear();
        put(
            &mut state,
            group_key(AccountAddress::TEN),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(supply(&state).is_err());
        put(&mut state, group_key(AccountAddress::TEN), vec![255]);
        assert!(supply(&state).is_err());
    }
    #[test]
    fn receiver_reads_both_branches_and_rejects_ambiguous_balances() {
        use aptos_types::event::{EventHandle, EventKey};
        let (mut state, _, _, _) = fixture(17, 23);
        let owner = AccountAddress::ONE;
        let coin_key = StateKey::resource_typed::<CoinStoreResource<TaoCoinType>>(&owner).unwrap();
        let group_key = group_key(create_derived_object_address(owner, AccountAddress::TEN));
        assert_eq!(tao_balance(&state, owner).unwrap(), 0);
        let coin = |amount| {
            CoinStoreResource::<TaoCoinType>::new(
                amount,
                false,
                EventHandle::new(EventKey::new(0, owner), 0),
                EventHandle::new(EventKey::new(1, owner), 0),
            )
        };
        put(
            &mut state,
            coin_key.clone(),
            bcs::to_bytes(&coin(17)).unwrap(),
        );
        assert_eq!(tao_balance(&state, owner).unwrap(), 17);
        let tag = FungibleStoreResource::struct_tag();
        let mut group = ObjectGroupResource::default();
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 23, false)).unwrap(),
        );
        put(
            &mut state,
            group_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert_eq!(tao_balance(&state, owner).unwrap(), 40);
        state.values.remove(&coin_key);
        assert_eq!(tao_balance(&state, owner).unwrap(), 23);
        put(&mut state, coin_key.clone(), vec![255]);
        assert!(tao_balance(&state, owner).is_err());
        put(
            &mut state,
            coin_key.clone(),
            bcs::to_bytes(&coin(u64::MAX)).unwrap(),
        );
        assert!(tao_balance(&state, owner).is_err());
        put(&mut state, coin_key, bcs::to_bytes(&coin(17)).unwrap());
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 0, false)).unwrap(),
        );
        group
            .group
            .insert(ConcurrentFungibleBalanceResource::struct_tag(), vec![]);
        put(
            &mut state,
            group_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(tao_balance(&state, owner).is_err());
        group
            .group
            .remove(&ConcurrentFungibleBalanceResource::struct_tag());
        group.group.insert(
            tag,
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::ONE, 1, false)).unwrap(),
        );
        put(
            &mut state,
            group_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(tao_balance(&state, owner).is_err());
        put(&mut state, group_key, vec![255]);
        assert!(tao_balance(&state, owner).is_err());
    }
    #[test]
    fn receiver_sparse_requires_openings_for_absent_stores() {
        use crate::authenticated_state::{WitnessRow, WitnessState};
        use aptos_crypto::hash::SPARSE_MERKLE_PLACEHOLDER_HASH;
        use aptos_types::proof::SparseMerkleProofExt;
        let owner = AccountAddress::ONE;
        let coin_key = StateKey::resource_typed::<CoinStoreResource<TaoCoinType>>(&owner).unwrap();
        let group_key = group_key(create_derived_object_address(owner, AccountAddress::TEN));
        let row = |key| WitnessRow {
            key,
            value: None,
            proof: SparseMerkleProofExt::new(None, vec![]),
            internal_children: vec![],
        };
        let partial = WitnessState::new(
            *SPARSE_MERKLE_PLACEHOLDER_HASH,
            0,
            &bcs::to_bytes(&vec![row(coin_key.clone())]).unwrap(),
        )
        .unwrap();
        assert!(tao_balance(&partial, owner).is_err());
        let complete = WitnessState::new(
            *SPARSE_MERKLE_PLACEHOLDER_HASH,
            0,
            &bcs::to_bytes(&vec![row(coin_key), row(group_key)]).unwrap(),
        )
        .unwrap();
        assert_eq!(tao_balance(&complete, owner).unwrap(), 0);
        complete.ensure_no_extra().unwrap();
    }
    /// Explicit local diagnostic; the retained fixture is not a trusted anchor.
    #[test]
    #[ignore = "requires the retained #276 secondary diagnostic parent"]
    fn secondary_escrow_retained_diagnostic_parent() {
        use aptos_crypto::HashValue;
        let bytes = std::fs::read(
            "/Users/junhoyeo/ranvier-worktrees/v3-secondary-evidence-144082c3/parent-a.bcs",
        )
        .unwrap();
        assert_eq!(
            format!("{:x}", HashValue::sha3_256_of(&bytes)),
            "15e5b2719e5d0f0e10baff0e864b189af0f7d59138ed2dab53a71bb23bb1801c"
        );
        let state: Parent = bcs::from_bytes(&bytes).unwrap();
        assert_eq!(state.tag, PARENT_V1);
        assert_eq!(state.version, 0);
        assert_eq!(bcs::to_bytes(&state).unwrap(), bytes);
        assert_eq!(
            format!("{:x}", crate::state_commitment(&state.values).unwrap()),
            "e3e63359eb0bafe2171f1dd77408d83915c538daaca1370f2b99f6d579af6dae"
        );
        let chain: aptos_types::chain_id::ChainId = bcs::from_bytes(
            state
                .values
                .get(&StateKey::on_chain_config::<aptos_types::chain_id::ChainId>().unwrap())
                .unwrap()
                .bytes(),
        )
        .unwrap();
        assert_eq!(chain.id(), 184);
        let holder = "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d"
            .parse()
            .unwrap();
        let group: ObjectGroupResource =
            bcs::from_bytes(state.values.get(&group_key(holder)).unwrap().bytes()).unwrap();
        let marker: move_core_types::language_storage::StructTag =
            "0x1::object::Untransferable".parse().unwrap();
        eprintln!(
            "retained untransferable marker bytes: {:?}",
            group.group.get(&marker).unwrap()
        );
        assert_eq!(
            secondary_escrow(&state).unwrap(),
            SecondaryEscrow {
                balance: 0,
                reserved: 0,
                earned: 0
            }
        );
    }
    #[test]
    fn secondary_escrow_requires_correct_raw_store_and_backing() {
        let (mut state, _, _, _) = fixture(17, 23);
        let holder: AccountAddress =
            "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d"
                .parse()
                .unwrap();
        let escrow_key = StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::transaction_fee::StorageEscrow".parse().unwrap(),
        )
        .unwrap();
        let holder_key = group_key(holder);
        assert!(secondary_escrow(&state).is_err());
        put(
            &mut state,
            escrow_key.clone(),
            bcs::to_bytes(&(4u64, 5u64, holder, AccountAddress::TEN)).unwrap(),
        );
        use aptos_types::event::{EventHandle, EventKey};
        let mut group = ObjectGroupResource::default();
        let core_tag = ObjectCoreResource::struct_tag();
        let marker: move_core_types::language_storage::StructTag =
            "0x1::object::Untransferable".parse().unwrap();
        let core = |owner, ungated| {
            ObjectCoreResource::new(
                owner,
                ungated,
                EventHandle::new(EventKey::new(0, holder), 0),
            )
        };
        let tag = FungibleStoreResource::struct_tag();
        group.group.insert(
            core_tag.clone(),
            bcs::to_bytes(&core(AccountAddress::ONE, false)).unwrap(),
        );
        group.group.insert(marker.clone(), vec![0]);
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, true)).unwrap(),
        );
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert_eq!(
            secondary_escrow(&state).unwrap(),
            SecondaryEscrow {
                balance: 9,
                reserved: 4,
                earned: 5
            }
        );
        group.group.remove(&marker);
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.insert(marker, vec![0]);
        group.group.insert(
            core_tag.clone(),
            bcs::to_bytes(&core(AccountAddress::TEN, false)).unwrap(),
        );
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.insert(
            core_tag.clone(),
            bcs::to_bytes(&core(AccountAddress::ONE, true)).unwrap(),
        );
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.remove(&core_tag);
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.insert(
            core_tag,
            bcs::to_bytes(&core(AccountAddress::ONE, false)).unwrap(),
        );
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, false)).unwrap(),
        );
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::ONE, 9, true)).unwrap(),
        );
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group.group.insert(
            tag,
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, true)).unwrap(),
        );
        group
            .group
            .insert(ConcurrentFungibleBalanceResource::struct_tag(), vec![]);
        put(
            &mut state,
            holder_key.clone(),
            bcs::to_bytes(&group).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        group
            .group
            .remove(&ConcurrentFungibleBalanceResource::struct_tag());
        put(&mut state, holder_key, bcs::to_bytes(&group).unwrap());
        put(
            &mut state,
            escrow_key.clone(),
            bcs::to_bytes(&(4u64, 6u64, holder, AccountAddress::TEN)).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
        put(
            &mut state,
            escrow_key,
            bcs::to_bytes(&(4u64, 5u64, holder, AccountAddress::ONE)).unwrap(),
        );
        assert!(secondary_escrow(&state).is_err());
    }
    #[test]
    fn holding_requires_the_correct_plain_fa_store() {
        let (mut state, _, _, _) = fixture(17, 23);
        let holder = AccountAddress::ONE;
        let key = group_key(create_derived_object_address(holder, AccountAddress::TEN));
        assert!(holding_fa_balance(&state, holder).is_err());
        let mut group = ObjectGroupResource::default();
        let tag = FungibleStoreResource::struct_tag();
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, false)).unwrap(),
        );
        put(&mut state, key.clone(), bcs::to_bytes(&group).unwrap());
        assert_eq!(holding_fa_balance(&state, holder).unwrap(), 9);
        group.group.insert(
            tag.clone(),
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::ONE, 9, false)).unwrap(),
        );
        put(&mut state, key.clone(), bcs::to_bytes(&group).unwrap());
        assert!(holding_fa_balance(&state, holder).is_err());
        group.group.insert(
            tag,
            bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, false)).unwrap(),
        );
        group
            .group
            .insert(ConcurrentFungibleBalanceResource::struct_tag(), vec![]);
        put(&mut state, key, bcs::to_bytes(&group).unwrap());
        assert!(holding_fa_balance(&state, holder).is_err());
    }
}
