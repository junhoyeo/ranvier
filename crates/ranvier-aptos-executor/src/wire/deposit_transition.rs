//! Private chain-83 system-mint qualification, not ordinary node admission or an L1 verifier.
//! The receiving verifier would have to pin this program and match both prefixes to eligible,
//! independently stored records. Getting a valid hash from the caller is not authentication.
use super::Parent;
use crate::{
    apply_outputs,
    profile::TaoCoinType,
    state_commitment,
    tao_system_dispatch::{dispatch, Deposit},
};
use anyhow::{anyhow, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        CoinInfoResource, CoinStoreResource, ConcurrentFungibleBalanceResource,
        ConcurrentSupplyResource, FungibleStoreResource, ObjectGroupResource, TypeInfoResource,
    },
    state_store::{state_key::StateKey, StateView},
};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};
use ranvier_core::{
    tao_deposit_witness::{DepositWitness, SystemDepositPublicValues},
    tao_deposits::DepositPrefix,
};

const GENESIS_ROOT: &str = "0x16e2eb2733faf566a735bb0bb3be14b15cb749a24e9877008bde1919d44b9da2";
const PRIVATE_INSTANCE: &str = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";
fn read(state: &impl StateView, key: &StateKey) -> Result<Vec<u8>> {
    Ok(state
        .get_state_value(key)?
        .context("missing deposit qualification state")?
        .bytes()
        .to_vec())
}

// Pinned to the concurrent supply layout in this genesis; do not treat untracked supply as zero.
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
    let cs: ConcurrentSupplyResource = bcs::from_bytes(
        group
            .group
            .get(&ConcurrentSupplyResource::struct_tag())
            .context("no tracked concurrent FA supply")?,
    )?;
    coin.checked_add(*cs.current.get())
        .context("supply overflow")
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
    let Some(bytes) = group.group.get(&FungibleStoreResource::struct_tag()) else {
        return Ok(coin);
    };
    let store: FungibleStoreResource = bcs::from_bytes(bytes)?;
    ensure!(
        store.metadata == AccountAddress::TEN,
        "wrong receiver metadata"
    );
    let fa = if store.balance != 0 {
        store.balance
    } else {
        group
            .group
            .get(&ConcurrentFungibleBalanceResource::struct_tag())
            .map(|s| bcs::from_bytes::<ConcurrentFungibleBalanceResource>(s))
            .transpose()?
            .map_or(0, |c| c.balance())
    };
    coin.checked_add(fa).context("balance overflow")
}
pub fn move_prefix(state: &impl StateView, instance: &[u8; 32]) -> Result<DepositPrefix> {
    let key = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let (bound, count, cumulative_rao, hash): (Vec<u8>, u64, u128, Vec<u8>) =
        bcs::from_bytes(&read(state, &key)?)?;
    ensure!(bound.as_slice() == instance, "cursor instance mismatch");
    Ok(DepositPrefix {
        count,
        cumulative_rao,
        digest: hash
            .try_into()
            .map_err(|_| anyhow!("invalid cursor digest"))?,
    })
}

#[cfg(test)]
mod move_prefix_tests {
    use super::*;
    use aptos_types::state_store::state_value::StateValue;

    #[test]
    fn reads_prefix_and_rejects_malformed_or_wrong_instance() {
        let mut state = Parent {
            tag: super::super::PARENT_V1,
            version: 0,
            values: Default::default(),
        };
        let key = StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::tao_deposit::Consumed".parse().unwrap(),
        )
        .unwrap();
        let valid = bcs::to_bytes(&(vec![1u8; 32], 3u64, 7u128, vec![2u8; 32])).unwrap();
        state
            .values
            .insert(key.clone(), StateValue::new_legacy(valid.clone().into()));
        let prefix = move_prefix(&state, &[1; 32]).unwrap();
        assert_eq!(
            (prefix.count, prefix.cumulative_rao, prefix.digest),
            (3, 7, [2; 32])
        );
        assert!(move_prefix(&state, &[3; 32]).is_err());
        let short = bcs::to_bytes(&(vec![1u8; 32], 3u64, 7u128, vec![2u8; 31])).unwrap();
        state
            .values
            .insert(key.clone(), StateValue::new_legacy(short.into()));
        assert!(move_prefix(&state, &[1; 32]).is_err());
        let mut trailing = valid;
        trailing.push(0);
        state
            .values
            .insert(key, StateValue::new_legacy(trailing.into()));
        assert!(move_prefix(&state, &[1; 32]).is_err());
    }
}

/// Execute a bounded contiguous suffix from the actual pinned v0 state. Returns computed
/// public values only after all records succeed; does not accept a batch or persist writes.
/// A later-head continuation requires its own independently authenticated predecessor.
pub fn execute_chain83_genesis_deposits(
    parent: &[u8],
    input: &[u8],
) -> Result<SystemDepositPublicValues> {
    // Static qualification domain: a header and at most two 72-byte records.
    ensure!(input.len() <= 329, "oversized deposit batch");
    let w = DepositWitness::decode(input).map_err(|e| anyhow!("invalid deposit witness: {e:?}"))?;
    ensure!(
        w.instance == PRIVATE_INSTANCE.parse::<AccountAddress>()?.into_bytes()
            && w.pre_state_root == GENESIS_ROOT.parse::<AccountAddress>()?.into_bytes()
            && w.pre_version == 0
            && w.old == DepositPrefix::default(),
        "wrong deposit instance or starting anchor"
    );
    ensure!(
        !w.records.is_empty() && w.records.len() <= 2 && w.verifies_fold(),
        "deposit suffix/end mismatch"
    );
    let mut state: Parent = bcs::from_bytes(parent)?;
    ensure!(
        state.tag == super::PARENT_V1
            && state.version == w.pre_version
            && bcs::to_bytes(&state)? == parent,
        "noncanonical starting state"
    );
    ensure!(
        state_commitment(&state.values)?.as_ref() == &w.pre_state_root,
        "untrusted snapshot"
    );
    let pre = supply(&state)?;
    ensure!(
        pre == 0 && move_prefix(&state, &w.instance)? == w.old,
        "unexpected starting supply or cursor"
    );
    let mut prefix = w.old;
    let mut outputs = Vec::with_capacity(w.records.len());
    for rec in &w.records {
        ensure!(
            rec.native_refund_account != [0; 32] && rec.move_receiver != [0; 32],
            "missing deposit identity"
        );
        let idx = prefix.count;
        prefix = prefix
            .append(&w.instance, rec)
            .context("invalid deposit record")?;
        let receiver = AccountAddress::new(rec.move_receiver);
        let old_balance = balance(&state, receiver)?;
        let output = dispatch(
            &state,
            &Deposit {
                instance: w.instance,
                receiver,
                refund: AccountAddress::new(rec.native_refund_account),
                index: idx,
                rao: rec.amount_rao,
            },
        )?;
        apply_outputs(&mut state.values, std::slice::from_ref(&output));
        state.version = state.version.checked_add(1).context("version overflow")?;
        ensure!(
            move_prefix(&state, &w.instance)? == prefix,
            "Move deposit prefix mismatch"
        );
        ensure!(
            old_balance.checked_add(rec.amount_rao) == Some(balance(&state, receiver)?),
            "wrong receiver credit"
        );
        outputs.push(output);
    }
    let post = supply(&state)?;
    ensure!(
        prefix == w.end && post == w.end.cumulative_rao,
        "unreconciled supply"
    );
    Ok(SystemDepositPublicValues {
        instance: w.instance,
        pre_version: w.pre_version,
        pre_state_root: w.pre_state_root,
        old: w.old,
        end: prefix,
        post_version: state.version,
        post_state_root: *state_commitment(&state.values)?.as_ref(),
        outputs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&outputs)?).as_ref(),
        pre_total_supply: pre,
        post_total_supply: post,
    })
}
