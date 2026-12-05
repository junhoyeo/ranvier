// SPDX-License-Identifier: AGPL-3.0-or-later
//! Read-only characterization of the prepared candidate; not a certification.
//! Nested structural checks are adapted from the c899f4e builder, not independent
//! verification of its implementation. Input hashes are pinned, not authenticated
//! here. This does not replay transactions or establish fee or genesis provenance.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{account_address::{create_derived_object_address, create_resource_address},
    account_config::{ConcurrentSupplyResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource},
    state_store::{state_key::StateKey, state_value::StateValue}};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::{Deserialize, Serialize};
use std::{env, fs};

#[derive(Deserialize, Serialize)]
struct Parent { tag: [u8; 8], version: u64, values: StateSnapshot }
fn get<'a>(parent: &'a Parent, key: &StateKey) -> Result<&'a StateValue> {
    parent.values.get(key).context("required excluded slot absent")
}
fn group(v: &StateValue) -> Result<ObjectGroupResource> { Ok(bcs::from_bytes(v.bytes())?) }
fn compare_except(old: &StateValue, new: &StateValue, tag: &move_core_types::language_storage::StructTag) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(old.metadata() == new.metadata(), "excluded slot metadata differs");
    let mut a = group(old)?; let mut b = group(new)?;
    let x = a.group.remove(tag).context("old member missing")?;
    let y = b.group.remove(tag).context("new member missing")?;
    ensure!(a == b, "non-excluded group members differ");
    Ok((x,y))
}
fn compare_values(base: &StateSnapshot, setup: &StateSnapshot, candidate: &StateSnapshot, excluded: &[StateKey]) -> Result<()> {
    ensure!(excluded.len() == 5 && excluded.iter().collect::<std::collections::HashSet<_>>().len() == 5, "expected five distinct exclusions");
    ensure!(base.values().all(|v| v.metadata().is_none()), "base has non-genesis metadata");
    ensure!(candidate.values().all(|v| v.metadata().is_none()), "candidate has metadata");
    for key in excluded {
        ensure!(candidate.get(key) == base.get(key), "excluded value differs from base: {key:?}");
    }
    for (key, value) in setup {
        if !excluded.contains(key) { ensure!(candidate.get(key).map(|v| v.bytes()) == Some(value.bytes()), "missing or changed copied data: {key:?}"); }
    }
    for (key, value) in candidate {
        if !excluded.contains(key) { ensure!(setup.get(key).map(|v| v.bytes()) == Some(value.bytes()), "extra or changed candidate data: {key:?}"); }
    }
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [base_path, setup_path, candidate_path] = args.as_slice() else {
        anyhow::bail!("usage: chain184_setup_compare BASE SETUP_POST CANDIDATE");
    };
    let raw_base = fs::read(base_path)?; let raw_setup = fs::read(setup_path)?;
    ensure!(format!("{:x}", HashValue::sha3_256_of(&raw_base)) == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923", "wrong base");
    ensure!(format!("{:x}", HashValue::sha3_256_of(&raw_setup)) == "ab7a6806d803aede0492c605a8e57bdd3f0e9373a8613a638f0b6d71f37a997c", "wrong setup state");
    let base: Parent = bcs::from_bytes(&raw_base)?; let setup: Parent = bcs::from_bytes(&raw_setup)?;
    ensure!(base.tag == *b"RVAPAR01" && base.version == 0 && setup.tag == base.tag && setup.version == 7
        && bcs::to_bytes(&base)? == raw_base && bcs::to_bytes(&setup)? == raw_setup, "invalid snapshots");
    let owner: AccountAddress = "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
    let sponsor: AccountAddress = "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?;
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let group_key = |address| StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
    let cursor = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let metadata = group_key(AccountAddress::TEN);
    let holder_key = group_key(create_derived_object_address(holder, AccountAddress::TEN));
    let owner_key = group_key(create_derived_object_address(owner, AccountAddress::TEN));
    let sponsor_key = group_key(create_derived_object_address(sponsor, AccountAddress::TEN));
    let (s0,s1) = compare_except(get(&base,&metadata)?, get(&setup,&metadata)?, &ConcurrentSupplyResource::struct_tag())?;
    let (before, max0): (u128,u128) = bcs::from_bytes(&s0)?;
    let (after, max1): (u128,u128) = bcs::from_bytes(&s1)?;
    ensure!(before == 0 && after == 1_000_100_000 && max0 == u128::MAX && max1 == max0, "unexpected FA supply");
    let (h0,h1) = compare_except(get(&base,&holder_key)?, get(&setup,&holder_key)?, &FungibleStoreResource::struct_tag())?;
    let old_holder: FungibleStoreResource = bcs::from_bytes(&h0)?;
    let new_holder: FungibleStoreResource = bcs::from_bytes(&h1)?;
    ensure!(old_holder.metadata == AccountAddress::TEN && new_holder.metadata == old_holder.metadata
        && !old_holder.frozen && new_holder.frozen == old_holder.frozen && old_holder.balance == 0, "wrong holder store");
    for (key, address) in [(&owner_key,owner), (&sponsor_key,sponsor)] {
        ensure!(!base.values.contains_key(key), "receiver store existed at genesis");
        let slot = get(&setup,key)?;
        ensure!(!slot.metadata().is_none() && slot.metadata().slot_deposit() == 0 && slot.metadata().bytes_deposit() == 0
            && slot.metadata().creation_time_usecs() == 0, "unexpected recipient slot metadata");
        let g = group(slot)?;
        ensure!(g.group.len() == 2, "unexpected recipient members");
        let core: ObjectCoreResource = bcs::from_bytes(g.group.get(&ObjectCoreResource::struct_tag()).context("no recipient core")?)?;
        let coin: FungibleStoreResource = bcs::from_bytes(g.group.get(&FungibleStoreResource::struct_tag()).context("no recipient store")?)?;
        let store = create_derived_object_address(address,AccountAddress::TEN);
        ensure!(core.owner == address && !core.allow_ungated_transfer && core.guid_creation_num == 0x4000000000001
            && core.transfer_events.count() == 0 && core.transfer_events.key().get_creation_number() == 0x4000000000000
            && core.transfer_events.key().get_creator_address() == store
            && coin.metadata == AccountAddress::TEN && !coin.frozen, "invalid recipient group");
    }
    let base_state = InMemoryStateStore::new_with_state_values(base.values.clone());
    let post_state = InMemoryStateStore::new_with_state_values(setup.values.clone());
    let balance = ranvier_aptos_executor::wire::deposit_transition::balance;
    ensure!(balance(&base_state, owner)? == 0 && balance(&base_state, sponsor)? == 0 && balance(&base_state, holder)? == 0,
        "base is not zero for tracked accounts");
    let owner_amount = balance(&post_state,owner)?; let sponsor_amount = balance(&post_state,sponsor)?;
    let holder_amount = balance(&post_state,holder)?;
    ensure!(owner_amount == 100_000 && sponsor_amount.checked_add(holder_amount) == Some(1_000_000_000),
        "unexpected setup TAO flow");
    let instance = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb".parse::<AccountAddress>()?.into_bytes();
    let prefix = ranvier_aptos_executor::wire::deposit_transition::move_prefix(&post_state, &instance)?;
    ensure!(prefix.count == 2 && prefix.cumulative_rao == 1_000_100_000
        && prefix.digest.iter().map(|b|format!("{b:02x}")).collect::<String>() == "72e29d38cc95870de36e7a8963855ff90fe7ac851e8f5608724871d3c78bbd71", "unexpected consumed prefix");
    let excluded = [cursor, metadata, holder_key, owner_key, sponsor_key];
    ensure!(excluded.iter().collect::<std::collections::HashSet<_>>().len() == 5, "duplicate exclusions");
    let raw_candidate = fs::read(candidate_path)?;
    let candidate: Parent = bcs::from_bytes(&raw_candidate)?;
    ensure!(candidate.tag == base.tag && candidate.version == 0 && bcs::to_bytes(&candidate)? == raw_candidate, "invalid candidate");
    compare_values(&base.values, &setup.values, &candidate.values, &excluded)?;
    let candidate_state = InMemoryStateStore::new_with_state_values(candidate.values.clone());
    ensure!(ranvier_aptos_executor::wire::deposit_transition::supply(&candidate_state)? == 0
        && ranvier_aptos_executor::wire::deposit_transition::move_prefix(&candidate_state,&instance)? == Default::default(), "candidate not zero");
    for address in [owner, sponsor, holder] { ensure!(balance(&candidate_state,address)? == 0, "candidate balance not zero"); }
    ensure!(sponsor_amount == 999_200_100 && holder_amount == 799_900, "unexpected historical fee flow");
    let mut slot_total: u128 = 0; let mut bytes_total: u128 = 0;
    let mut copied_slot: u128 = 0; let mut copied_bytes: u128 = 0;
    let mut rows = Vec::new();
    for (key, value) in &setup.values {
        let slot = value.metadata().slot_deposit(); let bytes = value.metadata().bytes_deposit();
        slot_total += u128::from(slot); bytes_total += u128::from(bytes);
        if !excluded.contains(key) { copied_slot += u128::from(slot); copied_bytes += u128::from(bytes); }
        if !value.metadata().is_none() { rows.push(serde_json::json!({"key":format!("{key:?}"), "key_bcs_hex": bcs::to_bytes(key)?.iter().map(|b|format!("{b:02x}")).collect::<String>(), "slot_deposit":slot, "bytes_deposit":bytes, "creation_time_usecs":value.metadata().creation_time_usecs(), "same_as_base":base.values.get(key)==Some(value), "excluded":excluded.contains(key)})); }
    }
    let key_hex = |key: &StateKey| -> Result<String> { Ok(bcs::to_bytes(key)?.iter().map(|b|format!("{b:02x}")).collect()) };
    let excluded_ids: Vec<String> = excluded.iter().map(key_hex).collect::<Result<_>>()?;
    let all_keys: std::collections::BTreeSet<_> = setup.values.keys().chain(candidate.values.keys()).collect();
    let full_diff_ids: Vec<String> = all_keys.into_iter().filter(|key| setup.values.get(*key) != candidate.values.get(*key)).map(key_hex).collect::<Result<_>>()?;
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
        "base_sha3":format!("{:x}",HashValue::sha3_256_of(&raw_base)), "base_root":format!("{:x}",state_commitment(&base.values)?),
        "setup_sha3":format!("{:x}",HashValue::sha3_256_of(&raw_setup)), "setup_root":format!("{:x}",state_commitment(&setup.values)?),
        "excluded_key_bcs_hex":excluded_ids, "full_state_value_diff_key_bcs_hex":full_diff_ids,
        "candidate_sha3":format!("{:x}",HashValue::sha3_256_of(&raw_candidate)), "candidate_root":format!("{:x}",state_commitment(&candidate.values)?),
        "candidate_key_count":candidate.values.len(), "setup_key_count":setup.values.len(), "excluded_key_count":excluded.len(),
        "setup_owner":owner_amount,"setup_sponsor":sponsor_amount,"setup_holder":holder_amount,
        "setup_slot_deposits":slot_total,"setup_byte_deposits":bytes_total,"normalized_copied_slot_deposits":copied_slot,"normalized_copied_byte_deposits":copied_bytes,"setup_metadata_rows":rows,
        "warning":"Historical storage metadata is not funded escrow. Refund reachability and every fee path require separate proof. Published setup modules are not assumed equal to the base MRB."
    }))?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{on_chain_config::CurrentTimeMicroseconds, state_store::state_value::StateValueMetadata};
    #[test]
    fn rejects_data_key_and_metadata_mutations() {
        let keys: Vec<_> = (1..=7).map(|n| {
            let a = AccountAddress::from_hex_literal(&format!("0x{n:x}")).unwrap();
            StateKey::resource_group(&a, &ObjectGroupResource::struct_tag())
        }).collect();
        let exclusions = &keys[..5];
        let mut base = StateSnapshot::new();
        base.insert(keys[0].clone(), StateValue::from(vec![1]));
        let mut setup = StateSnapshot::new();
        setup.insert(keys[0].clone(), StateValue::from(vec![2]));
        setup.insert(keys[5].clone(), StateValue::new_with_metadata(vec![3].into(), StateValueMetadata::new(11,12,&CurrentTimeMicroseconds { microseconds: 13 })));
        let mut candidate = StateSnapshot::new();
        candidate.insert(keys[0].clone(), StateValue::from(vec![1]));
        candidate.insert(keys[5].clone(), StateValue::from(vec![3]));
        assert!(compare_values(&base,&setup,&candidate,exclusions).is_ok());
        let mut wrong = candidate.clone(); wrong.insert(keys[1].clone(), StateValue::from(vec![9]));
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        let mut wrong = candidate.clone(); wrong.insert(keys[0].clone(), StateValue::from(vec![2]));
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        let mut wrong = candidate.clone(); wrong.insert(keys[5].clone(), StateValue::from(vec![4]));
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        let mut wrong = candidate.clone(); wrong.remove(&keys[5]);
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        let mut wrong = candidate.clone(); wrong.insert(keys[6].clone(), StateValue::from(vec![0]));
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        let mut wrong = candidate.clone(); wrong.insert(keys[5].clone(), StateValue::new_with_metadata(vec![3].into(), StateValueMetadata::placeholder(&CurrentTimeMicroseconds { microseconds: 0 })));
        assert!(compare_values(&base,&setup,&wrong,exclusions).is_err());
        assert!(compare_values(&base,&setup,&candidate,&keys[..4]).is_err());
        assert!(compare_values(&base,&setup,&candidate,&[keys[0].clone(),keys[0].clone(),keys[1].clone(),keys[2].clone(),keys[3].clone()]).is_err());
    }
}
