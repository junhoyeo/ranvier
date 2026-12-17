// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft prepared-genesis builder. Projection is explicit and not audited.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{
    account_address::{create_derived_object_address, create_resource_address},
    account_config::{
        ConcurrentSupplyResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
    },
    state_store::{state_key::StateKey, state_value::StateValue},
};
use move_core_types::{account_address::AccountAddress, move_resource::MoveStructType};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
};

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn get<'a>(parent: &'a Parent, key: &StateKey) -> Result<&'a StateValue> {
    parent
        .values
        .get(key)
        .context("required excluded slot absent")
}
fn group(v: &StateValue) -> Result<ObjectGroupResource> {
    Ok(bcs::from_bytes(v.bytes())?)
}
fn compare_except(
    old: &StateValue,
    new: &StateValue,
    tag: &move_core_types::language_storage::StructTag,
) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(
        old.metadata() == new.metadata(),
        "excluded slot metadata differs"
    );
    let mut a = group(old)?;
    let mut b = group(new)?;
    let x = a.group.remove(tag).context("old member missing")?;
    let y = b.group.remove(tag).context("new member missing")?;
    ensure!(a == b, "non-excluded group members differ");
    Ok((x, y))
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [base_path, setup_path, candidate_path] = args.as_slice() else {
        anyhow::bail!("usage: chain184_prepared_genesis BASE SETUP_POST NEW_CANDIDATE");
    };
    let raw_base = fs::read(base_path)?;
    let raw_setup = fs::read(setup_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&raw_base))
            == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
        "wrong base"
    );
    let diagnostic = cfg!(feature = "local-batch-fixtures")
        && env::var("RANVIER_CHAIN184_TESTLINEAGE").as_deref() == Ok("1");
    let setup_pin = if diagnostic {
        "732fd5bb0367f2ee9cb2b53f43e9abcb8832407c43ad59513fe199cacc7c2177"
    } else {
        "ab7a6806d803aede0492c605a8e57bdd3f0e9373a8613a638f0b6d71f37a997c"
    };
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&raw_setup)) == setup_pin,
        "wrong setup state"
    );
    let (owner, sponsor): (AccountAddress, AccountAddress) = if diagnostic {
        (
            "0x8874d5a0fa6e394c46f709b26157efdb7d69a7e928a490b6a30ed74b14cf7985".parse()?,
            "0xebbc6aa94b99b4ba8e3cbf56bc19530d121acd4badb00e5bf81d6015c3d5ec82".parse()?,
        )
    } else {
        let owner: AccountAddress =
            "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554".parse()?;
        let sponsor: AccountAddress =
            "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6".parse()?;
        (owner, sponsor)
    };
    let base: Parent = bcs::from_bytes(&raw_base)?;
    let setup: Parent = bcs::from_bytes(&raw_setup)?;
    ensure!(
        base.tag == *b"RVAPAR01"
            && base.version == 0
            && setup.tag == base.tag
            && setup.version == 7
            && bcs::to_bytes(&base)? == raw_base
            && bcs::to_bytes(&setup)? == raw_setup,
        "invalid snapshots"
    );
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let group_key =
        |address| StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
    let cursor = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let metadata = group_key(AccountAddress::TEN);
    let holder_key = group_key(create_derived_object_address(holder, AccountAddress::TEN));
    let owner_key = group_key(create_derived_object_address(owner, AccountAddress::TEN));
    let sponsor_key = group_key(create_derived_object_address(sponsor, AccountAddress::TEN));
    let (s0, s1) = compare_except(
        get(&base, &metadata)?,
        get(&setup, &metadata)?,
        &ConcurrentSupplyResource::struct_tag(),
    )?;
    let (before, max0): (u128, u128) = bcs::from_bytes(&s0)?;
    let (after, max1): (u128, u128) = bcs::from_bytes(&s1)?;
    ensure!(
        before == 0 && after == 1_000_100_000 && max0 == max1,
        "unexpected FA supply"
    );
    let (h0, h1) = compare_except(
        get(&base, &holder_key)?,
        get(&setup, &holder_key)?,
        &FungibleStoreResource::struct_tag(),
    )?;
    let old_holder: FungibleStoreResource = bcs::from_bytes(&h0)?;
    let new_holder: FungibleStoreResource = bcs::from_bytes(&h1)?;
    ensure!(
        old_holder.metadata == AccountAddress::TEN
            && new_holder.metadata == old_holder.metadata
            && !old_holder.frozen
            && new_holder.frozen == old_holder.frozen
            && old_holder.balance == 0,
        "wrong holder store"
    );
    for (key, address) in [(&owner_key, owner), (&sponsor_key, sponsor)] {
        ensure!(
            !base.values.contains_key(key),
            "receiver store existed at genesis"
        );
        let slot = get(&setup, key)?;
        ensure!(
            slot.metadata().slot_deposit() == 0 && slot.metadata().bytes_deposit() == 0,
            "unexpected recipient slot liability"
        );
        let g = group(slot)?;
        ensure!(g.group.len() == 2, "unexpected recipient members");
        let core: ObjectCoreResource = bcs::from_bytes(
            g.group
                .get(&ObjectCoreResource::struct_tag())
                .context("no recipient core")?,
        )?;
        let coin: FungibleStoreResource = bcs::from_bytes(
            g.group
                .get(&FungibleStoreResource::struct_tag())
                .context("no recipient store")?,
        )?;
        let store = create_derived_object_address(address, AccountAddress::TEN);
        ensure!(
            core.owner == address
                && !core.allow_ungated_transfer
                && core.guid_creation_num == 0x4000000000001
                && core.transfer_events.count() == 0
                && core.transfer_events.key().get_creation_number() == 0x4000000000000
                && core.transfer_events.key().get_creator_address() == store
                && coin.metadata == AccountAddress::TEN
                && !coin.frozen,
            "invalid recipient group"
        );
    }
    let base_state = InMemoryStateStore::new_with_state_values(base.values.clone());
    let post_state = InMemoryStateStore::new_with_state_values(setup.values.clone());
    let balance = ranvier_aptos_executor::wire::deposit_transition::balance;
    ensure!(
        balance(&base_state, owner)? == 0
            && balance(&base_state, sponsor)? == 0
            && balance(&base_state, holder)? == 0,
        "base is not zero for tracked accounts"
    );
    let owner_amount = balance(&post_state, owner)?;
    let sponsor_amount = balance(&post_state, sponsor)?;
    let holder_amount = balance(&post_state, holder)?;
    ensure!(
        owner_amount == 100_000 && sponsor_amount.checked_add(holder_amount) == Some(1_000_000_000),
        "unexpected setup TAO flow"
    );
    let instance = "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb"
        .parse::<AccountAddress>()?
        .into_bytes();
    let prefix =
        ranvier_aptos_executor::wire::deposit_transition::move_prefix(&post_state, &instance)?;
    ensure!(
        prefix.count == 2 && prefix.cumulative_rao == 1_000_100_000,
        "unexpected consumed prefix"
    );
    let excluded = [cursor, metadata, holder_key, owner_key, sponsor_key];
    let mut values = setup.values.clone();
    for key in &excluded {
        match base.values.get(key) {
            Some(v) => {
                values.insert(key.clone(), v.clone());
            }
            None => {
                values.remove(key);
            }
        }
    }
    ensure!(
        setup
            .values
            .iter()
            .filter(|(k, _)| !excluded.contains(k))
            .all(|(k, v)| values.get(k) == Some(v))
            && values
                .iter()
                .filter(|(k, _)| !excluded.contains(k))
                .all(|(k, v)| setup.values.get(k) == Some(v)),
        "nonexcluded state mismatch"
    );
    // Genesis-created values carry no storage-deposit metadata. These are
    // metadata-only exclusions; the retained state value bytes never change.
    let normalized_keys: Vec<String> = values
        .iter()
        .filter(|(_, value)| !value.metadata().is_none())
        .map(|(key, _)| {
            bcs::to_bytes(key)
                .unwrap()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .collect();
    let slot_deposits = values
        .values()
        .try_fold(0u128, |sum, v| {
            sum.checked_add(u128::from(v.metadata().slot_deposit()))
        })
        .context("slot deposit overflow")?;
    let byte_deposits = values
        .values()
        .try_fold(0u128, |sum, v| {
            sum.checked_add(u128::from(v.metadata().bytes_deposit()))
        })
        .context("byte deposit overflow")?;
    ensure!(
        values.len() == 248
            && normalized_keys.len() == 11
            && slot_deposits == 440_000
            && byte_deposits == if diagnostic { 354_560 } else { 354_480 },
        "unexpected candidate inventory: {} slots, {} normalized, {slot_deposits} slot rao, {byte_deposits} byte rao", values.len(), normalized_keys.len()
    );
    for value in values.values_mut() {
        *value = StateValue::new_legacy(value.bytes().clone());
    }
    for value in values.values() {
        ensure!(
            value.metadata().is_none() && bcs::to_bytes(value)?.first() == Some(&0),
            "candidate slot is not legacy V0 without metadata"
        );
    }
    ensure!(
        setup
            .values
            .iter()
            .filter(|(k, _)| !excluded.contains(k))
            .all(|(k, v)| values.get(k).map(|value| value.bytes()) == Some(v.bytes())),
        "nonexcluded value bytes changed during metadata normalization"
    );
    let candidate_state = InMemoryStateStore::new_with_state_values(values.clone());
    ensure!(
        ranvier_aptos_executor::wire::deposit_transition::supply(&candidate_state)? == 0
            && ranvier_aptos_executor::wire::deposit_transition::move_prefix(
                &candidate_state,
                &instance
            )? == Default::default(),
        "candidate not zero"
    );
    let root = state_commitment(&values)?;
    let output = bcs::to_bytes(&Parent {
        tag: *b"RVAPAR01",
        version: 0,
        values,
    })?;
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(candidate_path)?
        .write_all(&output)?;
    if diagnostic {
        use ranvier_core::{tao_deposit_witness::DepositWitness, tao_deposits::TaoDeposit};
        let mut input = DepositWitness {
            instance,
            pre_version: 0,
            pre_state_root: *root.as_ref(),
            old: Default::default(),
            end: Default::default(),
            records: [(owner, 100_000), (sponsor, 1_000_000_000)]
                .into_iter()
                .map(|(address, amount_rao)| TaoDeposit {
                    move_receiver: address.into_bytes(),
                    native_refund_account: address.into_bytes(),
                    amount_rao,
                })
                .collect(),
        };
        input.end = input.fold().context("diagnostic deposit overflow")?;
        ensure!(input.end == prefix, "setup deposit prefix mismatch");
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(std::path::Path::new(candidate_path).with_file_name("deposit-input.bcs"))?
            .write_all(&input.encode())?;
    }
    println!(
        "{}",
        serde_json::json!({"candidate_root":format!("{root:x}"), "candidate_sha3":format!("{:x}", HashValue::sha3_256_of(&output)),
        "excluded_key_bcs":excluded.iter().map(|k| bcs::to_bytes(k).unwrap().iter().map(|b| format!("{b:02x}")).collect::<String>()).collect::<Vec<_>>(),
        "metadata_normalized_key_bcs":normalized_keys,
        "normalized_slot_deposits_rao":slot_deposits,"normalized_byte_deposits_rao":byte_deposits,
        "owner_rao":owner_amount,"sponsor_rao":sponsor_amount,"holding_rao":holder_amount,
        "consumed_prefix_digest":prefix.digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        "scope":"local draft projection; independent authority audit required"})
    );
    Ok(())
}
