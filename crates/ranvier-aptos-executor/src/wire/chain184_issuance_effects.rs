// SPDX-License-Identifier: AGPL-3.0-or-later
//! Narrow issuance output checks. These checks do not establish code authority or finality.
use anyhow::{ensure, Result};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        ConcurrentSupplyResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
    },
    state_store::{state_key::StateKey, StateView},
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use move_core_types::{
    account_address::AccountAddress, language_storage::TypeTag, move_resource::MoveStructType,
};

/// Accept only the observed private dispatch shape for a newly created receiver
/// store. `coin_supply_key` must be read from authenticated CoinInfo, not from
/// the output or another untrusted input. The caller also checks full pre/post
/// supply, receiver balance, deposit prefix and authenticated code authority.
pub fn check_issuance_output(
    output: &TransactionOutput,
    receiver: AccountAddress,
    amount: u64,
    coin_supply_key: &StateKey,
) -> Result<()> {
    ensure!(
        amount > 0
            && output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)
            && output.gas_used() == 0,
        "invalid system output status"
    );
    let store = create_derived_object_address(receiver, AccountAddress::TEN);
    let events = output.events();
    let deposit_type: TypeTag = "0x1::fungible_asset::Deposit".parse()?;
    ensure!(
        events.len() == 1 && events[0].is_v2() && events[0].type_tag() == &deposit_type,
        "unexpected issuance events"
    );
    let event: (AccountAddress, u64) = bcs::from_bytes(events[0].event_data())?;
    ensure!(event == (store, amount), "deposit event mismatch");
    let cursor = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let metadata =
        StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let recipient = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    ensure!(
        cursor != metadata
            && cursor != recipient
            && cursor != *coin_supply_key
            && metadata != recipient
            && metadata != *coin_supply_key
            && recipient != *coin_supply_key,
        "overlapping allowed keys"
    );
    let mut seen = [false; 4];
    for (key, op) in output.write_set().write_op_iter() {
        let (index, creation) = if key == &cursor {
            (0, false)
        } else if key == &metadata {
            (1, false)
        } else if key == &recipient {
            (2, true)
        } else if key == coin_supply_key {
            (3, false)
        } else {
            anyhow::bail!("unexpected issuance write")
        };
        ensure!(
            !seen[index]
                && if creation {
                    op.is_creation()
                } else {
                    op.is_modification()
                },
            "unexpected issuance write operation"
        );
        seen[index] = true;
    }
    ensure!(
        seen.iter().all(|present| *present),
        "missing issuance write"
    );
    Ok(())
}

fn check_slot_metadata(
    old: Option<&aptos_types::state_store::state_value::StateValueMetadata>,
    new: &aptos_types::state_store::state_value::StateValueMetadata,
) -> Result<()> {
    match old {
        Some(old) => ensure!(old == new, "storage metadata changed"),
        None => ensure!(
            new.slot_deposit() == 0 && new.bytes_deposit() == 0,
            "unexpected new storage liability"
        ),
    }
    Ok(())
}

fn check_coin_counter(before: &[u8], after: &[u8]) -> Result<()> {
    let before: u128 = bcs::from_bytes(before)?;
    let after: u128 = bcs::from_bytes(after)?;
    ensure!(before == after, "Coin supply changed");
    Ok(())
}

fn check_metadata_members(
    mut old: ObjectGroupResource,
    mut new: ObjectGroupResource,
    amount: u64,
) -> Result<()> {
    let supply = ConcurrentSupplyResource::struct_tag();
    let old_supply = old
        .group
        .remove(&supply)
        .ok_or_else(|| anyhow::anyhow!("missing old FA supply"))?;
    let new_supply = new
        .group
        .remove(&supply)
        .ok_or_else(|| anyhow::anyhow!("missing new FA supply"))?;
    let (before, old_max): (u128, u128) = bcs::from_bytes(&old_supply)?;
    let (after, new_max): (u128, u128) = bcs::from_bytes(&new_supply)?;
    ensure!(
        before.checked_add(u128::from(amount)) == Some(after) && old_max == new_max && old == new,
        "FA supply or unrelated metadata changed"
    );
    Ok(())
}

/// A resource-group write can otherwise conceal changes to unrelated members.
/// Restrict the metadata group to its supply member and a new recipient group
/// to exactly ObjectCore and FungibleStore. The enclosing execution additionally
/// checks the exact supply and balance deltas.
pub fn check_issuance_groups(
    state: &impl StateView,
    output: &TransactionOutput,
    receiver: AccountAddress,
    amount: u64,
    coin_supply_key: &StateKey,
) -> Result<()> {
    let store = create_derived_object_address(receiver, AccountAddress::TEN);
    let metadata =
        StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let recipient = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    let before = state
        .get_state_value(&metadata)?
        .ok_or_else(|| anyhow::anyhow!("missing metadata group"))?;
    let old: ObjectGroupResource = bcs::from_bytes(before.bytes())?;
    ensure!(
        state.get_state_value(&recipient)?.is_none(),
        "recipient store must be new"
    );
    let mut after_meta = None;
    let mut after_recipient = None;
    for (key, op) in output.write_set().write_op_iter() {
        if op.is_creation() {
            check_slot_metadata(None, op.metadata())?;
        } else {
            let prior = state
                .get_state_value(key)?
                .ok_or_else(|| anyhow::anyhow!("missing old slot"))?;
            check_slot_metadata(Some(prior.metadata()), op.metadata())?;
        }
        if key == coin_supply_key {
            let prior = state
                .get_state_value(key)?
                .ok_or_else(|| anyhow::anyhow!("missing Coin counter"))?;
            let after = op
                .bytes()
                .ok_or_else(|| anyhow::anyhow!("missing Coin counter write"))?;
            check_coin_counter(prior.bytes().as_ref(), after.as_ref())?;
        }
        if key == &metadata {
            after_meta = op.bytes();
        }
        if key == &recipient {
            after_recipient = op.bytes();
        }
    }
    let new: ObjectGroupResource =
        bcs::from_bytes(after_meta.ok_or_else(|| anyhow::anyhow!("missing metadata write"))?)?;
    check_metadata_members(old, new, amount)?;
    let group: ObjectGroupResource = bcs::from_bytes(
        after_recipient.ok_or_else(|| anyhow::anyhow!("missing recipient write"))?,
    )?;
    check_recipient_group(&group, receiver, store)
}

fn check_recipient_group(
    group: &ObjectGroupResource,
    receiver: AccountAddress,
    store: AccountAddress,
) -> Result<()> {
    ensure!(group.group.len() == 2, "unexpected recipient group members");
    let core: ObjectCoreResource = bcs::from_bytes(
        group
            .group
            .get(&ObjectCoreResource::struct_tag())
            .ok_or_else(|| anyhow::anyhow!("missing object core"))?,
    )?;
    let coin: FungibleStoreResource = bcs::from_bytes(
        group
            .group
            .get(&FungibleStoreResource::struct_tag())
            .ok_or_else(|| anyhow::anyhow!("missing fungible store"))?,
    )?;
    const INIT_GUID: u64 = 0x4000000000000;
    ensure!(
        core.owner == receiver
            && !core.allow_ungated_transfer
            && core.guid_creation_num == INIT_GUID + 1
            && core.transfer_events.count() == 0
            && core.transfer_events.key().get_creation_number() == INIT_GUID
            && core.transfer_events.key().get_creator_address() == store
            && coin.metadata == AccountAddress::TEN
            && !coin.frozen,
        "wrong recipient object"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::state_store::state_key::inner::StateKeyInner;
    use ranvier_core::tao_deposit_witness::DepositWitness;

    #[test]
    fn slot_metadata_preserved_and_new_deposit_zero() {
        use aptos_types::{
            on_chain_config::CurrentTimeMicroseconds, state_store::state_value::StateValueMetadata,
        };
        let time = CurrentTimeMicroseconds { microseconds: 1 };
        let old = StateValueMetadata::new(5, 2, &time);
        let zero = StateValueMetadata::new(0, 0, &time);
        assert!(check_slot_metadata(Some(&old), &old).is_ok());
        assert!(check_slot_metadata(Some(&old), &zero).is_err());
        assert!(check_slot_metadata(None, &zero).is_ok());
        assert!(check_slot_metadata(None, &old).is_err());
    }

    #[test]
    fn coin_counter_must_not_change() {
        let old = bcs::to_bytes(&10u128).unwrap();
        assert!(check_coin_counter(&old, &old).is_ok());
        assert!(check_coin_counter(&old, &bcs::to_bytes(&11u128).unwrap()).is_err());
    }

    #[test]
    fn metadata_member_mutations_reject() {
        let supply = ConcurrentSupplyResource::struct_tag();
        let unrelated = ObjectCoreResource::struct_tag();
        let mut old = ObjectGroupResource::default();
        old.group
            .insert(supply.clone(), bcs::to_bytes(&(10u128, 100u128)).unwrap());
        old.group.insert(unrelated.clone(), vec![2]);
        let mut valid = ObjectGroupResource::default();
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(15u128, 100u128)).unwrap());
        valid.group.insert(unrelated.clone(), vec![2]);
        let decode = |g: &ObjectGroupResource| bcs::from_bytes(&bcs::to_bytes(g).unwrap()).unwrap();
        assert!(check_metadata_members(decode(&old), decode(&valid), 5).is_ok());
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(14u128, 100u128)).unwrap());
        assert!(check_metadata_members(decode(&old), decode(&valid), 5).is_err());
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(15u128, 101u128)).unwrap());
        assert!(check_metadata_members(decode(&old), decode(&valid), 5).is_err());
        valid
            .group
            .insert(supply.clone(), bcs::to_bytes(&(15u128, 100u128)).unwrap());
        valid.group.insert(unrelated, vec![4]);
        assert!(check_metadata_members(decode(&old), decode(&valid), 5).is_err());
        valid.group.remove(&supply);
        assert!(check_metadata_members(decode(&old), valid, 5).is_err());
    }

    #[test]
    fn retained_outputs_match_and_mutated_context_rejects() {
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(include_bytes!(
            "../../../../fixtures/chain184-fresh-issuance-sparse/issuance-outputs.bcs"
        ))
        .unwrap();
        let deposits = DepositWitness::decode(include_bytes!(
            "../../../../fixtures/chain184-fresh-issuance-sparse/deposit-input.bcs"
        ))
        .unwrap();
        assert_eq!(outputs.len(), deposits.records.len());
        for (output, deposit) in outputs.iter().zip(deposits.records.iter()) {
            // Test-only extraction. The actual caller must authenticate CoinInfo.
            let table = output
                .write_set()
                .write_op_iter()
                .find_map(|(key, _)| {
                    matches!(key.inner(), StateKeyInner::TableItem { .. }).then_some(key)
                })
                .unwrap();
            let receiver = AccountAddress::new(deposit.move_receiver);
            assert!(check_issuance_output(output, receiver, deposit.amount_rao, table).is_ok());
            assert!(
                check_issuance_output(output, receiver, deposit.amount_rao + 1, table).is_err()
            );
            assert!(
                check_issuance_output(output, AccountAddress::ONE, deposit.amount_rao, table)
                    .is_err()
            );
            let wrong =
                StateKey::resource_group(&AccountAddress::ONE, &ObjectGroupResource::struct_tag());
            assert!(check_issuance_output(output, receiver, deposit.amount_rao, &wrong).is_err());
            let no_events = TransactionOutput::new(
                output.write_set().clone(),
                vec![],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                Default::default(),
            );
            assert!(
                check_issuance_output(&no_events, receiver, deposit.amount_rao, table).is_err()
            );
            let mut writes: Vec<_> = output.write_set().clone().into_write_op_iter().collect();
            writes.pop();
            let missing_write = TransactionOutput::new(
                aptos_types::write_set::WriteSet::new(writes).unwrap(),
                output.events().to_vec(),
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                Default::default(),
            );
            assert!(
                check_issuance_output(&missing_write, receiver, deposit.amount_rao, table).is_err()
            );
            let original = &output.events()[0];
            let legacy = aptos_types::contract_event::ContractEvent::new_v1(
                aptos_types::event::EventKey::new(0, receiver),
                0,
                original.type_tag().clone(),
                original.event_data().to_vec(),
            )
            .unwrap();
            let wrong_event = TransactionOutput::new(
                output.write_set().clone(),
                vec![legacy],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                Default::default(),
            );
            assert!(
                check_issuance_output(&wrong_event, receiver, deposit.amount_rao, table).is_err()
            );
            let store = create_derived_object_address(receiver, AccountAddress::TEN);
            let key = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
            let bytes = output
                .write_set()
                .get_write_op(&key)
                .unwrap()
                .bytes()
                .unwrap();
            let mut group: ObjectGroupResource = bcs::from_bytes(bytes).unwrap();
            assert!(check_recipient_group(&group, receiver, store).is_ok());
            let tag = ObjectCoreResource::struct_tag();
            let core_bytes = group.group.get(&tag).unwrap().clone();
            let mut core: ObjectCoreResource = bcs::from_bytes(&core_bytes).unwrap();
            core.allow_ungated_transfer = true;
            group
                .group
                .insert(tag.clone(), bcs::to_bytes(&core).unwrap());
            assert!(check_recipient_group(&group, receiver, store).is_err());
            core.allow_ungated_transfer = false;
            core.guid_creation_num += 1;
            group
                .group
                .insert(tag.clone(), bcs::to_bytes(&core).unwrap());
            assert!(check_recipient_group(&group, receiver, store).is_err());
            core.guid_creation_num -= 1;
            core.transfer_events = aptos_types::event::EventHandle::new(
                aptos_types::event::EventKey::new(0x4000000000000, store),
                1,
            );
            group
                .group
                .insert(tag.clone(), bcs::to_bytes(&core).unwrap());
            assert!(check_recipient_group(&group, receiver, store).is_err());
            core.transfer_events = aptos_types::event::EventHandle::new(
                aptos_types::event::EventKey::new(0, store),
                0,
            );
            group.group.insert(tag, bcs::to_bytes(&core).unwrap());
            assert!(check_recipient_group(&group, receiver, store).is_err());
            let mut group: ObjectGroupResource = bcs::from_bytes(bytes).unwrap();
            let tag = FungibleStoreResource::struct_tag();
            let mut coin: FungibleStoreResource =
                bcs::from_bytes(group.group.get(&tag).unwrap()).unwrap();
            coin.frozen = true;
            group.group.insert(tag, bcs::to_bytes(&coin).unwrap());
            assert!(check_recipient_group(&group, receiver, store).is_err());
        }
    }
}
