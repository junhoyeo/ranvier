// SPDX-License-Identifier: AGPL-3.0-or-later
//! Narrow issuance output checks. These checks do not establish code authority or finality.
use anyhow::{ensure, Result};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{ConcurrentSupplyResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource},
    state_store::{state_key::StateKey, StateView},
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use move_core_types::{account_address::AccountAddress, language_storage::TypeTag, move_resource::MoveStructType};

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
    ensure!(amount > 0 && output.status() == &TransactionStatus::Keep(ExecutionStatus::Success)
        && output.gas_used() == 0, "invalid system output status");
    let store = create_derived_object_address(receiver, AccountAddress::TEN);
    let events = output.events();
    let deposit_type: TypeTag = "0x1::fungible_asset::Deposit".parse()?;
    ensure!(events.len() == 1 && events[0].type_tag() == &deposit_type, "unexpected issuance events");
    let event: (AccountAddress, u64) = bcs::from_bytes(events[0].event_data())?;
    ensure!(event == (store, amount), "deposit event mismatch");
    let cursor = StateKey::resource(&AccountAddress::ONE, &"0x1::tao_deposit::Consumed".parse()?)?;
    let metadata = StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let recipient = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    ensure!(cursor != metadata && cursor != recipient && cursor != *coin_supply_key
        && metadata != recipient && metadata != *coin_supply_key && recipient != *coin_supply_key,
        "overlapping allowed keys");
    let mut seen = [false; 4];
    for (key, op) in output.write_set().write_op_iter() {
        let (index, creation) = if key == &cursor { (0, false) }
            else if key == &metadata { (1, false) }
            else if key == &recipient { (2, true) }
            else if key == coin_supply_key { (3, false) }
            else { anyhow::bail!("unexpected issuance write") };
        ensure!(!seen[index] && if creation { op.is_creation() } else { op.is_modification() },
            "unexpected issuance write operation");
        seen[index] = true;
    }
    ensure!(seen.iter().all(|present| *present), "missing issuance write");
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
) -> Result<()> {
    let store = create_derived_object_address(receiver, AccountAddress::TEN);
    let metadata = StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let recipient = StateKey::resource_group(&store, &ObjectGroupResource::struct_tag());
    let before = state.get_state_value(&metadata)?.ok_or_else(|| anyhow::anyhow!("missing metadata group"))?;
    let mut old: ObjectGroupResource = bcs::from_bytes(before.bytes())?;
    ensure!(state.get_state_value(&recipient)?.is_none(), "recipient store must be new");
    let mut after_meta = None;
    let mut after_recipient = None;
    for (key, op) in output.write_set().write_op_iter() {
        if key == &metadata { after_meta = op.bytes(); }
        if key == &recipient { after_recipient = op.bytes(); }
    }
    let mut new: ObjectGroupResource = bcs::from_bytes(after_meta.ok_or_else(|| anyhow::anyhow!("missing metadata write"))?)?;
    let supply = ConcurrentSupplyResource::struct_tag();
    ensure!(old.group.remove(&supply).is_some() && new.group.remove(&supply).is_some()
        && old == new, "unrelated metadata member changed");
    let group: ObjectGroupResource = bcs::from_bytes(after_recipient.ok_or_else(|| anyhow::anyhow!("missing recipient write"))?)?;
    ensure!(group.group.len() == 2, "unexpected recipient group members");
    let core: ObjectCoreResource = bcs::from_bytes(group.group.get(&ObjectCoreResource::struct_tag())
        .ok_or_else(|| anyhow::anyhow!("missing object core"))?)?;
    let coin: FungibleStoreResource = bcs::from_bytes(group.group.get(&FungibleStoreResource::struct_tag())
        .ok_or_else(|| anyhow::anyhow!("missing fungible store"))?)?;
    ensure!(core.owner == receiver && coin.metadata == AccountAddress::TEN, "wrong recipient object");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::state_store::state_key::inner::StateKeyInner;
    use ranvier_core::tao_deposit_witness::DepositWitness;

    #[test]
    fn retained_outputs_match_and_mutated_context_rejects() {
        let outputs: Vec<TransactionOutput> = bcs::from_bytes(include_bytes!(
            "../../../../fixtures/chain184-fresh-issuance-sparse/issuance-outputs.bcs"
        )).unwrap();
        let deposits = DepositWitness::decode(include_bytes!(
            "../../../../fixtures/chain184-fresh-issuance-sparse/deposit-input.bcs"
        )).unwrap();
        assert_eq!(outputs.len(), deposits.records.len());
        for (output, deposit) in outputs.iter().zip(deposits.records.iter()) {
            // Test-only extraction. The actual caller must authenticate CoinInfo.
            let table = output.write_set().write_op_iter()
                .find_map(|(key, _)| matches!(key.inner(), StateKeyInner::TableItem { .. }).then_some(key))
                .unwrap();
            let receiver = AccountAddress::new(deposit.move_receiver);
            assert!(check_issuance_output(output, receiver, deposit.amount_rao, table).is_ok());
            assert!(check_issuance_output(output, receiver, deposit.amount_rao + 1, table).is_err());
            assert!(check_issuance_output(output, AccountAddress::ONE, deposit.amount_rao, table).is_err());
            let wrong = StateKey::resource_group(&AccountAddress::ONE, &ObjectGroupResource::struct_tag());
            assert!(check_issuance_output(output, receiver, deposit.amount_rao, &wrong).is_err());
        }
    }
}
