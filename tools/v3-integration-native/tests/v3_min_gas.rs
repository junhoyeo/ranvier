// SPDX-License-Identifier: AGPL-3.0-or-later
//! A signed zero-price transaction is discarded on the v3 parent before any state
//! change. This fixture has a successful ordinary transfer as its positive control.
//! At the forced cap its transfer is discarded for insufficient maximum gas, so the
//! test does not use that path to attribute a rejection to gas price.
//! Inputs `RANVIER_V3_PARENT` and `RANVIER_V3_PROFILE` are required.
mod common;

use anyhow::{ensure, Result};
use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
use aptos_types::{
    on_chain_config::{GasScheduleV2, OnChainConfig},
    transaction::{ExecutionStatus, TransactionStatus},
};
use common::*;
use move_core_types::vm_status::StatusCode;
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;

// Keep the signed gas allowance identical for the ordinary positive and negative controls.
const MAX_GAS: u64 = 200_000;

fn transfer(sender: &Actor, price: u64) -> Result<aptos_types::transaction::SignedTransaction> {
    let recipient = Actor::from_seed(0x62).address;
    sign(
        sender,
        0,
        entry(
            "0x1::aptos_account",
            "transfer",
            vec![bcs::to_bytes(&recipient)?, bcs::to_bytes(&1000u64)?],
        )?,
        &Gas {
            price,
            max: MAX_GAS,
        },
        None,
    )
}

#[test]
fn signed_zero_price_is_discarded_on_v3_parent() -> Result<()> {
    let profile = load_profile()?;
    let mut chain = Chain::bind(load_parent()?, profile)?;
    let schedule = GasScheduleV2::fetch_config(&chain.parent).expect("gas schedule");
    let params = AptosGasParameters::from_on_chain_gas_schedule(
        &schedule.clone().into_btree_map(),
        schedule.feature_version,
    )
    .map_err(anyhow::Error::msg)?;
    let minimum: u64 = params.vm.txn.min_price_per_gas_unit.into();
    ensure!(minimum >= 1, "v3 minimum gas price is zero");
    assert_eq!(
        value(
            &chain.profile.data().spec.minimum_user_gas_unit_price,
            "minimum gas price"
        )?,
        minimum
    );

    let sender = Actor::from_seed(0x61);
    let recipient = Actor::from_seed(0x62);
    chain.deposit(&[sender.address, recipient.address], 1_000_000_000)?;
    let executor = AptosExecutor::new_v3_escrow(
        ExecutionSettings {
            concurrency_level: 1,
            max_gas_per_block: u64::MAX,
        },
        &chain.profile.data().spec,
        &chain.profile.spec_hash(),
    )?;

    // Positive control: the identical transfer at the minimum price is kept.
    let control = transfer(&sender, minimum)?;
    let kept = executor.execute(&chain.parent, vec![control], Mode::SequentialOnly)?;
    assert_eq!(kept.len(), 1);
    assert_eq!(
        kept[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );

    let zero = transfer(&sender, 0)?;
    let discarded = executor.execute(&chain.parent, vec![zero.clone()], Mode::SequentialOnly)?;
    assert_eq!(discarded.len(), 1);
    assert!(
        matches!(
            discarded[0].status(),
            TransactionStatus::Discard(StatusCode::GAS_UNIT_PRICE_BELOW_MIN_BOUND)
        ),
        "{:?}",
        discarded[0].status()
    );
    assert!(discarded[0].write_set().write_op_iter().next().is_none());
    assert!(discarded[0].events().is_empty());

    // Positive control through the same v3 envelope path, same signer and shape at the
    // minimum price: concrete VM effects prove the path executes the user.
    let control = transfer(&sender, minimum)?;
    let ordinary = chain.preview(&users(&[&control])?)?;
    assert_eq!(
        ordinary.outputs.len(),
        1,
        "ordinary control was not executed"
    );
    assert_eq!(
        ordinary.outputs[0].status(),
        &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    assert!(ordinary.outputs[0]
        .write_set()
        .write_op_iter()
        .next()
        .is_some());
    assert!(ordinary.transition.gas_used_total > 0);
    // The guest rejects the zero-price transaction from ordinary users.
    let rejected = chain
        .preview(&users(&[&zero])?)
        .err()
        .expect("ordinary zero-price user must fail the batch");
    assert!(
        rejected
            .to_string()
            .contains("user gas price below minimum"),
        "unexpected rejection: {rejected:#}"
    );
    Ok(())
}
