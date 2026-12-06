// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local fixture setup only. The starting root and version are operator pins.
use anyhow::{ensure, Context, Result};
use aptos_keygen::KeyGen;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::FeatureFlag,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewResult, TStateView,
    },
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{
    state_commitment, wire, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{env, fs, path::Path};

struct VersionedView<'a> {
    state: &'a InMemoryStateStore,
    parent_version: u64,
}

impl TStateView for VersionedView<'_> {
    type Key = StateKey;

    fn next_version(&self) -> u64 {
        self.parent_version + 1
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.state.get_usage()
    }

    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.state
                .get_state_value(key)?
                .map(|v| (self.parent_version, v)),
        ))
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, version, amount, faucet_sequence, max_gas, gas_price, expiry, block_gas, out] =
        args.as_slice()
    else {
        anyhow::bail!("usage: publish_calibration_fund PARENT ROOT VERSION AMOUNT FAUCET_SEQ MAX_GAS GAS_PRICE EXPIRY_SECS BLOCK_GAS NEW_DIR");
    };
    let rows = wire::decode_snapshot(&fs::read(parent)?)?;
    let version: u64 = version.parse()?;
    ensure!(
        rows.root == *root && rows.version == version,
        "parent root/version mismatch"
    );
    let funded_version = version.checked_add(1).context("version overflow")?;
    ensure!(funded_version < u64::MAX, "funded parent version exhausted");
    let amount: u64 = amount.parse()?;
    ensure!(amount > 0, "funding amount must be positive");
    let mut snapshot = StateSnapshot::new();
    for (k, v) in rows.entries {
        let key: StateKey = bcs::from_bytes(&k)?;
        let value: StateValue = bcs::from_bytes(&v)?;
        ensure!(snapshot.insert(key, value).is_none(), "duplicate state key");
    }
    let state = InMemoryStateStore::new_with_state_values(snapshot.clone());
    ensure!(
        !state
            .get_features()?
            .is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "unsupported delayed-field profile"
    );
    let mut keys = KeyGen::from_seed([72; 32]);
    let publisher = Account::new_from_seed(&mut keys);
    ensure!(
        state
            .get_resource::<aptos_types::account_config::AccountResource>(*publisher.address())?
            .is_none()
            && state.get_apt_balance(*publisher.address())? == 0,
        "publisher exists or has a balance"
    );
    let faucet = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?);
    let entry = EntryFunction::new(
        "0x1::aptos_account".parse()?,
        Identifier::new("transfer")?,
        vec![],
        vec![bcs::to_bytes(publisher.address())?, bcs::to_bytes(&amount)?],
    );
    let tx = faucet
        .transaction()
        .chain_id(ChainId::new(rows.chain_id))
        .sequence_number(faucet_sequence.parse()?)
        .max_gas_amount(max_gas.parse()?)
        .gas_unit_price(gas_price.parse()?)
        .ttl(expiry.parse()?)
        .entry_function(entry)
        .sign();
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: block_gas.parse()?,
    })?;
    let output = vm.execute(
        &VersionedView {
            state: &state,
            parent_version: version,
        },
        vec![tx.clone()],
        Mode::SequentialOnly,
    )?;
    ensure!(
        output.len() == 1
            && output[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "funding did not succeed"
    );
    state.apply_write_set(output[0].write_set())?;
    ensure!(
        state.get_apt_balance(*publisher.address())? == amount,
        "incorrect funded balance"
    );
    let resource =
        state.get_resource::<aptos_types::account_config::AccountResource>(*publisher.address())?;
    if let Some(resource) = resource {
        ensure!(
            resource.sequence_number() == 0
                && resource.authentication_key() == publisher.auth_key(),
            "funded account authorization or sequence mismatch"
        );
    } else {
        ensure!(
            state
                .get_features()?
                .is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
                && publisher.auth_key() == publisher.address().to_vec(),
            "missing non-default account resource"
        );
    }
    let root_after = state_commitment(&state.to_btree_map())?;
    let replay = InMemoryStateStore::new_with_state_values(snapshot);
    let replay_output = vm.execute(
        &VersionedView {
            state: &replay,
            parent_version: version,
        },
        vec![tx.clone()],
        Mode::SequentialOnly,
    )?;
    ensure!(
        bcs::to_bytes(&output)? == bcs::to_bytes(&replay_output)?,
        "funding replay output mismatch"
    );
    replay.apply_write_set(replay_output[0].write_set())?;
    ensure!(
        state_commitment(&replay.to_btree_map())? == root_after,
        "funding replay root mismatch"
    );
    let dir = Path::new(out);
    fs::create_dir(dir).context("create new output directory")?;
    fs::write(dir.join("funding-signed.bcs"), bcs::to_bytes(&vec![tx])?)?;
    fs::write(dir.join("funding-output.bcs"), bcs::to_bytes(&output)?)?;
    fs::write(
        dir.join("funded-parent.bcs"),
        wire::encode_parent(funded_version, state.to_btree_map())?,
    )?;
    println!("publisher={} parent_root={} parent_version={} funded_root={:x} funded_version={} gas_used={}",
        publisher.address(), root, version, root_after, funded_version, output[0].gas_used());
    Ok(())
}
