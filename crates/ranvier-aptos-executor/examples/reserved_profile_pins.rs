// SPDX-License-Identifier: AGPL-3.0-or-later
//! Extract configuration evidence from the separately root-pinned local test parent.
//! This does not authenticate a production genesis or execute the publication gate.
#[allow(dead_code)]
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::AccountResource,
    on_chain_config::{FeatureFlag, Features, GasSchedule, GasScheduleV2},
    state_store::{state_key::StateKey, TStateView},
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use aptos_vm_environment::environment::AptosEnvironment;
use move_core_types::identifier::Identifier;
use move_vm_runtime::WithRuntimeEnvironment;
use ranvier_aptos_executor::{state_commitment, wire, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    let [parent_file, out] = args.as_slice() else {
        anyhow::bail!("usage: reserved_profile_pins PINNED_PARENT NEW_OUTPUT_DIR");
    };
    let bytes = fs::read(parent_file)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "9e3c3b2c25830d42e69be28ae9319f667e80422a332e511c2bf2dea9f2512749",
        "wrong parent bytes"
    );
    let parent = wire::decode_snapshot(&bytes)?;
    ensure!(
        parent.version == 1
            && parent.chain_id == 79
            && parent.root == "6b95c95fcdb75e0ec8e11b4d95992d4f4981ec32d5075dde098775a45a5c0994",
        "wrong parent binding"
    );
    let rows = parent
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    ensure!(
        format!("{:x}", state_commitment(&rows)?) == parent.root,
        "root mismatch"
    );
    let state = InMemoryStateStore::new_with_state_values(rows);
    let value = |key: StateKey| -> Result<Option<Vec<u8>>> {
        Ok(state.get_state_value(&key)?.map(|v| v.bytes().to_vec()))
    };
    let features_bytes =
        value(StateKey::on_chain_config::<Features>()?)?.context("missing features")?;
    let features: Features = bcs::from_bytes(&features_bytes)?;
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "bit36 enabled"
    );
    let gas_v1 = value(StateKey::on_chain_config::<GasSchedule>()?)?;
    let gas_v2 = value(StateKey::on_chain_config::<GasScheduleV2>()?)?.context("missing gas v2")?;
    let env = AptosEnvironment::new(&state);
    let option = env.runtime_environment().get_option_module_bytes();
    let mem = env.runtime_environment().get_mem_module_bytes();
    let hash = |data: &[u8]| format!("{:x}", HashValue::sha3_256_of(data));
    let (_, sponsor, _, _) = tao_genesis::actors();
    ensure!(
        sponsor.auth_key() == sponsor.address().to_vec(),
        "sponsor not key-derived"
    );
    ensure!(
        !sponsor.address().is_special() && *sponsor.address() != "0xa11ce".parse()?,
        "reserved sponsor"
    );
    let sponsor_account = state
        .get_resource::<AccountResource>(*sponsor.address())?
        .context("missing sponsor account")?;
    ensure!(
        sponsor_account.authentication_key() == sponsor.auth_key()
            && sponsor_account.sequence_number() == 1,
        "unexpected sponsor auth or sequence"
    );
    let sponsor_balance = tao_genesis::balance(&state, *sponsor.address())?;
    ensure!(sponsor_balance > 0, "sponsor unfunded");
    let sentinel = sponsor
        .transaction()
        .sequence_number(1)
        .chain_id(state.get_chain_id()?)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse()?,
            Identifier::new("transfer_coins")?,
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(sponsor.address())?, bcs::to_bytes(&1u64)?],
        ))
        .sign();
    sentinel.verify_signature()?;
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let sentinel_outputs = vm.execute(&state, vec![sentinel.clone()], Mode::SequentialOnly)?;
    ensure!(
        sentinel_outputs.len() == 1
            && sentinel_outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "sentinel failed on original parent: {:?}",
        sentinel_outputs.first().map(|o| o.status())
    );
    let report = serde_json::json!({
        "scope": "local test parent config; not production authority or gate verdict",
        "chain_id": state.get_chain_id()?.id(),
        "sentinel_sender": sponsor.address().to_hex_literal(),
        "sentinel_sequence": sponsor_account.sequence_number(),
        "sentinel_balance": sponsor_balance,
        "sentinel_sha3": hash(&bcs::to_bytes(&sentinel)?),
        "sentinel_output_sha3": hash(&bcs::to_bytes(&sentinel_outputs)?),
        "feature36": features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "feature41": features.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "features_sha3": hash(&features_bytes),
        "gas_v1_sha3": gas_v1.as_ref().map(|b| hash(b)),
        "gas_v2_sha3": hash(&gas_v2),
        "enable_enum_option": env.vm_config().enable_enum_option,
        "enable_framework_for_option": env.vm_config().enable_framework_for_option,
        "option_builtin_sha3": hash(&option),
        "mem_builtin_sha3": hash(&mem),
    });
    fs::create_dir(out)?;
    fs::write(out.join("sentinel.bcs"), bcs::to_bytes(&sentinel)?)?;
    fs::write(
        out.join("sentinel-outputs.bcs"),
        bcs::to_bytes(&sentinel_outputs)?,
    )?;
    fs::write(out.join("features.bcs"), features_bytes)?;
    if let Some(bytes) = gas_v1 {
        fs::write(out.join("gas-v1.bcs"), bytes)?;
    }
    fs::write(out.join("gas-v2.bcs"), gas_v2)?;
    fs::write(out.join("pins.json"), serde_json::to_vec_pretty(&report)?)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}
