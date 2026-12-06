// SPDX-License-Identifier: AGPL-3.0-or-later
//! Trusted-local profile and direct-publish shape inspection; not execution.
mod read_witness;

use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::{Features, GasScheduleV2, OnChainConfig},
    state_store::state_key::StateKey,
    transaction::{authenticator::TransactionAuthenticator, SignedTransaction, TransactionPayload},
};
use move_binary_format::CompiledModule;
use std::{collections::BTreeSet, env, fs};

fn config<T: OnChainConfig>(parent: &str, root: &str) -> Result<(T, Vec<u8>)> {
    let (value, _) = read_witness::make(parent, root, StateKey::on_chain_config::<T>()?)?;
    let bytes = value.bytes().to_vec();
    Ok((T::deserialize_into_config(&bytes)?, bytes))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, version, publisher, module_path, metadata_path, signed_path] =
        args.as_slice()
    else {
        anyhow::bail!("usage: publish_calibration_profile PARENT ROOT VERSION EXPECTED_PUBLISHER MODULE.mv PACKAGE_METADATA.bcs SIGNED_TX.bcs");
    };
    let snapshot = ranvier_aptos_executor::wire::decode_snapshot(&fs::read(parent)?)?;
    ensure!(
        snapshot.root == *root && snapshot.version == version.parse::<u64>()?,
        "independent parent root/version mismatch"
    );
    let (features, feature_bytes): (Features, _) = config(parent, root)?;
    let (schedule, gas_bytes): (GasScheduleV2, _) = config(parent, root)?;
    let mut seen = BTreeSet::new();
    ensure!(
        schedule.entries.iter().all(|(key, _)| seen.insert(key)),
        "duplicate gas schedule key"
    );
    let verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
        schedule.feature_version,
        &features,
    );
    let deserializer =
        aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features);
    let module_bytes = fs::read(module_path)?;
    let module = CompiledModule::deserialize_with_config(&module_bytes, &deserializer)?;
    let metadata = fs::read(metadata_path)?;
    ensure!(!metadata.is_empty(), "empty package metadata");
    let signed_bytes = fs::read(signed_path)?;
    let tx: SignedTransaction = bcs::from_bytes(&signed_bytes)?;
    ensure!(
        bcs::to_bytes(&tx)? == signed_bytes,
        "noncanonical signed transaction"
    );
    ensure!(
        tx.chain_id().id() == snapshot.chain_id,
        "signed transaction chain mismatch"
    );
    ensure!(
        matches!(
            tx.authenticator_ref(),
            TransactionAuthenticator::Ed25519 { .. }
        ),
        "only legacy Ed25519 is supported by this shape inspector"
    );
    let expected_publisher: move_core_types::account_address::AccountAddress = publisher.parse()?;
    ensure!(tx.sender() == expected_publisher, "unexpected publisher");
    tx.clone()
        .check_signature()
        .context("invalid transaction signature")?;
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        anyhow::bail!("expected direct entry-function publish");
    };
    ensure!(
        entry.module().address() == &move_core_types::account_address::AccountAddress::ONE
            && entry.module().name().as_str() == "code"
            && entry.function().as_str() == "publish_package_txn"
            && entry.ty_args().is_empty()
            && entry.args().len() == 2,
        "not a direct code::publish_package_txn"
    );
    let embedded_metadata: Vec<u8> = bcs::from_bytes(&entry.args()[0])?;
    let modules: Vec<Vec<u8>> = bcs::from_bytes(&entry.args()[1])?;
    ensure!(
        embedded_metadata == metadata && modules.len() == 1 && modules[0] == module_bytes,
        "signed package does not contain exactly the supplied metadata and module"
    );
    ensure!(
        module.self_addr() == &tx.sender(),
        "module address differs from sender"
    );
    println!("parent_root={root} version={} chain={} gas_feature_version={} features_sha3={} gas_sha3={}",
        snapshot.version, snapshot.chain_id, schedule.feature_version,
        HashValue::sha3_256_of(&feature_bytes), HashValue::sha3_256_of(&gas_bytes));
    println!("derived_verifier={verifier:#?}\nderived_deserializer={deserializer:#?}");
    for (key, value) in &schedule.entries {
        if key.starts_with("txn.")
            || key.contains("max_transaction_size")
            || key.contains("max_execution_gas")
            || key.contains("max_gas")
            || key.contains("max_dependency")
        {
            println!("schedule.{key}={value}");
        }
    }
    println!("module={} module_bytes={} metadata_bytes={} raw_tx_bytes={} signed_tx_bytes={} max_gas={} gas_price={}",
        module.self_id(), module_bytes.len(), metadata.len(), tx.raw_txn_bytes_len(),
        signed_bytes.len(), tx.max_gas_amount(), tx.gas_unit_price());
    println!(
        "module_sha3={} metadata_sha3={} signed_sha3={}",
        HashValue::sha3_256_of(&module_bytes),
        HashValue::sha3_256_of(&metadata),
        HashValue::sha3_256_of(&signed_bytes)
    );
    println!("shape only: verification, admission, publish and actual runtime config are not established");
    Ok(())
}
