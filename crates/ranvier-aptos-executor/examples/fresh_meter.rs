//! Observe the original production meter inside the native VM before validation starts.
mod read_witness;
use anyhow::{bail, ensure, Result};
use aptos_crypto::HashValue;
use aptos_gas_meter::{AptosGasMeter, GasAlgebra};
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::{
    on_chain_config::Features,
    state_store::{state_key::StateKey, TStateView},
    transaction::SignedTransaction,
};
use aptos_vm::{data_cache::AsMoveResolver, AptosVM};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_logging::log_schema::AdapterLogSchema;
use aptos_vm_types::{
    module_and_script_storage::AsAptosCodeStorage,
    storage::{io_pricing::IoPricing, space_pricing::DiskSpacePricing},
};
use ranvier_aptos_executor::wire::decode_snapshot;
use std::{env, fs, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, expected_root, signed, out, features_out] = args.as_slice() else {
        bail!("usage: fresh_meter PARENT.bcs ROOT_HEX SIGNED.bcs NEW_RECORD.bcs NEW_FEATURES_WITNESS.bcs")
    };
    let rows = decode_snapshot(&fs::read(parent)?)?;
    ensure!(
        rows.root == *expected_root && rows.chain_id == 4,
        "wrong local parent"
    );
    let root = HashValue::from_hex(expected_root)?;
    let state = InMemoryStateStore::new_with_state_values(
        rows.entries
            .into_iter()
            .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
            .collect::<Result<Vec<_>>>()?,
    );
    let signed = fs::read(signed)?;
    let hash = HashValue::sha3_256_of(&signed);
    let txn = bcs::from_bytes::<SignedTransaction>(&signed)?.check_signature()?;
    let env = AptosEnvironment::new(&state);
    let vm = AptosVM::new(&env, &state);
    let resolver = state.as_move_resolver();
    let storage = state.as_aptos_code_storage(&env);
    let mut record = None;
    let (status, _, _) = vm.execute_user_transaction_with_modified_gas_meter(
        &resolver,
        &storage,
        &txn,
        &AdapterLogSchema::new(state.id(), 0),
        |meter| {
            let f = env.features();
            let t = &meter.vm_gas_params().txn;
            let v4 = matches!(meter.io_pricing(), IoPricing::V4(_));
            let v2 = matches!(meter.disk_space_pricing(), DiskSpacePricing::V2);
            let values = (
                meter.feature_version(),
                u64::from(meter.balance()),
                u64::from(meter.algebra().balance_internal()),
                u64::from(t.max_aa_gas),
                u64::from(t.memory_quota),
                u64::from(meter.execution_gas_used()),
                u64::from(meter.io_gas_used()),
                u64::from(meter.storage_fee_used()),
                f.is_account_abstraction_enabled(),
                f.is_derivable_account_abstraction_enabled(),
                v4,
                v2,
            );
            println!("fresh meter: {values:?}");
            record = Some((b"RVGMTR01", *root.as_ref(), *hash.as_ref(), values));
            meter
        },
        &Default::default(),
    )?;
    ensure!(
        status == move_core_types::vm_status::VMStatus::Executed,
        "native VM failed: {status:?}"
    );
    let bytes = bcs::to_bytes(&record.unwrap())?;
    let (_, features) = read_witness::make(
        parent,
        expected_root,
        StateKey::on_chain_config::<Features>()?,
    )?;
    fs::File::create_new(features_out)?.write_all(&features)?;
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}
