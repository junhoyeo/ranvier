// SPDX-License-Identifier: AGPL-3.0-or-later
#![cfg_attr(target_os = "zkvm", no_main)]

use aptos_native_interface::SafeNativeBuilder;
use move_binary_format::CompiledModule;
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::ModuleId};
use move_vm_runtime::{
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    move_vm::MoveVM,
    native_extensions::NativeContextExtensions,
    native_functions::make_table_from_iter,
    AsUnsyncCodeStorage, InstantiatedFunctionLoader, LegacyLoaderConfig, RuntimeEnvironment,
};
use move_vm_test_utils::InMemoryStorage;
use ranvier_legacy_production_meter::{
    memory::MemoryTrackedGasMeter,
    resolver::NoopBlockSynchronizationKillSwitch,
    storage::{
        change_set_configs::ChangeSetConfigs,
        io_pricing::{IoPricing, IoPricingV4},
        space_pricing::DiskSpacePricing,
        StorageGasParameters,
    },
    AptosGasMeter, GasAlgebra, StandardGasAlgebra, StandardGasMeter,
};
use ranvier_signer_native_factory::{verified_config, VerifiedConfig};

#[path = "upstream/hash.rs"]
mod hash;
#[allow(dead_code, unused_imports)]
#[path = "upstream/prod_configs.rs"]
mod prod_configs;

const MODULES: &[&[u8]] = &[
    include_bytes!("../../hash-native-bench/fixtures/bcs.mv"),
    include_bytes!("../../hash-native-bench/fixtures/ed25519.mv"),
    include_bytes!("../../hash-native-bench/fixtures/error.mv"),
    include_bytes!("../../hash-native-bench/fixtures/features.mv"),
    include_bytes!("../../hash-native-bench/fixtures/hash.mv"),
    include_bytes!("../../hash-native-bench/fixtures/mem.mv"),
    include_bytes!("../../hash-native-bench/fixtures/option.mv"),
    include_bytes!("../../hash-native-bench/fixtures/signer.mv"),
    include_bytes!("../../hash-native-bench/fixtures/string.mv"),
    include_bytes!("../../hash-native-bench/fixtures/type_info.mv"),
    include_bytes!("../../hash-native-bench/fixtures/vector.mv"),
    include_bytes!("../../hash-native-bench/fixtures/work.mv"),
];
// Diagnostic safeguards, not protocol limits.
const MAX_RECORD: usize = 8250;
const MAX_VECTOR: usize = 4096;
const MAX_COUNT: u64 = 1_000_000;
const MAX_BUDGET: u64 = 2_000_000;

// Balance, execution, I/O and storage fee in their raw algebra units.
fn snapshot(meter: &impl AptosGasMeter) -> (u64, u64, u64, u64) {
    let gas = meter.algebra();
    (
        u64::from(gas.balance_internal()),
        u64::from(gas.execution_gas_used()),
        u64::from(gas.io_gas_used()),
        u64::from(gas.storage_fee_used()),
    )
}

fn execute(record: &[u8]) -> Result<Vec<u8>, String> {
    if record.len() > MAX_RECORD {
        return Err("record cap exceeded".into());
    }
    // (mode, count, starting external gas budget, seed, expected number, input, expected bytes).
    let (mode, count, budget, seed, expected_num, input, expected): (
        u8,
        u64,
        u64,
        u64,
        u64,
        Vec<u8>,
        Vec<u8>,
    ) = bcs::from_bytes(record).map_err(|e| format!("invalid record: {e}"))?;
    if count > MAX_COUNT
        || budget == 0
        || budget > MAX_BUDGET
        || input.len() > MAX_VECTOR
        || expected.len() > MAX_VECTOR
    {
        return Err("diagnostic cap exceeded".into());
    }
    match mode {
        0 | 1 if !input.is_empty() || !expected.is_empty() => {
            return Err("numeric workload has unused vector fields".into());
        }
        2 if seed != 0 || expected_num != 0 => {
            return Err("hash workload has unused numeric fields".into());
        }
        0..=2 => {}
        _ => return Err("unsupported workload".into()),
    }
    let gas: &[u8] =
        include_bytes!("../../authenticated-signer-gas/fixture/gas-schedule-v2-read.bcs");
    let root = *include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
    let witnesses = include_bytes!("../../signer-native-factory/fixture/non-gas-witnesses.bcs");
    let (features, chain, reconfiguration, signer): (&[u8], &[u8], &[u8], &[u8]) =
        bcs::from_bytes(witnesses).map_err(|e| format!("invalid witnesses: {e}"))?;
    let input_config = bcs::to_bytes(&(gas, features, chain, reconfiguration, signer))
        .map_err(|e| format!("configuration encode: {e}"))?;
    let VerifiedConfig {
        version,
        params,
        timed,
        features,
        ..
    } = verified_config(root, &input_config);
    if version < 12 {
        return Err("unsupported pre-V4 IO schedule".into());
    }
    let vm_config = prod_configs::aptos_prod_vm_config(
        version,
        &features,
        &timed,
        prod_configs::aptos_prod_ty_builder(version, &params),
    );
    let mut builder = SafeNativeBuilder::new(
        version,
        params.natives.clone(),
        params.vm.misc.clone(),
        timed,
        features.clone(),
        None,
    );
    let native_table = builder.with_incremental_gas_charging(false, |builder| {
        make_table_from_iter(
            AccountAddress::ONE,
            hash::make_all(builder).map(|(name, native)| ("hash".to_owned(), name, native)),
        )
    });
    let storage_params = StorageGasParameters {
        io_pricing: IoPricing::V4(IoPricingV4),
        space_pricing: DiskSpacePricing::new(version, &features),
        change_set_configs: ChangeSetConfigs::new(version, &params),
    };
    let kill_switch = NoopBlockSynchronizationKillSwitch {};
    // Same composition and arguments as pinned make_prod_gas_meter; this is not a transaction.
    let algebra = StandardGasAlgebra::new(
        version,
        params.vm,
        storage_params,
        false,
        aptos_gas_algebra::Gas::new(budget),
        &kill_switch,
    );
    let mut meter = MemoryTrackedGasMeter::new(StandardGasMeter::new(algebra));
    let scale = u64::from(meter.gas_unit_scaling_factor());
    let mut storage = InMemoryStorage::new_with_runtime_environment(
        RuntimeEnvironment::new_with_config(native_table, vm_config),
    );
    for bytes in MODULES {
        let module =
            CompiledModule::deserialize(bytes).map_err(|e| format!("invalid module: {e:?}"))?;
        let id = module.self_id();
        storage.add_module_bytes(id.address(), id.name(), bytes.to_vec().into());
    }
    let code = storage.as_unsync_code_storage();
    let mut cache = TransactionDataCache::empty();
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    let address =
        AccountAddress::from_hex_literal("0xbec1").map_err(|e| format!("bad address: {e:?}"))?;
    let module = ModuleId::new(address, ident_str!("work").to_owned());
    let (name, args) = match mode {
        0 => (
            ident_str!("arithmetic"),
            vec![
                bcs::to_bytes(&count),
                bcs::to_bytes(&seed),
                bcs::to_bytes(&expected_num),
            ],
        ),
        1 => (
            ident_str!("vector_grow"),
            vec![
                bcs::to_bytes(&count),
                bcs::to_bytes(&seed),
                bcs::to_bytes(&expected_num),
            ],
        ),
        2 => (
            ident_str!("sha3_chain"),
            vec![
                bcs::to_bytes(&count),
                bcs::to_bytes(&input),
                bcs::to_bytes(&expected),
            ],
        ),
        _ => return Err("unsupported workload".into()),
    };
    let args = args
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("argument encode: {e}"))?;
    let before = snapshot(&meter);
    let (after_load, outcome) = dispatch_loader!(&code, loader, {
        match loader.load_instantiated_function(
            &config,
            &mut meter,
            &mut context,
            &module,
            name,
            &[],
        ) {
            Err(err) => (snapshot(&meter), Err(format!("load: {err:?}"))),
            Ok(function) => {
                let loaded = snapshot(&meter);
                let result = MoveVM::execute_loaded_function(
                    function,
                    args,
                    &mut MoveVmDataCacheAdapter::new(&mut cache, &storage, &loader),
                    &mut meter,
                    &mut context,
                    &mut NativeContextExtensions::default(),
                    &loader,
                )
                .map_err(|e| format!("execution: {e:?}"));
                (loaded, result)
            }
        }
    });
    let after = snapshot(&meter);
    meter
        .algebra()
        .check_consistency()
        .map_err(|e| format!("meter inconsistent: {e:?}"))?;
    let status = match outcome {
        Err(err) => err,
        Ok(result) => {
            if !result.return_values.is_empty() || !result.mutable_reference_outputs.is_empty() {
                return Err("unexpected return values".into());
            }
            let effects = cache
                .into_effects(&code)
                .map_err(|e| format!("effects failed: {e:?}"))?;
            if !effects.accounts().is_empty() {
                return Err("unexpected account effects".into());
            }
            "success".to_owned()
        }
    };
    // Start/load/end cumulative raw counters; external gas can round differently.
    bcs::to_bytes(&(
        b"RVWORK01",
        root,
        record,
        status,
        version,
        scale,
        before,
        after_load,
        after,
    ))
    .map_err(|e| format!("receipt encode: {e}"))
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let record = sp1_zkvm::io::read_vec();
    let result = execute(&record).expect("work-gas diagnostic failed");
    sp1_zkvm::io::commit_slice(&result);
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let mut args = env::args_os().skip(1);
    let input = args
        .next()
        .ok_or("usage: ranvier-work-gas-bench INPUT NEW_OUTPUT")?;
    let output = args.next().ok_or("missing output")?;
    if args.next().is_some() {
        return Err("unexpected arguments".into());
    }
    let result = execute(&fs::read(input)?)?;
    fs::File::create_new(output)?.write_all(&result)?;
    Ok(())
}
