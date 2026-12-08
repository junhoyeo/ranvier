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
use move_vm_test_utils::{
    gas_schedule::{Gas, GasStatus, INITIAL_COST_SCHEDULE},
    InMemoryStorage,
};
use ranvier_signer_native_factory::{verified_config, VerifiedConfig};

#[path = "upstream/hash.rs"]
mod hash;

const MODULES: &[&[u8]] = &[
    include_bytes!("../fixtures/bcs.mv"),
    include_bytes!("../fixtures/ed25519.mv"),
    include_bytes!("../fixtures/error.mv"),
    include_bytes!("../fixtures/features.mv"),
    include_bytes!("../fixtures/hash.mv"),
    include_bytes!("../fixtures/mem.mv"),
    include_bytes!("../fixtures/option.mv"),
    include_bytes!("../fixtures/signer.mv"),
    include_bytes!("../fixtures/string.mv"),
    include_bytes!("../fixtures/type_info.mv"),
    include_bytes!("../fixtures/vector.mv"),
    include_bytes!("../fixtures/work.mv"),
];
// Local diagnostic caps, not protocol, gas or proving limits.
const MAX_INPUT_BYTES: usize = 4096;
const MAX_ITERATIONS: u64 = 100;

fn execute(record: &[u8]) -> Result<Vec<u8>, String> {
    if record.len() > 8204 {
        return Err("diagnostic record cap exceeded".into());
    }
    let (iterations, input, expected): (u64, Vec<u8>, Vec<u8>) =
        bcs::from_bytes(record).map_err(|e| format!("invalid record: {e}"))?;
    if iterations > MAX_ITERATIONS
        || input.len() > MAX_INPUT_BYTES
        || expected.len() > MAX_INPUT_BYTES
    {
        return Err("diagnostic input cap exceeded".into());
    }
    // Independently specified fixture root. This is not an accepted chain head.
    let root = *include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
    let gas: &[u8] =
        include_bytes!("../../authenticated-signer-gas/fixture/gas-schedule-v2-read.bcs");
    let witnesses = include_bytes!("../../signer-native-factory/fixture/non-gas-witnesses.bcs");
    let (features, chain, reconfiguration, signer): (&[u8], &[u8], &[u8], &[u8]) =
        bcs::from_bytes(witnesses).map_err(|e| format!("invalid fixture witnesses: {e}"))?;
    let config = bcs::to_bytes(&(gas, features, chain, reconfiguration, signer))
        .map_err(|e| format!("config encoding failed: {e}"))?;
    let VerifiedConfig {
        version,
        params,
        timed,
        features,
        ..
    } = verified_config(root, &config);
    let mut builder = SafeNativeBuilder::new(
        version,
        params.natives,
        params.vm.misc,
        timed,
        features,
        None,
    );
    let table = builder.with_incremental_gas_charging(false, |builder| {
        make_table_from_iter(
            AccountAddress::ONE,
            hash::make_all(builder).map(|(name, function)| ("hash".to_owned(), name, function)),
        )
    });
    let env = RuntimeEnvironment::new(table);
    let mut storage = InMemoryStorage::new_with_runtime_environment(env);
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
    // Test meter headroom, not production gas or a proving limit.
    let mut meter = GasStatus::new(INITIAL_COST_SCHEDULE.clone(), Gas::new(100_000_000));
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    let address =
        AccountAddress::from_hex_literal("0xbec1").map_err(|e| format!("bad address: {e:?}"))?;
    let module = ModuleId::new(address, ident_str!("work").to_owned());
    let args = vec![
        bcs::to_bytes(&iterations),
        bcs::to_bytes(&input),
        bcs::to_bytes(&expected),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| format!("argument encoding failed: {e}"))?;
    let output = dispatch_loader!(&code, loader, {
        let function = loader
            .load_instantiated_function(
                &config,
                &mut meter,
                &mut context,
                &module,
                ident_str!("sha3_chain"),
                &[],
            )
            .map_err(|e| format!("load failed: {e:?}"))?;
        MoveVM::execute_loaded_function(
            function,
            args,
            &mut MoveVmDataCacheAdapter::new(&mut cache, &storage, &loader),
            &mut meter,
            &mut context,
            &mut NativeContextExtensions::default(),
            &loader,
        )
        .map_err(|e| format!("Move execution failed: {e:?}"))
    })?;
    if !output.return_values.is_empty() || !output.mutable_reference_outputs.is_empty() {
        return Err("unexpected return values".into());
    }
    let effects = cache
        .into_effects(&code)
        .map_err(|e| format!("effects failed: {e:?}"))?;
    if !effects.accounts().is_empty() {
        return Err("unexpected account effects".into());
    }
    Ok(record.to_vec())
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let record = sp1_zkvm::io::read_vec();
    let result = execute(&record).expect("hash diagnostic failed");
    sp1_zkvm::io::commit_slice(&result);
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let mut args = env::args_os().skip(1);
    let input = args
        .next()
        .ok_or("usage: ranvier-hash-native-bench INPUT NEW_OUTPUT")?;
    let output = args.next().ok_or("missing output")?;
    if args.next().is_some() {
        return Err("unexpected arguments".into());
    }
    let result = execute(&fs::read(input)?)?;
    fs::File::create_new(output)?.write_all(&result)?;
    Ok(())
}
