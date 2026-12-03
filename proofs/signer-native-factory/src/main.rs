#![cfg_attr(target_os = "zkvm", no_main)]
#[rustfmt::skip]
#[path = "upstream/signer.rs"]
mod signer;
use aptos_gas_algebra::GasExpression;
use aptos_gas_schedule::{
    gas_params::natives::move_stdlib::SIGNER_BORROW_ADDRESS_BASE, AptosGasParameters,
    FromOnChainGasSchedule,
};
use aptos_native_interface::SafeNativeBuilder;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{ModuleId, StructTag},
};
use move_vm_runtime::{
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    native_functions::make_table_from_iter,
    AsUnsyncModuleStorage, InstantiatedFunctionLoader, LegacyLoaderConfig, RuntimeEnvironment,
};
use move_vm_test_utils::{
    gas_schedule::{Gas, GasStatus, INITIAL_COST_SCHEDULE},
    InMemoryStorage,
};
use ranvier_authenticated_module_read::{verify_module_read, verify_resource_inclusion};
use ranvier_native_config::{
    chain_id::ChainId,
    on_chain_config::{Features, TimedFeaturesBuilder},
};

type Witness<'a> = (&'a [u8], Vec<[u8; 32]>);
fn config<'a>(root: &[u8; 32], tag: &str, witness: &'a [u8]) -> &'a [u8] {
    let (v, s): Witness = bcs::from_bytes(witness).expect("config witness BCS");
    let tag: StructTag = tag.parse().expect("config type");
    verify_resource_inclusion(root, &AccountAddress::ONE, &tag, v, &s)
        .expect("invalid config inclusion")
}

fn resolve(root: [u8; 32], input: &[u8]) -> Vec<u8> {
    let (gas, features, chain, reconfiguration, signer_module): (
        &[u8],
        &[u8],
        &[u8],
        &[u8],
        &[u8],
    ) = bcs::from_bytes(input).expect("five serialized native witnesses");
    let (version, entries): (u64, Vec<(String, u64)>) =
        bcs::from_bytes(config(&root, "0x1::gas_schedule::GasScheduleV2", gas)).unwrap();
    let features: Features =
        bcs::from_bytes(config(&root, "0x1::features::Features", features)).unwrap();
    let chain: ChainId = bcs::from_bytes(config(&root, "0x1::chain_id::ChainId", chain)).unwrap();
    // ConfigurationResource: epoch, last_reconfiguration_time, EventHandle{count,key}.
    let (_, last_reconfiguration_time, _): (u64, u64, (u64, (u64, AccountAddress))) =
        bcs::from_bytes(config(
            &root,
            "0x1::reconfiguration::Configuration",
            reconfiguration,
        ))
        .unwrap();
    let params =
        AptosGasParameters::from_on_chain_gas_schedule(&entries.into_iter().collect(), version)
            .expect("full gas schedule");
    let base_cost: u64 = SIGNER_BORROW_ADDRESS_BASE
        .evaluate(version, &params.natives)
        .into();
    let timed = TimedFeaturesBuilder::new(chain, last_reconfiguration_time).build();
    let mut builder = SafeNativeBuilder::new(
        version,
        params.natives,
        params.vm.misc,
        timed,
        features,
        None,
    );
    // The stdlib registers this native inside the same incremental-charging scope.
    let table = builder.with_incremental_gas_charging(false, |builder| {
        make_table_from_iter(
            AccountAddress::ONE,
            signer::make_all(builder).map(|(name, f)| ("signer".to_owned(), name, f)),
        )
    });
    let mut storage = InMemoryStorage::new_with_runtime_environment(RuntimeEnvironment::new(table));
    let id = ModuleId::new(AccountAddress::ONE, ident_str!("signer").to_owned());
    let (value, path): Witness = bcs::from_bytes(signer_module).expect("signer module witness BCS");
    let bytes =
        verify_module_read(&root, &id, value, &path).expect("invalid signer module inclusion");
    storage.add_module_bytes(id.address(), id.name(), bytes.to_vec().into());
    let code = storage.as_unsync_module_storage();
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let mut meter = GasStatus::new(INITIAL_COST_SCHEDULE.clone(), Gas::new(1_000));
    let name = ident_str!("borrow_address");
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    let function = dispatch_loader!(&code, loader, {
        loader.load_instantiated_function(&config, &mut meter, &mut context, &id, name, &[])
    })
    .expect("verified module and function");
    assert!(function.is_native());
    function
        .get_native()
        .expect("missing native implementation");
    bcs::to_bytes(&(b"RVSNAT01", root, id, name.as_str(), version, base_cost)).unwrap()
}

#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec().try_into().expect("32-byte root");
    let record = resolve(root, &sp1_zkvm::io::read_vec());
    sp1_zkvm::io::commit_slice(&record);
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: signer-native-factory ROOT.bin WITNESSES.bcs NEW_REPORT.bcs".into());
    }
    let root = fs::read(&args[0])?.try_into().map_err(|_| "32-byte root")?;
    let report = resolve(root, &fs::read(&args[1])?);
    fs::File::create_new(&args[2])?.write_all(&report)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: [u8; 32] =
        *include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
    fn inputs(wrong_module: bool) -> Vec<u8> {
        let gas: &[u8] =
            include_bytes!("../../authenticated-signer-gas/fixture/gas-schedule-v2-read.bcs");
        let (features, chain, config, signer): (&[u8], &[u8], &[u8], &[u8]) =
            bcs::from_bytes(include_bytes!("../fixture/non-gas-witnesses.bcs")).unwrap();
        bcs::to_bytes(&(
            gas,
            features,
            chain,
            config,
            if wrong_module { gas } else { signer },
        ))
        .unwrap()
    }
    #[test]
    fn resolves_signer_native_at_pinned_parent() {
        let bytes = resolve(ROOT, &inputs(false));
        let (domain, root, id, name, version, cost): (
            [u8; 8],
            [u8; 32],
            ModuleId,
            String,
            u64,
            u64,
        ) = bcs::from_bytes(&bytes).unwrap();
        assert_eq!(&domain, b"RVSNAT01");
        assert_eq!(root, ROOT);
        assert_eq!(
            id,
            ModuleId::new(AccountAddress::ONE, ident_str!("signer").to_owned())
        );
        assert_eq!(name, "borrow_address");
        assert_eq!((version, cost), (43, 735));
    }
    #[test]
    #[should_panic(expected = "invalid signer module inclusion")]
    fn does_not_accept_a_resource_as_the_signer_module() {
        resolve(ROOT, &inputs(true));
    }
}
