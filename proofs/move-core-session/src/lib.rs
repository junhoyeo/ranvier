pub mod authenticated_link;
pub mod module_link;
pub mod payment_state;
pub mod opcode_bench;

use move_binary_format::errors::{Location, VMResult};
use move_vm_runtime::{
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    move_vm::MoveVM,
    native_extensions::NativeContextExtensions,
    AsUnsyncCodeStorage, LegacyLoaderConfig, ScriptLoader,
};
use move_vm_test_utils::{
    gas_schedule::{Gas, GasStatus, INITIAL_COST_SCHEDULE},
    InMemoryStorage,
};

/// Runs only the embedded signer-free script. This is not an Aptos transaction executor.
pub fn execute(value: u64, budget: u64) -> VMResult<()> {
    let storage = InMemoryStorage::new();
    let code = storage.as_unsync_code_storage();
    let mut cache = TransactionDataCache::empty();
    let mut meter = GasStatus::new(INITIAL_COST_SCHEDULE.clone(), Gas::new(budget));
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    dispatch_loader!(&code, loader, {
        let function = loader.load_script(
            &config,
            &mut meter,
            &mut context,
            include_bytes!("../fixture/check.mv"),
            &[],
        )?;
        MoveVM::execute_loaded_function(
            function,
            vec![value.to_le_bytes()],
            &mut MoveVmDataCacheAdapter::new(&mut cache, &storage, &loader),
            &mut meter,
            &mut context,
            &mut NativeContextExtensions::default(),
            &loader,
        )
    })?;
    let changes = cache
        .into_effects(&code)
        .map_err(|err| err.finish(Location::Undefined))?;
    assert!(
        changes.accounts().is_empty(),
        "fixture must not change storage"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::execute;
    use move_core_types::vm_status::StatusCode;

    #[test]
    fn script_checks_its_argument() {
        execute(7, 1_000).unwrap();
        let err = execute(8, 1_000).unwrap_err();
        assert_eq!(err.major_status(), StatusCode::ABORTED);
        assert_eq!(err.sub_status(), Some(42));
    }

    #[test]
    fn instructions_are_metered() {
        assert_eq!(
            execute(7, 0).unwrap_err().major_status(),
            StatusCode::OUT_OF_GAS
        );
    }
}
