// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_types::state_store::{
    state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
    state_value::StateValue, StateViewResult, TStateView,
};
use aptos_vm_environment::environment::AptosEnvironment;
use std::collections::BTreeMap;

struct Parent {
    values: BTreeMap<StateKey, StateValue>,
}

impl TStateView for Parent {
    type Key = StateKey;
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn next_version(&self) -> u64 {
        0
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (0, v)),
        ))
    }
}

fn empty_state() -> Parent {
    Parent {
        values: Default::default(),
    }
}

#[test]
fn storage_escrow_profile_has_distinct_cache_identity() {
    let state = empty_state();
    let default = AptosEnvironment::new(&state);
    let verifier = default.vm_config().verifier_config.clone();
    let legacy = AptosEnvironment::new_with_verifier_config(&state, verifier.clone());
    let v3 = AptosEnvironment::new_with_v3_escrow_config(&state, verifier.clone());
    let same_v3 = AptosEnvironment::new_with_v3_escrow_config(&state, verifier);

    assert!(!default.uses_v3_storage_escrow());
    assert!(!legacy.uses_v3_storage_escrow());
    assert!(v3.uses_v3_storage_escrow());
    assert!(
        v3 != legacy,
        "legacy cached environments must not select the v3 epilogue"
    );
    assert!(v3 == same_v3);
    assert!(v3.clone().uses_v3_storage_escrow());
    assert!(!v3.vm_config().delayed_field_optimization_enabled);
}

#[test]
fn v3_manager_never_falls_back_when_its_profile_lock_is_held() {
    use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
    use aptos_types::{
        block_executor::{
            config::BlockExecutorModuleCacheLocalConfig,
            transaction_slice_metadata::TransactionSliceMetadata,
        },
        on_chain_config::{Features, GasScheduleV2},
        state_store::{state_key::StateKey, state_value::StateValue},
    };

    let features: Features = bcs::from_bytes(include_bytes!(
        "../fixtures/v3-diagnostic-spec/features.bcs"
    ))
    .unwrap();
    let gas: GasScheduleV2 =
        bcs::from_bytes(include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs")).unwrap();
    assert!(!features.is_aggregator_v2_delayed_fields_enabled());
    let mut values = std::collections::BTreeMap::new();
    values.insert(
        StateKey::on_chain_config::<Features>().unwrap(),
        StateValue::new_legacy(bcs::to_bytes(&features).unwrap().into()),
    );
    values.insert(
        StateKey::on_chain_config::<GasScheduleV2>().unwrap(),
        StateValue::new_legacy(bcs::to_bytes(&gas).unwrap().into()),
    );
    let state = Parent { values };
    let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
        gas.feature_version,
        &features,
    );
    verifier.max_function_definitions = Some(2048); // deliberate override below
    let _ = &mut verifier;
    let manager = AptosModuleCacheManager::new_with_v3_escrow_verifier(verifier);
    let config = BlockExecutorModuleCacheLocalConfig {
        prefetch_framework_code: false,
        ..BlockExecutorModuleCacheLocalConfig::default()
    };
    let guard = manager
        .try_lock(&state, &config, TransactionSliceMetadata::unknown())
        .unwrap();
    assert!(guard.environment().uses_v3_storage_escrow());
    assert!(manager
        .try_lock(&state, &config, TransactionSliceMetadata::unknown())
        .is_err());
    drop(guard);
    assert!(manager
        .try_lock(&state, &config, TransactionSliceMetadata::unknown())
        .is_ok());
}

#[test]
fn v3_manager_rejects_enabled_delayed_fields_feature() {
    use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
    use aptos_types::{
        block_executor::{
            config::BlockExecutorModuleCacheLocalConfig,
            transaction_slice_metadata::TransactionSliceMetadata,
        },
        on_chain_config::{FeatureFlag, Features, GasScheduleV2},
    };

    let gas_bytes = include_bytes!("../fixtures/v3-diagnostic-spec/gas-v2.bcs");
    let gas: GasScheduleV2 = bcs::from_bytes(gas_bytes).unwrap();
    let base: Features = bcs::from_bytes(include_bytes!(
        "../fixtures/v3-diagnostic-spec/features.bcs"
    ))
    .unwrap();
    let mut enabled = base.clone();
    enabled.enable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    enabled.enable(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET);
    assert!(enabled.is_aggregator_v2_delayed_fields_enabled());

    let state_with = |features: &Features| {
        let mut values = BTreeMap::new();
        values.insert(
            StateKey::on_chain_config::<Features>().unwrap(),
            StateValue::new_legacy(bcs::to_bytes(features).unwrap().into()),
        );
        values.insert(
            StateKey::on_chain_config::<GasScheduleV2>().unwrap(),
            StateValue::new_legacy(gas_bytes.to_vec().into()),
        );
        Parent { values }
    };
    let config = BlockExecutorModuleCacheLocalConfig {
        prefetch_framework_code: false,
        ..BlockExecutorModuleCacheLocalConfig::default()
    };
    let acquire = |features: &Features| {
        // The verifier config is derived from the same features, so only the
        // delayed-field policy can make the v3 manager refuse the state.
        let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
            gas.feature_version,
            features,
        );
        verifier.max_function_definitions = Some(2048);
        AptosModuleCacheManager::new_with_v3_escrow_verifier(verifier)
            .try_lock(
                &state_with(features),
                &config,
                TransactionSliceMetadata::unknown(),
            )
            .map(|guard| guard.environment().uses_v3_storage_escrow())
    };
    assert!(acquire(&base).unwrap());
    assert!(acquire(&enabled).is_err());
}
