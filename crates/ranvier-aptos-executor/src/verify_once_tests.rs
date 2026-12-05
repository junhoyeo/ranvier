// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-level invariants for the diagnostic verified-parent mechanism.
use aptos_block_executor::code_cache_global_manager::AptosModuleCacheManager;
use aptos_types::{
    block_executor::{config::BlockExecutorModuleCacheLocalConfig, transaction_slice_metadata::TransactionSliceMetadata},
    state_store::{state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage, StateViewResult, TStateView},
};
use aptos_vm_environment::environment::AptosEnvironment;
use bytes::Bytes;
use move_binary_format::{errors::VMResult, file_format::empty_module};
use move_core_types::{account_address::AccountAddress, identifier::IdentStr};
use move_vm_runtime::{
    config::VMConfig, AssumedVerifiedParentModules, AsUnsyncModuleStorage,
    RuntimeEnvironment, StagingModuleStorage, VerifierIdentity, WithRuntimeEnvironment,
};
use move_vm_types::{code::ModuleBytesStorage, sha3_256};
use std::sync::Arc;

struct EmptyState;
impl TStateView for EmptyState {
    type Key = StateKey;
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
    fn next_version(&self) -> u64 { 0 }
    fn get_state_slot(&self, _: &StateKey) -> StateViewResult<StateSlot> { Ok(StateSlot::from_db_get(None)) }
}

fn fresh_environment(lazy: bool) -> RuntimeEnvironment {
    let mut config = VMConfig::default();
    config.enable_lazy_loading = lazy;
    RuntimeEnvironment::new_with_config(Vec::new(), config)
}
fn identity(env: &RuntimeEnvironment) -> VerifierIdentity {
    VerifierIdentity::new(env.vm_config().verifier_config.clone(), env.vm_config().deserializer_config.clone())
}
fn clear() {
    RuntimeEnvironment::flush_verified_module_cache();
    let _ = move_vm_runtime::take_verified_module_cache_misses();
}

#[test]
fn config_scope_clone_flush_and_mismatch_are_fail_closed() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let module = Arc::new(empty_module());
    let hash = [11u8; 32];
    let id = module.self_id();
    assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [(id.clone(), hash)])));
    env.build_locally_verified_module(module.clone(), 0, &hash).expect("warm module");
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
    let cloned = env.clone();
    cloned.build_locally_verified_module(module.clone(), 0, &hash).expect("clone cold");
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    clear();
    env.build_locally_verified_module(module.clone(), 0, &hash).expect("cold after flush");
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    let mut verifier = env.vm_config().verifier_config.clone();
    verifier.max_type_nodes = Some(verifier.max_type_nodes.unwrap_or(128).saturating_add(1));
    let mismatch = VerifierIdentity::new(verifier, env.vm_config().deserializer_config.clone());
    assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(mismatch, [(id.clone(), hash)])));
    env.build_locally_verified_module(module.clone(), 0, &hash).expect("cold mismatch");
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    let mut deserializer = env.vm_config().deserializer_config.clone();
    deserializer.max_identifier_size = deserializer.max_identifier_size.saturating_add(1);
    let mismatch = VerifierIdentity::new(env.vm_config().verifier_config.clone(), deserializer);
    assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(mismatch, [(id, hash)])));
    env.build_locally_verified_module(module, 0, &hash).expect("cold deserializer mismatch");
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
}

struct EmptyStorage { environment: RuntimeEnvironment }
impl WithRuntimeEnvironment for EmptyStorage {
    fn runtime_environment(&self) -> &RuntimeEnvironment { &self.environment }
}
impl ModuleBytesStorage for EmptyStorage {
    fn fetch_module_bytes(&self, _address: &AccountAddress, _name: &IdentStr) -> VMResult<Option<Bytes>> { Ok(None) }
}

#[test]
fn publishing_locally_verifies_staged_bytes_even_when_cached() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for lazy in [false, true] {
        clear();
        let env = fresh_environment(lazy);
        let module = Arc::new(empty_module());
        let mut encoded = Vec::new(); module.serialize(&mut encoded).unwrap();
        let hash = sha3_256(&encoded);
        env.build_locally_verified_module(module.clone(), encoded.len(), &hash).expect("prime ordinary cache");
        assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
        assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [(module.self_id(), hash)])));
        let storage = EmptyStorage { environment: env };
        let modules = storage.as_unsync_module_storage();
        StagingModuleStorage::create(module.self_addr(), &modules, vec![encoded.into()]).expect("valid staged module");
        assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash), "staged verifier was skipped in lazy={lazy}");
    }
}

#[test]
fn manager_guard_revokes_assumption_and_reuse_is_rejected() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let state = EmptyState;
    let environment = AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
    let identity = VerifierIdentity::new(environment.vm_config().verifier_config.clone(), environment.vm_config().deserializer_config.clone());
    let module = Arc::new(empty_module());
    let hash = [41u8; 32];
    let manager = AptosModuleCacheManager::new_assuming_verified_parent(AssumedVerifiedParentModules::new(identity, [(module.self_id(), hash)]));
    let mut config = BlockExecutorModuleCacheLocalConfig::default();
    config.prefetch_framework_code = false;
    let retained = {
        let guard = manager.try_lock(&state, &config, TransactionSliceMetadata::unknown()).unwrap();
        let retained = guard.environment().clone();
        retained.runtime_environment().build_locally_verified_module(module.clone(), 0, &hash).unwrap();
        assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
        retained
    };
    retained.runtime_environment().build_locally_verified_module(module, 0, &hash).unwrap();
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    assert!(manager.try_lock(&state, &config, TransactionSliceMetadata::unknown()).is_err());
}
