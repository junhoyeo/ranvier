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
use move_core_types::{account_address::AccountAddress, identifier::{IdentStr, Identifier}, language_storage::ModuleId};
use move_vm_runtime::{
    config::VMConfig, AssumedVerifiedParentModules, AsUnsyncModuleStorage,
    ModuleStorage, RuntimeEnvironment, StagingModuleStorage, VerifierIdentity, WithRuntimeEnvironment,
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
    let mut config = VMConfig::default(); config.enable_lazy_loading = lazy;
    RuntimeEnvironment::new_with_config(Vec::new(), config)
}
fn identity(env: &RuntimeEnvironment) -> VerifierIdentity {
    VerifierIdentity::new(env.vm_config().verifier_config.clone(), env.vm_config().deserializer_config.clone())
}
fn clear() {
    RuntimeEnvironment::flush_verified_module_cache();
    let _ = move_vm_runtime::take_verified_module_cache_misses();
}
struct SingleStorage<'a> { environment: &'a RuntimeEnvironment, key: ModuleId, bytes: Bytes }
impl WithRuntimeEnvironment for SingleStorage<'_> {
    fn runtime_environment(&self) -> &RuntimeEnvironment { self.environment }
}
impl ModuleBytesStorage for SingleStorage<'_> {
    fn fetch_module_bytes(&self, address: &AccountAddress, name: &IdentStr) -> VMResult<Option<Bytes>> {
        Ok((self.key.address() == address && self.key.name() == name).then(|| self.bytes.clone()))
    }
}
fn load(env: &RuntimeEnvironment, key: &ModuleId, bytes: &Bytes) -> VMResult<Option<Arc<move_vm_runtime::Module>>> {
    let storage = SingleStorage { environment: env, key: key.clone(), bytes: bytes.clone() };
    storage.as_unsync_module_storage().unmetered_get_lazily_verified_module(key)
}
fn module_bytes() -> (Arc<move_binary_format::CompiledModule>, Bytes, [u8; 32]) {
    let module = Arc::new(empty_module());
    let mut encoded = Vec::new(); module.serialize(&mut encoded).unwrap();
    let hash = sha3_256(&encoded);
    (module, encoded.into(), hash)
}

#[test]
fn config_scope_clone_flush_and_mismatch_are_fail_closed() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [(id.clone(), hash)])));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
    let cloned = env.clone();
    assert!(load(&cloned, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    clear();
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    let mut verifier = env.vm_config().verifier_config.clone();
    verifier.max_type_nodes = Some(verifier.max_type_nodes.unwrap_or(128).saturating_add(1));
    let mismatch = VerifierIdentity::new(verifier, env.vm_config().deserializer_config.clone());
    assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(mismatch, [(id.clone(), hash)])));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    let mut deserializer = env.vm_config().deserializer_config.clone();
    deserializer.max_identifier_size = deserializer.max_identifier_size.saturating_add(1);
    let mismatch = VerifierIdentity::new(env.vm_config().verifier_config.clone(), deserializer);
    assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(mismatch, [(id.clone(), hash)])));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
}

#[test]
fn stricter_config_rejects_bytes_previously_accepted() {
    use move_binary_format::file_format::basic_test_module;
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let module = Arc::new(basic_test_module());
    let mut encoded = Vec::new();
    module.serialize(&mut encoded).unwrap();
    let hash = sha3_256(&encoded);
    let id = module.self_id();
    let permissive = fresh_environment(true);
    assert!(load(&permissive, &id, &encoded.clone().into()).unwrap().is_some());
    assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash));
    let assumed_identity = identity(&permissive);
    let mut strict = VMConfig::default();
    strict.enable_lazy_loading = true;
    strict.verifier_config.max_function_definitions = Some(0);
    let strict = RuntimeEnvironment::new_with_config(Vec::new(), strict);
    assert!(!strict.install_assumed_verified_parent(AssumedVerifiedParentModules::new(
        assumed_identity, [(id.clone(), hash)],
    )));
    assert!(load(&strict, &id, &encoded.into()).is_err());
    assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash));
}

#[test]
fn direct_verifier_cannot_reuse_hash_for_different_module() {
    use move_binary_format::file_format::basic_test_module;
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let mut config = VMConfig::default();
    config.verifier_config.max_function_definitions = Some(0);
    let env = RuntimeEnvironment::new_with_config(Vec::new(), config);
    let (good, bytes, hash) = module_bytes();
    assert!(load(&env, &good.self_id(), &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    let invalid = Arc::new(basic_test_module());
    assert!(env.build_locally_verified_module(invalid, bytes.len(), &hash).is_err());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
}

#[test]
fn no_verification_scope_does_not_authorize_later_full_verification() {
    use move_binary_format::file_format::basic_test_module;
    use move_bytecode_verifier::verifier::VerificationScope;
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let module = Arc::new(basic_test_module());
    let mut encoded = Vec::new(); module.serialize(&mut encoded).unwrap();
    let bytes: Bytes = encoded.into();
    let hash = sha3_256(&bytes);
    let id = module.self_id();
    let mut unchecked_config = VMConfig::default();
    unchecked_config.verifier_config.max_function_definitions = Some(0);
    unchecked_config.verifier_config.scope = VerificationScope::Nothing;
    let mut strict_config = unchecked_config.clone();
    strict_config.verifier_config.scope = VerificationScope::Everything;
    let unchecked = RuntimeEnvironment::new_with_config(Vec::new(), unchecked_config);
    assert!(load(&unchecked, &id, &bytes).unwrap().is_some());
    assert!(load(&unchecked, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash, hash]);
    let strict = RuntimeEnvironment::new_with_config(Vec::new(), strict_config);
    assert!(load(&strict, &id, &bytes).is_err());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
}

#[test]
fn parent_hit_requires_the_requested_storage_id() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let (module, bytes, hash) = module_bytes();
    let actual_id = module.self_id();
    let requested = ModuleId::new(*actual_id.address(), Identifier::new("different_module").unwrap());
    assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(
        identity(&env), [(actual_id, hash), (requested.clone(), hash)],
    )));
    // Both names have a claimed row with the same digest, but the requested
    // storage key differs from the module's own ID. A warm hit is forbidden.
    let _ = load(&env, &requested, &bytes);
    assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash));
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
        let (module, encoded, hash) = module_bytes();
        assert!(load(&env, &module.self_id(), &encoded).unwrap().is_some());
        assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
        assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [(module.self_id(), hash)])));
        let storage = EmptyStorage { environment: env };
        let modules = storage.as_unsync_module_storage();
        StagingModuleStorage::create(module.self_addr(), &modules, vec![encoded]).expect("valid staged module");
        assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash), "staged verifier was skipped in lazy={lazy}");
    }
}

#[test]
fn eager_override_checks_raw_bytes_only_under_diagnostic_policy() {
    use move_binary_format::file_format::{basic_test_module, StructFieldInformation};
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut config = VMConfig::default();
    config.enable_lazy_loading = false;
    config.enable_enum_option = true;
    config.enable_framework_for_option = false;
    let mut valid = basic_test_module();
    valid.address_identifiers[0] = AccountAddress::ONE;
    valid.identifiers[0] = Identifier::new("mem").unwrap();
    let mut invalid = valid.clone();
    invalid.struct_defs[0].field_information = StructFieldInformation::Native;
    let mut valid_bytes = Vec::new(); valid.serialize(&mut valid_bytes).unwrap();
    let mut invalid_bytes = Vec::new(); invalid.serialize(&mut invalid_bytes).unwrap();
    let hash = sha3_256(&invalid_bytes);

    // Both cold runs resolve the same built-in replacement, exactly as the
    // upstream eager path does; the unverified raw variants are not used.
    let cold = |bytes: Vec<u8>| {
        let storage = EmptyStorage { environment: RuntimeEnvironment::new_with_config(Vec::new(), config.clone()) };
        let modules = storage.as_unsync_module_storage();
        StagingModuleStorage::create(&AccountAddress::ONE, &modules, vec![bytes.into()]).map(|_| ())
    };
    clear();
    let cold_valid = cold(valid_bytes);
    let cold_invalid = cold(invalid_bytes.clone());
    assert_eq!(cold_valid, cold_invalid, "cold override behavior changed with submitted bytes");

    // Installing on an independent clone must not alter this cold origin.
    let cold_origin = RuntimeEnvironment::new_with_config(Vec::new(), config.clone());
    let independent_clone = cold_origin.clone();
    assert!(independent_clone.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&independent_clone), [])));
    let storage = EmptyStorage { environment: cold_origin };
    let modules = storage.as_unsync_module_storage();
    let cold_after_clone_install = StagingModuleStorage::create(&AccountAddress::ONE, &modules, vec![invalid_bytes.clone().into()]).map(|_| ());
    assert_eq!(cold_invalid, cold_after_clone_install, "clone installation changed cold origin policy");

    let env = RuntimeEnvironment::new_with_config(Vec::new(), config);
    let expected = env.build_locally_verified_module_for_publish(Arc::new(invalid), invalid_bytes.len(), &hash)
        .err().expect("raw native struct must fail local verification");
    let _ = move_vm_runtime::take_verified_module_cache_misses();
    assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [])));
    let independent_clone = env.clone();
    independent_clone.clear_assumed_verified_parent();
    let storage = EmptyStorage { environment: env };
    let modules = storage.as_unsync_module_storage();
    let actual = StagingModuleStorage::create(&AccountAddress::ONE, &modules, vec![invalid_bytes.into()])
        .err().expect("diagnostic publish must reject invalid raw bytes");
    assert_eq!(actual, expected);
    assert!(move_vm_runtime::take_verified_module_cache_misses().contains(&hash));
}

#[test]
fn manager_guard_revokes_assumption_and_reuse_is_rejected() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let state = EmptyState;
    let environment = AptosEnvironment::new_with_delayed_field_optimization_enabled(&state);
    let identity = identity(environment.runtime_environment());
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    let manager = AptosModuleCacheManager::new_assuming_verified_parent(AssumedVerifiedParentModules::new(identity, [(id.clone(), hash)]));
    let mut config = BlockExecutorModuleCacheLocalConfig::default(); config.prefetch_framework_code = false;
    let retained = {
        let guard = manager.try_lock(&state, &config, TransactionSliceMetadata::unknown()).unwrap();
        let retained = guard.environment().clone();
        assert!(load(retained.runtime_environment(), &id, &bytes).unwrap().is_some());
        assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
        retained
    };
    assert!(load(retained.runtime_environment(), &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    assert!(manager.try_lock(&state, &config, TransactionSliceMetadata::unknown()).is_err());
}

#[test]
fn scoped_publish_bijection_and_fallback_controls() {
    use aptos_block_executor::executor::{validate_publish_bijection, validate_publish_destinations, validate_scoped_execution_mode};
    let first: ModuleId = "0x1::first".parse().unwrap();
    let second: ModuleId = "0x1::second".parse().unwrap();
    let candidates = vec![(first.clone(), [1; 32]), (second.clone(), [2; 32])];
    let writes = vec![(first.clone(), Some([1; 32])), (second.clone(), Some([2; 32]))];
    assert!(validate_publish_bijection(Some(&candidates), writes.clone()).is_ok());
    assert!(validate_publish_bijection(None, writes.clone()).is_err());
    assert!(validate_publish_bijection(Some(&candidates), vec![(first.clone(), Some([1; 32]))]).is_err());
    assert!(validate_publish_bijection(Some(&candidates), vec![(first.clone(), Some([7; 32]))]).is_err());
    assert!(validate_publish_bijection(Some(&candidates), vec![(first.clone(), None)]).is_err());
    let duplicates = vec![(first.clone(), [1; 32]), (first, [1; 32])];
    assert!(validate_publish_bijection(Some(&duplicates), writes).is_err());
    for id in ["0x0::m", "0xf::m", "0xa11ce::m"] {
        assert!(validate_publish_destinations(&[(id.parse().unwrap(), [1; 32])]).is_err());
    }
    for id in ["0x10::m", "0xa11cf::m"] {
        assert!(validate_publish_destinations(&[(id.parse().unwrap(), [1; 32])]).is_ok());
    }
    assert!(validate_scoped_execution_mode(true, 1, false, false).is_ok());
    assert!(validate_scoped_execution_mode(true, 2, false, false).is_err());
    assert!(validate_scoped_execution_mode(true, 1, true, false).is_err());
    assert!(validate_scoped_execution_mode(true, 1, false, true).is_err());
}

#[test]
fn scoped_committed_candidate_warms_and_uncommitted_remains_cold() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity(&env), [])));
    // An uncommitted candidate was never recorded and must take the cold path.
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    // A validated sequential commit can register these exact bytes for N+1.
    assert!(env.record_assumed_verified_publish(&[(id.clone(), hash)]));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
    // Replacing a module invalidates the former identity in the local scope.
    assert!(env.record_assumed_verified_publish(&[(id.clone(), [17; 32])]));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert_eq!(move_vm_runtime::take_verified_module_cache_misses(), vec![hash]);
    clear();
    assert!(!env.record_assumed_verified_publish(&[(id, hash)]));
}

#[test]
fn scoped_hidden_module_writes_have_no_candidate_authority() {
    use aptos_types::{fee_statement::FeeStatement, transaction::{ExecutionStatus, TransactionStatus}, write_set::WriteOp};
    use aptos_vm::block_executor::AptosTransactionOutput;
    use aptos_vm_types::{abstract_write_op::AbstractResourceWriteOp, change_set::VMChangeSet, module_write_set::ModuleWriteSet, output::VMOutput};
    use std::collections::BTreeMap;
    let id: ModuleId = "0x10::hidden".parse().unwrap();
    let key = StateKey::module_id(&id);
    let op = WriteOp::legacy_creation(vec![1, 2, 3].into());
    let resource = VMChangeSet::new(
        BTreeMap::from([(key.clone(), AbstractResourceWriteOp::Write(op.clone()))]),
        vec![], BTreeMap::new(), BTreeMap::new(), BTreeMap::new(),
    );
    let aggregator = VMChangeSet::new(
        BTreeMap::new(), vec![], BTreeMap::new(),
        BTreeMap::from([(key, op)]), BTreeMap::new(),
    );
    for changes in [resource, aggregator] {
        let output = VMOutput::new(changes, ModuleWriteSet::empty(), FeeStatement::zero(), TransactionStatus::Keep(ExecutionStatus::Success));
        assert!(AptosTransactionOutput::new(output).publish_candidates().is_none());
    }
}

#[test]
fn scoped_strict_parent_rejects_missing_or_mismatched_provenance() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [])
        .require_matching_config()
        .reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    assert!(load(&env, &id, &bytes).is_err());
    assert!(env.has_scoped_provenance_violation());
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
    env.clear_assumed_verified_parent();
    assert!(!env.has_scoped_provenance_violation());
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [(id.clone(), hash)])
        .require_matching_config()
        .reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    assert!(load(&env, &id, &bytes).unwrap().is_some());
    assert!(!env.has_scoped_provenance_violation());
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
}

#[test]
fn scoped_strict_cache_hits_flush_absence_and_malformed_rows() {
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let env = fresh_environment(true);
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [(id.clone(), hash)])
        .require_matching_config().reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    let storage = SingleStorage { environment: &env, key: id.clone(), bytes: bytes.clone() };
    let cached = storage.as_unsync_module_storage();
    assert!(cached.unmetered_get_lazily_verified_module(&id).unwrap().is_some());
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
    RuntimeEnvironment::flush_verified_module_cache();
    // An empty-candidate transaction must fail even without another load.
    assert!(env.has_scoped_provenance_violation());
    assert!(cached.unmetered_get_lazily_verified_module(&id).is_err());
    assert!(env.has_scoped_provenance_violation());

    clear();
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [])
        .require_matching_config().reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    let missing: ModuleId = "0x10::absent".parse().unwrap();
    assert!(!cached.unmetered_check_module_exists(missing.address(), missing.name()).unwrap());
    assert!(!env.has_scoped_provenance_violation());
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [(missing.clone(), [1; 32])])
        .require_matching_config().reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    assert!(cached.unmetered_check_module_exists(missing.address(), missing.name()).is_err());
    assert!(env.has_scoped_provenance_violation());

    clear();
    let bad: Bytes = vec![0xff, 0x00].into();
    let bad_hash = sha3_256(&bad);
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [(id.clone(), bad_hash)])
        .require_matching_config().reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    assert!(load(&env, &id, &bad).is_err());
    assert!(env.has_scoped_provenance_violation());

    clear();
    let wrong: ModuleId = "0x10::wrong".parse().unwrap();
    let qualification = AssumedVerifiedParentModules::new(identity(&env), [(wrong.clone(), hash)])
        .require_matching_config().reject_unqualified_modules();
    assert!(env.install_assumed_verified_parent(qualification));
    assert!(load(&env, &wrong, &bytes).is_err());
    assert!(env.has_scoped_provenance_violation());
}

#[test]
fn scoped_staged_parent_dependency_violation_latches_outer_scope() {
    use move_binary_format::file_format::empty_module_with_dependencies_and_friends_at_addr;
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for lazy in [false, true] {
        clear();
        let env = fresh_environment(lazy);
        let address: AccountAddress = "0x10".parse().unwrap();
        let dependency = empty_module_with_dependencies_and_friends_at_addr(address, "dep", [], []);
        let id = dependency.self_id();
        let mut bytes = Vec::new();
        dependency.serialize(&mut bytes).unwrap();
        let storage = SingleStorage { environment: &env, key: id, bytes: bytes.into() };
        let parent = storage.as_unsync_module_storage();
        let qualification = AssumedVerifiedParentModules::new(identity(&env), [])
            .require_matching_config().reject_unqualified_modules();
        assert!(env.install_assumed_verified_parent(qualification));
        let staged = empty_module_with_dependencies_and_friends_at_addr(address, "child", ["dep"], []);
        let mut staged_bytes = Vec::new();
        staged.serialize(&mut staged_bytes).unwrap();
        assert!(StagingModuleStorage::create(&address, &parent, vec![staged_bytes.into()]).is_err());
        assert!(env.has_scoped_provenance_violation(), "staging failed to latch parent violation, lazy={lazy}");
    }
}

#[test]
fn scoped_module_metadata_enforces_existing_absent_and_malformed_rows() {
    use aptos_types::state_store::state_value::StateValue;
    use aptos_vm_types::module_and_script_storage::{
        module_storage::AptosModuleStorage,
        state_view_adapter::AsAptosCodeStorage,
    };
    struct OneState { key: StateKey, bytes: Bytes }
    impl TStateView for OneState {
        type Key = StateKey;
        fn get_usage(&self) -> StateViewResult<StateStorageUsage> { Ok(StateStorageUsage::Untracked) }
        fn next_version(&self) -> u64 { 1 }
        fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
            let value = (key == &self.key).then(|| (0, StateValue::new_legacy(self.bytes.clone())));
            Ok(StateSlot::from_db_get(value))
        }
    }
    let _guard = crate::VERIFIER_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear();
    let (module, bytes, hash) = module_bytes();
    let id = module.self_id();
    let state = OneState { key: StateKey::module_id(&id), bytes };
    let env = AptosEnvironment::new(&state);
    let runtime = env.runtime_environment();
    let storage = state.as_aptos_code_storage(&env);
    let qualification = AssumedVerifiedParentModules::new(identity(runtime), [])
        .require_matching_config().reject_unqualified_modules();
    assert!(runtime.install_assumed_verified_parent(qualification));
    assert!(storage.unmetered_get_module_state_value_metadata(id.address(), id.name()).is_err());
    assert!(runtime.has_scoped_provenance_violation());

    clear();
    let qualification = AssumedVerifiedParentModules::new(identity(runtime), [(id.clone(), hash)])
        .require_matching_config().reject_unqualified_modules();
    assert!(runtime.install_assumed_verified_parent(qualification));
    assert!(storage.unmetered_get_module_state_value_metadata(id.address(), id.name()).unwrap().is_some());
    let absent: ModuleId = "0x10::absent".parse().unwrap();
    assert!(storage.unmetered_get_module_state_value_metadata(absent.address(), absent.name()).unwrap().is_none());
    assert!(!runtime.has_scoped_provenance_violation());

    clear();
    let bad_state = OneState { key: StateKey::module_id(&id), bytes: vec![0xff].into() };
    let bad_env = AptosEnvironment::new(&bad_state);
    let bad_runtime = bad_env.runtime_environment();
    let bad_storage = bad_state.as_aptos_code_storage(&bad_env);
    let bad_hash = sha3_256(&[0xff]);
    let qualification = AssumedVerifiedParentModules::new(identity(bad_runtime), [(id.clone(), bad_hash)])
        .require_matching_config().reject_unqualified_modules();
    assert!(bad_runtime.install_assumed_verified_parent(qualification));
    assert!(bad_storage.unmetered_get_module_state_value_metadata(id.address(), id.name()).is_err());
    assert!(bad_runtime.has_scoped_provenance_violation());
}
