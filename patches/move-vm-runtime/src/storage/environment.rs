// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::{
    config::VMConfig,
    native_functions::{NativeFunction, NativeFunctions},
    storage::{
        ty_tag_converter::{TypeTagCache, TypeTagConverter},
        verified_module_cache::VERIFIED_MODULES_CACHE,
    },
    Module, Script,
};
use ambassador::delegatable_trait;
use bytes::Bytes;
use move_binary_format::{
    access::{ModuleAccess, ScriptAccess},
    errors::{verification_error, Location, PartialVMError, PartialVMResult, VMResult},
    file_format::{CompiledScript, StructFieldInformation, TableIndex},
    CompiledModule, IndexKind,
};
use move_bytecode_verifier::dependencies;
use move_core_types::{
    account_address::AccountAddress,
    identifier::{IdentStr, Identifier},
    language_storage::{ModuleId, TypeTag, MEM_MODULE_ID, OPTION_MODULE_ID},
    vm_status::{sub_status::unknown_invariant_violation::EPARANOID_FAILURE, StatusCode},
};
use move_vm_metrics::{Timer, VERIFIED_MODULE_CACHE_SIZE, VM_TIMER};
#[cfg(any(test, feature = "testing"))]
use move_vm_types::loaded_data::{
    runtime_types::StructIdentifier, struct_name_indexing::StructNameIndex,
};
use move_vm_types::{
    loaded_data::{runtime_types::Type, struct_name_indexing::StructNameIndexMap},
    module_id_interner::InternedModuleIdPool,
    ty_interner::InternedTypePool,
};
use std::sync::Arc;
use parking_lot::Mutex;
use hashbrown::HashSet;
use move_bytecode_verifier::VerifierConfig;
use move_binary_format::deserializer::DeserializerConfig;

/// Exact effective verification inputs within this pinned VM implementation.
/// The execution spec must separately bind the implementation revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifierIdentity {
    verifier: VerifierConfig,
    deserializer: DeserializerConfig,
}

impl VerifierIdentity {
    /// Construct from independently authenticated/pinned effective configs.
    pub fn new(verifier: VerifierConfig, deserializer: DeserializerConfig) -> Self {
        Self { verifier, deserializer }
    }
}

/// Diagnostic qualification supplied by an embedder that has independently
/// authenticated a parent witness and assumes every listed module was verified
/// under `config`. An authenticated root by itself does not prove that claim.
/// Generic production use requires the audited genesis and execution-spec
/// binding described in `docs/design/VERIFY-ONCE.md`.
/// Execution-local test observation only. This does not authorize any module.
#[cfg(any(test, feature = "testing"))]
pub struct ScopedModuleObserver {
    id: ModuleId,
    hash: [u8; 32],
    observations: Mutex<Vec<(u32, bool)>>,
}

#[cfg(any(test, feature = "testing"))]
impl ScopedModuleObserver {
    pub fn new(id: ModuleId, hash: [u8; 32]) -> Self {
        Self { id, hash, observations: Mutex::new(Vec::new()) }
    }

    pub fn observations(&self) -> Vec<(u32, bool)> {
        self.observations.lock().clone()
    }
}

#[derive(Clone)]
pub struct AssumedVerifiedParentModules {
    identity: VerifierIdentity,
    modules: HashSet<(ModuleId, [u8; 32])>,
    reject_config_mismatch: bool,
    reject_unqualified_modules: bool,
    #[cfg(any(test, feature = "testing"))]
    observer: Option<Arc<ScopedModuleObserver>>,
}

impl AssumedVerifiedParentModules {
    /// Records the explicit parent-validity assumption for one execution.
    /// This does not authenticate a witness or establish provenance.
    pub fn new(
        identity: VerifierIdentity,
        modules: impl IntoIterator<Item = (ModuleId, [u8; 32])>,
    ) -> Self {
        Self {
            identity,
            modules: modules.into_iter().collect(),
            reject_config_mismatch: false,
            reject_unqualified_modules: false,
            #[cfg(any(test, feature = "testing"))]
            observer: None,
        }
    }

    /// Attach an execution-owned test observer. It grants no verification authority.
    #[cfg(any(test, feature = "testing"))]
    pub fn with_test_observer(mut self, observer: Arc<ScopedModuleObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// A fixed execution spec must reject, not claim the pinned spec after a
    /// cold execution under another verifier configuration.
    pub fn require_matching_config(mut self) -> Self {
        self.reject_config_mismatch = true;
        self
    }

    /// Reject unqualified parent loads instead of performing cold verification.
    /// The caller must still establish genesis and predecessor provenance.
    pub fn reject_unqualified_modules(mut self) -> Self {
        self.reject_unqualified_modules = true;
        self
    }

    /// Whether this execution spec requires the actual configuration to match.
    pub fn rejects_config_mismatch(&self) -> bool { self.reject_config_mismatch }

    /// Compare the complete verifier and deserializer configs, not a caller-supplied hash.
    pub fn matches_config(&self, config: &VMConfig) -> bool {
        self.identity.verifier == config.verifier_config && self.identity.deserializer == config.deserializer_config
    }
}

struct ScopedVerifiedParent {
    qualification: AssumedVerifiedParentModules,
    generation: Option<u64>,
    provenance_violation: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum ParentDecision {
    NoScope,
    Warm,
    Cold,
}

fn checked_module_id(module: &CompiledModule) -> Option<ModuleId> {
    let handle = module.module_handles.get(module.self_module_handle_idx.0 as usize)?;
    let address = module.address_identifiers.get(handle.address.0 as usize)?;
    let name = module.identifiers.get(handle.name.0 as usize)?;
    Some(ModuleId::new(*address, name.clone()))
}

const OPTION_MODULE_BYTES: &[u8] = include_bytes!("option.mv");
const MEM_MODULE_BYTES: &[u8] = include_bytes!("mem.mv");

/// [MoveVM] runtime environment encapsulating different configurations. Shared between the VM and
/// the code cache, possibly across multiple threads.
pub struct RuntimeEnvironment {
    /// Configuration for the VM. Contains information about enabled checks, verification,
    /// deserialization, etc.
    vm_config: VMConfig,
    /// Optional per-environment diagnostic parent qualification. Never copied
    /// into a staging environment and invalidated by verifier-cache flushes.
    assumed_verified_parent: Mutex<Option<ScopedVerifiedParent>>,
    /// Exact module identities currently staged for publication. Their local
    /// verifier checks must never be satisfied by either cache.
    staged_module_identities: Mutex<HashSet<(ModuleId, [u8; 32])>>,
    /// All registered native functions in the current context (binary). When a verified [Module]
    /// is constructed, existing native functions are inlined in the module representation, so that
    /// the interpreter can call them directly.
    natives: NativeFunctions,

    /// Map from struct names to indices, to save on unnecessary cloning and reduce memory
    /// consumption. Used by all struct type creations in the VM and in code cache.
    ///
    /// SAFETY:
    ///   By itself, it is fine to index struct names even of non-successful module publishes. If
    ///   we cached some name, which was not published, it will stay in cache and will be used by
    ///   another republish. Since there is no other information other than index, even for structs
    ///   with different layouts it is fine to re-use the index.
    ///   We wrap the index map into an [Arc] so that on republishing these clones are cheap.
    struct_name_index_map: Arc<StructNameIndexMap>,

    /// Caches struct tags for instantiated types. This cache can be used concurrently and
    /// speculatively because type tag information does not change with module publishes.
    ty_tag_cache: Arc<TypeTagCache>,

    /// Pool of interned type representations. Same lifetime as struct index map.
    interned_ty_pool: Arc<InternedTypePool>,

    /// Pool of interned module ids.
    interned_module_id_pool: Arc<InternedModuleIdPool>,
}

impl RuntimeEnvironment {
    /// Creates a new runtime environment with native functions and default VM configurations. If
    /// there are duplicated natives, panics.
    pub fn new(
        natives: impl IntoIterator<Item = (AccountAddress, Identifier, Identifier, NativeFunction)>,
    ) -> Self {
        Self::new_for_move_third_party_tests(natives, true, true)
    }

    /// API to control the enum option feature flag depending on whether the caller is from aptos or not
    pub fn new_for_move_third_party_tests(
        natives: impl IntoIterator<Item = (AccountAddress, Identifier, Identifier, NativeFunction)>,
        enable_enum_option: bool,
        enable_framework_for_option: bool,
    ) -> Self {
        let vm_config = VMConfig {
            // Keep the paranoid mode on as we most likely want this for tests.
            paranoid_type_checks: true,
            enable_enum_option,
            enable_framework_for_option,
            ..VMConfig::default()
        };
        Self::new_with_config(natives, vm_config)
    }

    /// Creates a new runtime environment with native functions and VM configurations. If there are
    /// duplicated natives, panics.
    pub fn new_with_config(
        natives: impl IntoIterator<Item = (AccountAddress, Identifier, Identifier, NativeFunction)>,
        vm_config: VMConfig,
    ) -> Self {
        let natives = NativeFunctions::new(natives)
            .unwrap_or_else(|e| panic!("Failed to create native functions: {}", e));
        Self {
            vm_config,
            assumed_verified_parent: Mutex::new(None),
            staged_module_identities: Mutex::new(HashSet::new()),
            natives,
            struct_name_index_map: Arc::new(StructNameIndexMap::empty()),
            ty_tag_cache: Arc::new(TypeTagCache::empty()),
            interned_ty_pool: Arc::new(InternedTypePool::new()),
            interned_module_id_pool: Arc::new(InternedModuleIdPool::new()),
        }
    }

    /// Returns the config currently used by this runtime environment.
    pub fn vm_config(&self) -> &VMConfig {
        &self.vm_config
    }

    /// Returns the type pool for interning that is currently used by this runtime environment.
    pub fn ty_pool(&self) -> &InternedTypePool {
        &self.interned_ty_pool
    }

    pub fn module_id_pool(&self) -> &InternedModuleIdPool {
        &self.interned_module_id_pool
    }

    /// Enables delayed field optimization for this environment.
    pub fn enable_delayed_field_optimization(&mut self) {
        self.vm_config.delayed_field_optimization_enabled = true;
    }

    /// Creates a locally verified compiled script by running:
    ///   1. Move bytecode verifier,
    ///   2. Verifier extension, if provided.
    pub fn build_locally_verified_script(
        &self,
        compiled_script: Arc<CompiledScript>,
    ) -> VMResult<LocallyVerifiedScript> {
        move_bytecode_verifier::verify_script_with_config(
            &self.vm_config().verifier_config,
            compiled_script.as_ref(),
        )?;
        Ok(LocallyVerifiedScript(compiled_script))
    }

    /// Creates a verified script by running dependency verification pass over locally verified
    /// script. The caller must provide verified module dependencies.
    pub fn build_verified_script(
        &self,
        locally_verified_script: LocallyVerifiedScript,
        immediate_dependencies: &[Arc<Module>],
    ) -> VMResult<Script> {
        dependencies::verify_script(
            &self.vm_config.verifier_config,
            locally_verified_script.0.as_ref(),
            immediate_dependencies
                .iter()
                .map(|module| module.as_ref().as_ref()),
        )?;
        Script::new(
            locally_verified_script.0,
            self.struct_name_index_map(),
            self.ty_pool(),
            self.module_id_pool(),
        )
        .map_err(|err| err.finish(Location::Script))
    }

    /// Whether this execution has a scoped parent-module assumption. This is
    /// diagnostic context, not proof of genesis or execution-spec provenance.
    pub fn has_assumed_verified_parent(&self) -> bool {
        self.assumed_verified_parent.lock().is_some()
    }

    pub(crate) fn requires_strict_override_publish_check(&self) -> bool {
        self.has_assumed_verified_parent()
    }

    pub(crate) fn set_staged_module_identities(
        &self,
        identities: impl IntoIterator<Item = (ModuleId, [u8; 32])>,
    ) {
        *self.staged_module_identities.lock() = identities.into_iter().collect();
    }

    fn is_staged_module(&self, module: &CompiledModule, hash: &[u8; 32]) -> bool {
        let staged = self.staged_module_identities.lock();
        if staged.is_empty() { return false; }
        checked_module_id(module).is_some_and(|id| staged.contains(&(id, *hash)))
    }

    /// Install an explicit parent-validity assumption on this environment.
    /// The caller must first authenticate the parent witness and establish the
    /// execution-spec/genesis provenance; this method cannot prove it.
    /// A configuration mismatch or cache invalidation leaves the path cold.
    pub fn install_assumed_verified_parent(
        &self,
        qualification: AssumedVerifiedParentModules,
    ) -> bool {
        let config = &self.vm_config.verifier_config;
        let generation = VERIFIED_MODULES_CACHE.activate_config(config);
        let eligible = qualification.matches_config(&self.vm_config) && !config.verify_nothing() && generation.is_some();
        let mut scope = self.assumed_verified_parent.lock();
        *scope = Some(ScopedVerifiedParent {
            qualification,
            generation: if eligible { generation } else { None },
            provenance_violation: false,
        });
        eligible
    }

    /// Update the execution-local diagnostic scope after a sequential commit.
    /// The caller must first validate this attempt's successful output and the
    /// exact module writes. This does not establish production provenance.
    pub fn record_assumed_verified_publish(&self, modules: &[(ModuleId, [u8; 32])]) -> bool {
        let generation = VERIFIED_MODULES_CACHE.generation();
        let mut scope = self.assumed_verified_parent.lock();
        let Some(scope) = scope.as_mut() else { return false; };
        if generation.is_none() || scope.generation != generation
            || !scope.qualification.matches_config(&self.vm_config)
        {
            return false;
        }
        for (id, hash) in modules {
            scope.qualification.modules.retain(|(existing, _)| existing != id);
            scope.qualification.modules.insert((id.clone(), *hash));
        }
        true
    }

    /// Record one test-only observation after an ordered sequential output.
    #[cfg(any(test, feature = "testing"))]
    pub fn observe_test_scoped_module(&self, txn_index: u32) {
        let generation = VERIFIED_MODULES_CACHE.generation();
        let scope = self.assumed_verified_parent.lock();
        if let Some(scope) = scope.as_ref() {
            if let Some(observer) = &scope.qualification.observer {
                let authorized = generation.is_some()
                    && scope.generation == generation
                    && scope.qualification.matches_config(&self.vm_config)
                    && scope.qualification.modules.contains(&(observer.id.clone(), observer.hash));
                observer.observations.lock().push((txn_index, authorized));
            }
        }
    }

    /// A rejected scoped load must invalidate the whole block, even if the VM
    /// converts the underlying error into a transaction outcome.
    pub fn has_scoped_provenance_violation(&self) -> bool {
        let generation = VERIFIED_MODULES_CACHE.generation();
        self.assumed_verified_parent.lock().as_ref().is_some_and(|scope| {
            scope.provenance_violation
                || (scope.qualification.reject_unqualified_modules
                    && (generation.is_none() || scope.generation != generation
                        || !scope.qualification.matches_config(&self.vm_config)))
        })
    }

    /// Latch a strict parent lookup failure; this does not confer authority.
    pub fn reject_and_record_unqualified_module(&self) -> bool {
        let mut scope = self.assumed_verified_parent.lock();
        let Some(scope) = scope.as_mut() else { return false; };
        if scope.qualification.reject_unqualified_modules {
            scope.provenance_violation = true;
            return true;
        }
        false
    }

    /// Whether this diagnostic execution requires strict parent provenance.
    pub fn strict_parent_scope_active(&self) -> bool {
        self.assumed_verified_parent.lock().as_ref()
            .is_some_and(|scope| scope.qualification.reject_unqualified_modules)
    }

    /// Absence is valid for a new publish only when the trusted scope does not
    /// already contain this module and the generation remains live.
    pub fn check_strict_module_absence(&self, id: &ModuleId) -> VMResult<()> {
        if !self.strict_parent_scope_active() {
            return Ok(());
        }
        let generation = VERIFIED_MODULES_CACHE.generation();
        let valid = self.assumed_verified_parent.lock().as_ref().is_some_and(|scope| {
            generation.is_some() && scope.generation == generation
                && scope.qualification.matches_config(&self.vm_config)
                && !scope.qualification.modules.iter().any(|(known, _)| known == id)
        });
        if valid { return Ok(()); }
        self.reject_and_record_unqualified_module();
        Err(PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
            .with_message("inconsistent module absence in strict parent scope".to_string())
            .finish(Location::Undefined))
    }

    /// Check even a previously verified cache hit against this live strict
    /// scope. Staged modules use their separate full-verification path.
    pub fn check_strict_cached_module(
        &self,
        module: &CompiledModule,
        requested_id: &ModuleId,
        bytes: &[u8],
        hash: &[u8; 32],
    ) -> VMResult<()> {
        if !self.strict_parent_scope_active() || self.is_staged_module(module, hash) {
            return Ok(());
        }
        if move_vm_types::sha3_256(bytes) == *hash
            && self.parent_decision(module, Some(requested_id), hash, VERIFIED_MODULES_CACHE.generation()) == ParentDecision::Warm
        {
            return Ok(());
        }
        self.reject_and_record_unqualified_module();
        Err(PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
            .with_message("unqualified module cache entry in strict parent scope".to_string())
            .finish(Location::Undefined))
    }

    /// Explicitly drops this environment's parent qualification.
    pub fn clear_assumed_verified_parent(&self) {
        *self.assumed_verified_parent.lock() = None;
    }

    fn parent_decision(&self, module: &CompiledModule, requested_id: Option<&ModuleId>, hash: &[u8; 32], generation: Option<u64>) -> ParentDecision {
        let Some(generation) = generation else {
            return if self.assumed_verified_parent.lock().is_some() {
                ParentDecision::Cold
            } else {
                ParentDecision::NoScope
            };
        };
        let qualified = {
            let scope = self.assumed_verified_parent.lock();
            let Some(scope) = scope.as_ref() else { return ParentDecision::NoScope; };
            if scope.generation != Some(generation)
                || !scope.qualification.matches_config(&self.vm_config)
            {
                return ParentDecision::Cold;
            }
            let Some(id) = checked_module_id(module) else { return ParentDecision::Cold; };
            let Some(requested_id) = requested_id else { return ParentDecision::Cold; };
            if &id != requested_id { return ParentDecision::Cold; }
            scope.qualification.modules.contains(&(id, *hash))
        };
        // No scope lock is held while taking the global cache lock.
        if qualified && VERIFIED_MODULES_CACHE.generation() == Some(generation) {
            ParentDecision::Warm
        } else {
            ParentDecision::Cold
        }
    }

    /// Run configured local checks for a staged module without consulting a
    /// cache, including on byte-identical republishes. `VerificationScope::Nothing`
    /// does not run bytecode verification and is prohibited by assumed execution.
    pub fn build_locally_verified_module_for_publish(
        &self,
        compiled_module: Arc<CompiledModule>,
        module_size: usize,
        module_hash: &[u8; 32],
    ) -> VMResult<LocallyVerifiedModule> {
        crate::storage::verified_module_cache::record_cache_miss(*module_hash);
        let _timer = VM_TIMER.timer_with_label("move_bytecode_verifier::verify_module_with_config");
        move_bytecode_verifier::verify_module_with_config(
            &self.vm_config().verifier_config,
            compiled_module.as_ref(),
        )?;
        check_natives(compiled_module.as_ref())?;
        Ok(LocallyVerifiedModule(compiled_module, module_size))
    }

    /// Locally verify a module for a direct caller. Without a trusted loader
    /// binding between bytes and digest, no cache entry is consulted or filled.
    pub fn build_locally_verified_module(
        &self,
        compiled_module: Arc<CompiledModule>,
        module_size: usize,
        module_hash: &[u8; 32],
    ) -> VMResult<LocallyVerifiedModule> {
        self.build_locally_verified_module_for_publish(compiled_module, module_size, module_hash)
    }

    /// Loader-only entry point: parent hits also require the requested storage
    /// identity to match both the authenticated row and module self-identity.
    pub(crate) fn build_locally_verified_module_for_id(
        &self,
        compiled_module: Arc<CompiledModule>,
        module_size: usize,
        module_hash: &[u8; 32],
        requested_id: &ModuleId,
    ) -> VMResult<LocallyVerifiedModule> {
        self.build_locally_verified_module_inner(compiled_module, module_size, module_hash, Some(requested_id))
    }

    fn build_locally_verified_module_inner(
        &self,
        compiled_module: Arc<CompiledModule>,
        module_size: usize,
        module_hash: &[u8; 32],
        requested_id: Option<&ModuleId>,
    ) -> VMResult<LocallyVerifiedModule> {
        if self.is_staged_module(compiled_module.as_ref(), module_hash) {
            return self.build_locally_verified_module_for_publish(compiled_module, module_size, module_hash);
        }
        let config = &self.vm_config.verifier_config;
        let generation = VERIFIED_MODULES_CACHE.activate_config(config);
        if config.verify_nothing() {
            if self.reject_and_record_unqualified_module() {
                return Err(PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                    .with_message("verification disabled in strict parent scope".to_string())
                    .finish(Location::Undefined));
            }
            // Preserve config-change invalidation, but never cache a result
            // produced with the test-only no-verification scope.
            return self.build_locally_verified_module_for_publish(compiled_module, module_size, module_hash);
        }
        match self.parent_decision(compiled_module.as_ref(), requested_id, module_hash, generation) {
            ParentDecision::Warm => return Ok(LocallyVerifiedModule(compiled_module, module_size)),
            ParentDecision::Cold => {
                if self.reject_and_record_unqualified_module() {
                    return Err(PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                        .with_message("unqualified module in strict parent scope".to_string())
                        .finish(Location::Undefined));
                }
                return self.build_locally_verified_module_for_publish(compiled_module, module_size, module_hash);
            },
            ParentDecision::NoScope => (),
        }
        if !VERIFIED_MODULES_CACHE.contains(config, module_hash) {
            let result = self.build_locally_verified_module_for_publish(compiled_module, module_size, module_hash)?;
            VERIFIED_MODULES_CACHE.put(config, *module_hash);
            return Ok(result);
        }
        Ok(LocallyVerifiedModule(compiled_module, module_size))
    }

    /// Creates a verified module by running dependency verification pass for a locally verified
    /// module. The caller must provide verified module dependencies.
    pub(crate) fn build_verified_module_with_linking_checks(
        &self,
        locally_verified_module: LocallyVerifiedModule,
        immediate_dependencies: &[Arc<Module>],
    ) -> VMResult<Module> {
        dependencies::verify_module(
            &self.vm_config.verifier_config,
            locally_verified_module.0.as_ref(),
            immediate_dependencies
                .iter()
                .map(|module| module.as_ref().as_ref()),
        )?;
        let result = Module::new(
            &self.natives,
            locally_verified_module.1,
            locally_verified_module.0,
            self.struct_name_index_map(),
            self.ty_pool(),
            self.module_id_pool(),
        );

        // Note: loader V1 implementation does not set locations for this error.
        result.map_err(|e| e.finish(Location::Undefined))
    }

    /// Creates a verified module for a locally verified module. Does not perform linking checks
    /// for module's verified dependencies.
    pub(crate) fn build_verified_module_skip_linking_checks(
        &self,
        locally_verified_module: LocallyVerifiedModule,
    ) -> VMResult<Module> {
        Module::new(
            &self.natives,
            locally_verified_module.1,
            locally_verified_module.0,
            self.struct_name_index_map(),
            self.ty_pool(),
            self.module_id_pool(),
        )
        .map_err(|err| err.finish(Location::Undefined))
    }

    /// Deserializes bytes into a compiled module.
    pub fn deserialize_into_compiled_module(&self, bytes: &Bytes) -> VMResult<CompiledModule> {
        CompiledModule::deserialize_with_config(bytes, &self.vm_config().deserializer_config)
            .map_err(|err| {
                let msg = format!("Deserialization error: {:?}", err);
                PartialVMError::new(StatusCode::CODE_DESERIALIZATION_ERROR)
                    .with_message(msg)
                    .finish(Location::Undefined)
            })
    }

    /// Deserializes bytes into a compiled script.
    pub fn deserialize_into_script(&self, serialized_script: &[u8]) -> VMResult<CompiledScript> {
        CompiledScript::deserialize_with_config(
            serialized_script,
            &self.vm_config().deserializer_config,
        )
        .map_err(|err| {
            let msg = format!("[VM] deserializer for script returned error: {:?}", err);
            PartialVMError::new(StatusCode::CODE_DESERIALIZATION_ERROR)
                .with_message(msg)
                .finish(Location::Script)
        })
    }

    /// Returns an error is module's address and name do not match the expected values.
    #[cfg_attr(feature = "force-inline", inline(always))]
    pub fn paranoid_check_module_address_and_name(
        &self,
        module: &CompiledModule,
        expected_address: &AccountAddress,
        expected_module_name: &IdentStr,
    ) -> VMResult<()> {
        if self.vm_config().paranoid_type_checks {
            let actual_address = module.self_addr();
            let actual_module_name = module.self_name();
            if expected_address != actual_address || expected_module_name != actual_module_name {
                let msg = format!(
                    "Expected module {}::{}, but got {}::{}",
                    expected_address, expected_module_name, actual_address, actual_module_name
                );
                return Err(
                    PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                        .with_message(msg)
                        .with_sub_status(EPARANOID_FAILURE)
                        .finish(Location::Undefined),
                );
            }
        }
        Ok(())
    }

    /// Returns native functions available to this runtime.
    #[allow(dead_code)]
    pub(crate) fn natives(&self) -> &NativeFunctions {
        &self.natives
    }

    /// Returns the re-indexing map currently used by this runtime environment to remap struct
    /// identifiers into indices.
    pub fn struct_name_index_map(&self) -> &StructNameIndexMap {
        &self.struct_name_index_map
    }

    /// Returns the type tag cache used by this environment to store already constructed struct
    /// tags.
    pub(crate) fn ty_tag_cache(&self) -> &TypeTagCache {
        &self.ty_tag_cache
    }

    /// Returns the type tag for the given type. Construction of the tag can fail if it is too
    /// "complex": i.e., too deeply nested, or has large struct identifiers.
    pub fn ty_to_ty_tag(&self, ty: &Type) -> PartialVMResult<TypeTag> {
        let ty_tag_builder = TypeTagConverter::new(self);
        ty_tag_builder.ty_to_ty_tag(ty)
    }

    /// If type is a (generic or non-generic) struct or enum, returns its name. Otherwise, returns
    /// [None].
    pub fn get_struct_name(&self, ty: &Type) -> PartialVMResult<Option<(ModuleId, Identifier)>> {
        use Type::*;

        Ok(match ty {
            Struct { idx, .. } | StructInstantiation { idx, .. } => {
                let struct_identifier = self.struct_name_index_map().idx_to_struct_name(*idx)?;
                let (module, name) = struct_identifier.into_module_and_name();
                Some((module, name))
            },
            Bool
            | U8
            | U16
            | U32
            | U64
            | U128
            | U256
            | I8
            | I16
            | I32
            | I64
            | I128
            | I256
            | Address
            | Signer
            | TyParam(_)
            | Vector(_)
            | Reference(_)
            | MutableReference(_)
            | Function { .. } => None,
        })
    }

    /// Returns the size of the struct name re-indexing cache. Can be used to bound the size of the
    /// cache at block boundaries.
    pub fn struct_name_index_map_size(&self) -> PartialVMResult<usize> {
        self.struct_name_index_map.checked_len()
    }

    /// Flushes the global caches with struct name indices and struct tags. Note that when calling
    /// this function, modules that still store indices into struct name cache must also be flushed.
    pub fn flush_all_caches(&self) {
        self.ty_tag_cache.flush();
        self.struct_name_index_map.flush();
        self.interned_ty_pool.flush();
        self.interned_module_id_pool.flush();
    }

    /// Flushes the global verified module cache. Should be used when verifier configuration has
    /// changed.
    pub fn flush_verified_module_cache() {
        VERIFIED_MODULES_CACHE.flush();
    }

    /// Logs the size of the verified module cache.
    pub fn log_verified_cache_size() {
        let size = VERIFIED_MODULES_CACHE.size();
        VERIFIED_MODULE_CACHE_SIZE.set(size as i64);
    }

    /// Test-only function to be able to populate [StructNameIndexMap] outside of this crate.
    #[cfg(any(test, feature = "testing"))]
    pub fn struct_name_to_idx_for_test(
        &self,
        struct_name: StructIdentifier,
    ) -> PartialVMResult<StructNameIndex> {
        self.struct_name_index_map.struct_name_to_idx(&struct_name)
    }

    /// Test-only function to be able to check cached struct names.
    #[cfg(any(test, feature = "testing"))]
    pub fn idx_to_struct_name_for_test(
        &self,
        idx: StructNameIndex,
    ) -> PartialVMResult<StructIdentifier> {
        self.struct_name_index_map.idx_to_struct_name(idx)
    }

    pub fn get_option_module_bytes(&self) -> Bytes {
        Bytes::from(OPTION_MODULE_BYTES.to_vec())
    }

    pub fn get_mem_module_bytes(&self) -> Bytes {
        Bytes::from(MEM_MODULE_BYTES.to_vec())
    }

    pub fn get_module_bytes_override(
        &self,
        addr: &AccountAddress,
        name: &IdentStr,
    ) -> Option<Bytes> {
        let enable_enum_option = self.vm_config().enable_enum_option;
        let enable_framework_for_option = self.vm_config().enable_framework_for_option;
        if !enable_framework_for_option && enable_enum_option {
            if addr == OPTION_MODULE_ID.address() && *name == *OPTION_MODULE_ID.name() {
                return Some(self.get_option_module_bytes());
            }
            if addr == MEM_MODULE_ID.address() && *name == *MEM_MODULE_ID.name() {
                return Some(self.get_mem_module_bytes());
            }
        }
        None
    }
}

impl Clone for RuntimeEnvironment {
    fn clone(&self) -> Self {
        Self {
            vm_config: self.vm_config.clone(),
            assumed_verified_parent: Mutex::new(None),
            staged_module_identities: Mutex::new(HashSet::new()),
            natives: self.natives.clone(),
            struct_name_index_map: Arc::clone(&self.struct_name_index_map),
            ty_tag_cache: Arc::clone(&self.ty_tag_cache),
            interned_ty_pool: Arc::clone(&self.interned_ty_pool),
            interned_module_id_pool: Arc::clone(&self.interned_module_id_pool),
        }
    }
}

/// Represents any type that contains a [RuntimeEnvironment].
#[delegatable_trait]
pub trait WithRuntimeEnvironment {
    fn runtime_environment(&self) -> &RuntimeEnvironment;
}

impl WithRuntimeEnvironment for RuntimeEnvironment {
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        self
    }
}

///Compiled module that passed local bytecode verification, but not the linking checks yet for its
/// dependencies. Also carries module size in bytes.
pub struct LocallyVerifiedModule(Arc<CompiledModule>, usize);

impl LocallyVerifiedModule {
    pub fn immediate_dependencies_iter(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&AccountAddress, &IdentStr)> {
        self.0.immediate_dependencies_iter()
    }
}

/// Compiled script that passed local bytecode verification, but not the linking checks.
pub struct LocallyVerifiedScript(Arc<CompiledScript>);

impl LocallyVerifiedScript {
    pub fn immediate_dependencies_iter(
        &self,
    ) -> impl DoubleEndedIterator<Item = (&AccountAddress, &IdentStr)> {
        self.0.immediate_dependencies_iter()
    }
}

fn check_natives(module: &CompiledModule) -> VMResult<()> {
    // TODO: fix check and error code if we leave something around for native structs.
    // For now this generates the only error test cases care about...
    for (idx, struct_def) in module.struct_defs().iter().enumerate() {
        if struct_def.field_information == StructFieldInformation::Native {
            return Err(verification_error(
                StatusCode::MISSING_DEPENDENCY,
                IndexKind::FunctionHandle,
                idx as TableIndex,
            )
            .finish(Location::Module(module.self_id())));
        }
    }
    Ok(())
}

#[cfg(test)]
mod assumed_parent_tests {
    use super::*;
    use move_binary_format::file_format::empty_module;

    #[cfg(not(feature = "disable_verifier_cache"))]
    #[test]
    fn committed_publish_updates_only_the_current_scope() {
        let _guard = crate::storage::verified_module_cache::VERIFIER_TEST_LOCK.lock();
        let env = RuntimeEnvironment::new_with_config(Vec::new(), VMConfig::default());
        let module = empty_module();
        let id = checked_module_id(&module).unwrap();
        let identity = VerifierIdentity::new(
            env.vm_config().verifier_config.clone(),
            env.vm_config().deserializer_config.clone(),
        );
        RuntimeEnvironment::flush_verified_module_cache();
        assert!(!env.record_assumed_verified_publish(&[(id.clone(), [1; 32])]));
        assert!(env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity, [])));
        assert!(env.record_assumed_verified_publish(&[(id.clone(), [1; 32])]));
        let generation = VERIFIED_MODULES_CACHE.generation();
        assert_eq!(env.parent_decision(&module, Some(&id), &[1; 32], generation), ParentDecision::Warm);
        assert!(env.record_assumed_verified_publish(&[(id.clone(), [2; 32])]));
        assert_eq!(env.parent_decision(&module, Some(&id), &[1; 32], generation), ParentDecision::Cold);
        assert_eq!(env.parent_decision(&module, Some(&id), &[2; 32], generation), ParentDecision::Warm);
        assert_eq!(env.clone().parent_decision(&module, Some(&id), &[2; 32], generation), ParentDecision::NoScope);
        RuntimeEnvironment::flush_verified_module_cache();
        assert!(!env.record_assumed_verified_publish(&[(id, [3; 32])]));
    }

    #[cfg(not(feature = "disable_verifier_cache"))]
    #[test]
    fn scope_requires_exact_config_id_and_is_not_cloned_or_retained_after_flush() {
        let _guard = crate::storage::verified_module_cache::VERIFIER_TEST_LOCK.lock();
        let env = RuntimeEnvironment::new_with_config(Vec::new(), VMConfig::default());
        let module = Arc::new(empty_module());
        let hash = [11u8; 32];
        let id = checked_module_id(&module).expect("empty module id");
        let config = env.vm_config().verifier_config.clone();
        let deserializer = env.vm_config().deserializer_config.clone();
        let identity = VerifierIdentity::new(config.clone(), deserializer.clone());
        let qualification = AssumedVerifiedParentModules::new(identity, [(id.clone(), hash)]);
        RuntimeEnvironment::flush_verified_module_cache();
        let _ = crate::take_verified_module_cache_misses();
        assert!(env.install_assumed_verified_parent(qualification));
        let generation = VERIFIED_MODULES_CACHE.activate_config(&config);
        assert_eq!(env.parent_decision(&module, Some(&id), &hash, generation), ParentDecision::Warm);
        env.build_locally_verified_module_for_id(module.clone(), 0, &hash, &id).expect("qualified module");
        assert!(crate::take_verified_module_cache_misses().is_empty());
        assert_eq!(env.parent_decision(&module, Some(&id), &[12u8; 32], generation), ParentDecision::Cold);
        let mut other_module = empty_module();
        other_module.identifiers[0] = Identifier::new("different_module").unwrap();
        assert_eq!(env.parent_decision(&other_module, Some(&id), &hash, generation), ParentDecision::Cold);
        let cloned = env.clone();
        assert_eq!(cloned.parent_decision(&module, Some(&id), &hash, generation), ParentDecision::NoScope);

        // Even an identical parent hash is verified at its staged publication.
        env.set_staged_module_identities([(id.clone(), hash)]);
        env.build_locally_verified_module(module.clone(), 0, &hash).expect("staged module");
        assert_eq!(crate::take_verified_module_cache_misses(), vec![hash]);
        env.set_staged_module_identities([]);

        RuntimeEnvironment::flush_verified_module_cache();
        assert_eq!(env.parent_decision(&module, Some(&id), &hash, generation), ParentDecision::Cold);
        env.build_locally_verified_module(module.clone(), 0, &hash).expect("cold after flush");
        assert_eq!(crate::take_verified_module_cache_misses(), vec![hash]);
        let mut other = config.clone();
        other.max_type_nodes = Some(config.max_type_nodes.unwrap_or(128).saturating_add(1));
        assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(
            VerifierIdentity::new(other, deserializer.clone()), [(id.clone(), hash)],
        )));
        assert_eq!(env.parent_decision(&module, Some(&id), &hash, VERIFIED_MODULES_CACHE.generation()), ParentDecision::Cold);
        env.build_locally_verified_module(module.clone(), 0, &hash).expect("cold verifier mismatch");
        assert_eq!(crate::take_verified_module_cache_misses(), vec![hash]);
        let mut other_deserializer = deserializer;
        other_deserializer.max_identifier_size = other_deserializer.max_identifier_size.saturating_add(1);
        assert!(!env.install_assumed_verified_parent(AssumedVerifiedParentModules::new(
            VerifierIdentity::new(config, other_deserializer), [(id.clone(), hash)],
        )));
        env.build_locally_verified_module(module, 0, &hash).expect("cold deserializer mismatch");
        assert_eq!(crate::take_verified_module_cache_misses(), vec![hash]);
    }
}
