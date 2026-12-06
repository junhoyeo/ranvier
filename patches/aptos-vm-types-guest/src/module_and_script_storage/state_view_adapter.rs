// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::duplicated_attributes)]

use crate::{
    module_and_script_storage::module_storage::AptosModuleStorage,
    resolver::BlockSynchronizationKillSwitch,
};
use ambassador::{delegate_to_methods, Delegate};
use aptos_types::{
    error::PanicError,
    state_store::{state_key::StateKey, state_value::{StateValue, StateValueMetadata}, StateView, TStateView},
    vm::modules::AptosModuleExtension,
};
use bytes::Bytes;
use move_binary_format::{
    errors::{Location, PartialVMError, PartialVMResult, VMResult},
    file_format::CompiledScript,
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress, identifier::IdentStr, language_storage::ModuleId,
    vm_status::StatusCode,
};
use move_vm_runtime::{
    ambassador_impl_ModuleStorage, ambassador_impl_WithRuntimeEnvironment, AsUnsyncCodeStorage,
    Module, ModuleStorage, NoOpLayoutCache, RuntimeEnvironment, Script, StrictParentViewToken,
    UnsyncCodeStorage, UnsyncModuleStorage, WithRuntimeEnvironment,
};
use move_vm_types::{
    code::{ambassador_impl_ScriptCache, Code, ModuleBytesStorage, ModuleCode, ScriptCache},
    module_storage_error,
};
use std::{ops::Deref, sync::Arc};

struct StateViewAdapter<'ctx, S, E> {
    environment: &'ctx E,
    state_view: &'ctx S,
    strict_view_token: Option<StrictParentViewToken>,
}

impl<S, E> WithRuntimeEnvironment for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        self.environment.runtime_environment()
    }
}

impl<S, E> StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn read_scoped_module_value(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<StateValue>> {
        let state_key = StateKey::module(address, module_name);
        let runtime = self.runtime_environment();
        runtime.validate_strict_parent_view(self.strict_view_token.as_ref())?;
        let value = self.state_view.get_state_value(&state_key).map_err(|err| {
            runtime.reject_and_record_unqualified_module();
            module_storage_error!(address, module_name, err)
        })?;
        if runtime.strict_parent_scope_active() {
            let id = ModuleId::new(*address, module_name.to_owned());
            runtime.check_strict_module_version(&id, value.is_some(), None)?;
            if let Some(state_value) = &value {
                let bytes = state_value.bytes();
                let module = runtime.deserialize_into_compiled_module(bytes).map_err(|err| {
                    runtime.reject_and_record_unqualified_module();
                    err
                })?;
                runtime.check_strict_raw_module(&module, &id, bytes)?;
            } else {
                runtime.check_strict_module_absence(&id)?;
            }
            let metadata = value.as_ref().map(|state_value| state_value.metadata());
            let encoded = metadata.map(|value| bcs::to_bytes(&value.clone().into_persistable())).transpose().map_err(|err| {
                runtime.reject_and_record_unqualified_module();
                PartialVMError::new(StatusCode::STORAGE_ERROR)
                    .with_message(format!("module metadata encoding failed: {err}"))
                    .finish(Location::Undefined)
            })?;
            runtime.check_strict_module_metadata(&id, encoded.as_deref())?;
        }
        Ok(value)
    }
}

impl<S, E> ModuleBytesStorage for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn fetch_module_bytes(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<Bytes>> {
        if self.runtime_environment().strict_parent_scope_active() {
            return Ok(self.read_scoped_module_value(address, module_name)?.map(StateValue::into_bytes));
        }
        let state_key = StateKey::module(address, module_name);
        self.state_view
            .get_state_value_bytes(&state_key)
            .map_err(|e| module_storage_error!(address, module_name, e))
    }
}

impl<S, E> Deref for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    type Target = S;

    fn deref(&self) -> &Self::Target {
        self.state_view
    }
}

/// A (not thread-safe) implementation of code storage on top of a state view. It is never built
/// directly by clients - only via [AsAptosCodeStorage] trait. Can be used to resolve both modules
/// and cached scripts.
#[derive(Delegate)]
#[delegate(
    WithRuntimeEnvironment,
    where = "S: StateView, E: WithRuntimeEnvironment"
)]
#[delegate(ModuleStorage, where = "S: StateView, E: WithRuntimeEnvironment")]
pub struct AptosCodeStorageAdapter<'ctx, S, E> {
    storage: UnsyncCodeStorage<UnsyncModuleStorage<'ctx, StateViewAdapter<'ctx, S, E>>>,
}

impl<'ctx, S, E> NoOpLayoutCache for AptosCodeStorageAdapter<'ctx, S, E> {}

#[delegate_to_methods]
#[delegate(ScriptCache, target_ref = "as_script_cache")]
impl<S, E> AptosCodeStorageAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    /// Returns the script cache.
    fn as_script_cache(
        &self,
    ) -> &dyn ScriptCache<Key = [u8; 32], Deserialized = CompiledScript, Verified = Script> {
        &self.storage
    }

    /// Drains cached verified modules from the code storage, transforming them into format used by
    /// global caches.
    pub fn into_verified_module_code_iter(
        self,
    ) -> Result<
        impl Iterator<
            Item = (
                ModuleId,
                Arc<ModuleCode<CompiledModule, Module, AptosModuleExtension>>,
            ),
        >,
        PanicError,
    > {
        let (state_view, verified_modules_iter) = self
            .storage
            .into_module_storage()
            .unpack_into_verified_modules_iter()
            .map_err(|err| PanicError::CodeInvariantError(format!("module cache drain rejected: {err:?}")))?;

        Ok(verified_modules_iter
            .map(|(key, verified_code)| {
                // We have cached the module previously, so we must be able to find it in storage.
                let extension = state_view
                    .get_state_value(&StateKey::module_id(&key))
                    .map_err(|err| {
                        let msg = format!(
                            "Failed to retrieve module {}::{} from storage {:?}",
                            key.address(),
                            key.name(),
                            err
                        );
                        PanicError::CodeInvariantError(msg)
                    })?
                    .map_or_else(
                        || {
                            let msg = format!(
                                "Module {}::{} should exist, but it does not anymore",
                                key.address(),
                                key.name()
                            );
                            Err(PanicError::CodeInvariantError(msg))
                        },
                        |state_value| Ok(AptosModuleExtension::new(state_value)),
                    )?;

                let module = ModuleCode::from_arced_verified(verified_code, Arc::new(extension));
                Ok((key, Arc::new(module)))
            })
            .collect::<Result<Vec<_>, PanicError>>()?
            .into_iter())
    }
}

impl<S: StateView, E: WithRuntimeEnvironment> AptosModuleStorage
    for AptosCodeStorageAdapter<'_, S, E>
{
    fn unmetered_get_module_state_value_metadata(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> PartialVMResult<Option<StateValueMetadata>> {
        let value = self.storage.module_storage().byte_storage()
            .read_scoped_module_value(address, module_name)
            .map_err(|err| err.to_partial())?;
        Ok(value.map(|state_value| state_value.into_metadata()))
    }
}

impl<S: StateView, E: WithRuntimeEnvironment> BlockSynchronizationKillSwitch
    for AptosCodeStorageAdapter<'_, S, E>
{
    fn interrupt_requested(&self) -> bool {
        false
    }
}

/// Allows to treat the state view as a code storage with scripts and modules. The main use case is
/// when a transaction or a Move function has to be executed outside the long-living environment or
/// block executor, e.g., for single transaction simulation, in Aptos debugger, etc.
pub trait AsAptosCodeStorage<'ctx, S, E> {
    fn as_aptos_code_storage(
        &'ctx self,
        environment: &'ctx E,
    ) -> AptosCodeStorageAdapter<'ctx, S, E>;
}

impl<'ctx, S, E> AsAptosCodeStorage<'ctx, S, E> for S
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn as_aptos_code_storage(
        &'ctx self,
        environment: &'ctx E,
    ) -> AptosCodeStorageAdapter<'ctx, S, E> {
        let adapter = StateViewAdapter {
            environment,
            state_view: self,
            strict_view_token: environment.runtime_environment().strict_parent_view_token(),
        };
        let storage = adapter.into_unsync_code_storage();
        AptosCodeStorageAdapter { storage }
    }
}
