// SPDX-License-Identifier: AGPL-3.0-or-later
//! One-invocation recorder for the diagnostic `AptosVM::ranvier_observe_user_transaction`.
//!
//! This exact file is installed as `aptos-vm/src/ranvier_recorder.rs` and is also compiled as a
//! module of the host integration test `publication_recorder`; it depends only on external crates.

use aptos_types::vm_status::{StatusCode, VMStatus};
use bytes::Bytes;
use move_binary_format::CompiledModule;
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::RuntimeEnvironment;
use std::collections::BTreeMap;

/// Verifier inputs and submitted bytes of the one module publication observed in a transaction.
/// Not `Clone`, not `Deserialize`: it can only come from the VM that executed the transaction.
pub struct RanvierStagedPublication {
    verifier: Vec<u8>,
    deserializer: Vec<u8>,
    modules: BTreeMap<ModuleId, Vec<u8>>,
}

impl RanvierStagedPublication {
    pub(crate) fn modules(&self) -> &BTreeMap<ModuleId, Vec<u8>> {
        &self.modules
    }

    /// Returns (staging verifier BCS, staging deserializer BCS, submitted module bytes).
    pub fn into_parts(self) -> (Vec<u8>, Vec<u8>, BTreeMap<ModuleId, Vec<u8>>) {
        (self.verifier, self.deserializer, self.modules)
    }
}

pub(crate) enum RanvierObservation {
    Empty,
    Staged(RanvierStagedPublication),
    Sealed(RanvierStagedPublication),
    Invalid(String),
}

/// Owned by exactly one VM instance; no shared, global or thread-local state.
pub(crate) struct RanvierRecorder {
    state: std::sync::Mutex<RanvierObservation>,
}

impl RanvierRecorder {
    pub(crate) fn new() -> Self {
        Self {
            state: std::sync::Mutex::new(RanvierObservation::Empty),
        }
    }

    fn invalidate(state: &mut RanvierObservation, reason: &str) {
        if !matches!(state, RanvierObservation::Invalid(_)) {
            *state = RanvierObservation::Invalid(reason.to_string());
        }
    }

    /// Called right after the staging storage passed all publication checks.
    pub(crate) fn stage(
        &self,
        runtime_environment: &RuntimeEnvironment,
        submitted: &[Bytes],
        modules: &[CompiledModule],
    ) -> Result<(), VMStatus> {
        let mut state = self.state.lock().expect("recorder lock");
        let result = Self::build(runtime_environment, submitted, modules);
        match (&*state, result) {
            (RanvierObservation::Empty, Ok(publication)) => {
                *state = RanvierObservation::Staged(publication);
                Ok(())
            }
            (RanvierObservation::Empty, Err(reason)) => {
                Self::invalidate(&mut state, &reason);
                Err(VMStatus::error(
                    StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                    Some(reason),
                ))
            }
            _ => {
                let reason = "second or stale publication observation";
                Self::invalidate(&mut state, reason);
                Err(VMStatus::error(
                    StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                    Some(reason.to_string()),
                ))
            }
        }
    }

    fn build(
        runtime_environment: &RuntimeEnvironment,
        submitted: &[Bytes],
        modules: &[CompiledModule],
    ) -> Result<RanvierStagedPublication, String> {
        let config = runtime_environment.vm_config();
        if config.verifier_config.verify_nothing() {
            return Err("verifier is disabled".to_string());
        }
        if submitted.len() != modules.len() {
            return Err("submitted bytes and modules differ in length".to_string());
        }
        let mut staged = BTreeMap::new();
        for (bytes, module) in submitted.iter().zip(modules) {
            if runtime_environment
                .get_module_bytes_override(module.self_addr(), module.self_name())
                .is_some()
            {
                return Err(format!("builtin override for {}", module.self_id()));
            }
            if staged.insert(module.self_id(), bytes.to_vec()).is_some() {
                return Err(format!("duplicate module {}", module.self_id()));
            }
        }
        Ok(RanvierStagedPublication {
            verifier: bcs::to_bytes(&config.verifier_config).map_err(|e| e.to_string())?,
            deserializer: bcs::to_bytes(&config.deserializer_config).map_err(|e| e.to_string())?,
            modules: staged,
        })
    }

    /// Called once initialization and the user session change set finished successfully.
    pub(crate) fn seal(&self) {
        let mut state = self.state.lock().expect("recorder lock");
        match std::mem::replace(&mut *state, RanvierObservation::Empty) {
            RanvierObservation::Staged(publication) => {
                *state = RanvierObservation::Sealed(publication)
            }
            _ => Self::invalidate(&mut state, "seal without a staged publication"),
        }
    }

    pub(crate) fn finish(&self) -> RanvierObservation {
        std::mem::replace(
            &mut *self.state.lock().expect("recorder lock"),
            RanvierObservation::Empty,
        )
    }
}

pub(crate) fn select_publication(
    observation: RanvierObservation,
    succeeded: bool,
    no_module_writes: bool,
) -> anyhow::Result<Option<RanvierStagedPublication>> {
    match observation {
        RanvierObservation::Invalid(reason) => {
            anyhow::bail!("publication observation rejected: {reason}")
        }
        _ if !succeeded => {
            anyhow::ensure!(
                no_module_writes,
                "non-successful transaction has module writes"
            );
            Ok(None)
        }
        RanvierObservation::Empty => {
            anyhow::ensure!(
                no_module_writes,
                "module writes without an observed publication"
            );
            Ok(None)
        }
        RanvierObservation::Sealed(publication) => Ok(Some(publication)),
        RanvierObservation::Staged(_) => anyhow::bail!("publication observation was not sealed"),
    }
}

#[cfg(test)]
mod ranvier_recorder_tests {
    use super::*;
    use move_binary_format::file_format::empty_module;
    use move_core_types::{account_address::AccountAddress, identifier::Identifier};

    fn module_at(address: AccountAddress, name: &str) -> CompiledModule {
        let mut module = empty_module();
        module.address_identifiers[0] = address;
        module.identifiers[0] = Identifier::new(name).unwrap();
        module
    }

    fn submitted(module: &CompiledModule) -> Bytes {
        let mut bytes = vec![];
        module.serialize(&mut bytes).unwrap();
        bytes.into()
    }

    fn staged(
        env: &RuntimeEnvironment,
        module: &CompiledModule,
    ) -> Result<RanvierRecorder, VMStatus> {
        let recorder = RanvierRecorder::new();
        recorder.stage(env, &[submitted(module)], std::slice::from_ref(module))?;
        Ok(recorder)
    }

    #[test]
    fn staging_records_bytes_and_configs() {
        let env = RuntimeEnvironment::new(vec![]);
        let module = module_at(AccountAddress::from_hex_literal("0xcafe").unwrap(), "m");
        let recorder = staged(&env, &module).unwrap();
        recorder.seal();
        let RanvierObservation::Sealed(publication) = recorder.finish() else {
            panic!("expected a sealed observation")
        };
        let (verifier, deserializer, modules) = publication.into_parts();
        assert_eq!(
            verifier,
            bcs::to_bytes(&env.vm_config().verifier_config).unwrap()
        );
        assert_eq!(
            deserializer,
            bcs::to_bytes(&env.vm_config().deserializer_config).unwrap()
        );
        assert_eq!(modules[&module.self_id()], submitted(&module).to_vec());
    }

    #[test]
    fn builtin_override_is_rejected_and_never_selected() {
        // Override is active when the enum option is on and the framework option is off.
        let overriding = RuntimeEnvironment::new_for_move_third_party_tests(vec![], true, false);
        let option = module_at(AccountAddress::ONE, "option");
        assert!(staged(&overriding, &option).is_err());
        let recorder = RanvierRecorder::new();
        let _ = recorder.stage(
            &overriding,
            &[submitted(&option)],
            std::slice::from_ref(&option),
        );
        assert!(select_publication(recorder.finish(), true, true).is_err());
        // Control: the same module without override is accepted.
        let plain = RuntimeEnvironment::new_for_move_third_party_tests(vec![], true, true);
        assert!(staged(&plain, &option).is_ok());
    }

    #[test]
    fn duplicate_module_and_second_stage_are_rejected() {
        let env = RuntimeEnvironment::new(vec![]);
        let module = module_at(AccountAddress::ONE, "m");
        let recorder = RanvierRecorder::new();
        assert!(recorder
            .stage(
                &env,
                &[submitted(&module), submitted(&module)],
                &[module.clone(), module.clone()]
            )
            .is_err());
        let recorder = staged(&env, &module).unwrap();
        assert!(recorder
            .stage(&env, &[submitted(&module)], std::slice::from_ref(&module))
            .is_err());
        recorder.seal();
        assert!(select_publication(recorder.finish(), true, false).is_err());
    }

    #[test]
    fn seal_without_stage_and_double_seal_are_rejected() {
        let env = RuntimeEnvironment::new(vec![]);
        let recorder = RanvierRecorder::new();
        recorder.seal();
        assert!(select_publication(recorder.finish(), true, true).is_err());
        let recorder = staged(&env, &module_at(AccountAddress::ONE, "m")).unwrap();
        recorder.seal();
        recorder.seal();
        assert!(select_publication(recorder.finish(), true, false).is_err());
    }

    #[test]
    fn abort_after_staging_returns_no_publication() {
        let env = RuntimeEnvironment::new(vec![]);
        let module = module_at(AccountAddress::ONE, "m");
        // Staged but never sealed (init_module aborted, or the session failed).
        let recorder = staged(&env, &module).unwrap();
        assert!(select_publication(recorder.finish(), false, true)
            .unwrap()
            .is_none());
        assert!(select_publication(staged(&env, &module).unwrap().finish(), true, true).is_err());
        // Sealed, then the epilogue failed: status is not success.
        let recorder = staged(&env, &module).unwrap();
        recorder.seal();
        assert!(select_publication(recorder.finish(), false, true)
            .unwrap()
            .is_none());
        // Surviving module writes on a failed transaction are an error.
        let recorder = staged(&env, &module).unwrap();
        recorder.seal();
        assert!(select_publication(recorder.finish(), false, false).is_err());
    }

    #[test]
    fn plain_success_without_publication_is_none() {
        assert!(select_publication(RanvierObservation::Empty, true, true)
            .unwrap()
            .is_none());
        assert!(select_publication(RanvierObservation::Empty, true, false).is_err());
    }
}
