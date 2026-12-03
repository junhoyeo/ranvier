//! Native-only comparison of the restricted argument validator with the full pinned SessionExt path.
use anyhow::{ensure, Result};
use aptos_gas_meter::{AptosGasMeter, GasAlgebra};
use aptos_gas_schedule::gas_feature_versions::{RELEASE_V1_10, RELEASE_V1_27};
use aptos_types::{on_chain_config::FeatureFlag, transaction::TransactionPayload};
use aptos_vm::{data_cache::AsMoveResolver, gas::make_prod_gas_meter, move_vm_ext::SessionId};
use aptos_vm_types::{
    module_and_script_storage::AsAptosCodeStorage, resolver::NoopBlockSynchronizationKillSwitch,
};
use move_core_types::transaction_argument::convert_txn_args;
use move_vm_runtime::{
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    LegacyLoaderConfig, ScriptLoader,
};

#[allow(dead_code)]
mod native_prologue;
#[rustfmt::skip]
#[path="../../../proofs/transaction-prologue/src/payment_entry.rs"]
mod payment_entry;
#[allow(dead_code)]
#[rustfmt::skip]
#[path="../../../proofs/transaction-prologue/src/upstream/reference_args.rs"]
mod reference;
#[allow(dead_code)]
mod signers {
    include!("../../../proofs/transaction-prologue/src/upstream/reference_signers.rs");
}
use signers::SerializedSigners;

fn main() -> Result<()> {
    native_prologue::run(|parent, env, vm, txn, authorized_sender| {
        let TransactionPayload::Script(script) = txn.payload() else {
            anyhow::bail!("requires script");
        };
        let feature_version = env.gas_feature_version();
        let features = env.features();
        let modules = parent.as_aptos_code_storage(env);
        let resolver = parent.as_move_resolver();
        let mut session = vm.new_session(&resolver, SessionId::Void, None);
        let mut meter = make_prod_gas_meter(
            feature_version,
            env.gas_params()
                .as_ref()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .vm
                .clone(),
            env.storage_gas_params()
                .as_ref()
                .map_err(|e| anyhow::anyhow!("{e}"))?
                .clone(),
            false,
            txn.max_gas_amount().into(),
            &NoopBlockSynchronizationKillSwitch {},
        );
        meter.charge_intrinsic_gas_for_transaction((txn.raw_txn_bytes_len() as u64).into())?;
        let traversal = TraversalStorage::new();
        let mut context = TraversalContext::new(&traversal);
        dispatch_loader!(&modules, loader, {
            let config = LegacyLoaderConfig {
                charge_for_dependencies: feature_version >= RELEASE_V1_10,
                charge_for_ty_tag_dependencies: feature_version >= RELEASE_V1_27,
            };
            let func = loader.load_script(
                &config,
                &mut meter,
                &mut context,
                script.code(),
                script.ty_args(),
            )?;
            let before = meter.algebra().balance_internal();
            let actual = payment_entry::validate(
                txn.chain_id().id(),
                txn.sender(),
                script.code(),
                script.ty_args(),
                script.args(),
                authorized_sender,
                &loader,
                &func,
                &mut meter,
                &mut context,
            )?;
            ensure!(
                meter.algebra().balance_internal() == before,
                "restricted argument validation charged gas"
            );
            let expected = reference::validate_combine_signer_and_txn_args(
                &mut session,
                &loader,
                &mut meter,
                &mut context,
                &SerializedSigners::new(vec![authorized_sender.to_vec()], None),
                convert_txn_args(script.args()),
                &func,
                features.is_enabled(FeatureFlag::STRUCT_CONSTRUCTORS),
            )?;
            ensure!(
                meter.algebra().balance_internal() == before,
                "reference argument validation charged gas"
            );
            ensure!(
                actual == expected && actual.len() == 7,
                "reference argument bytes differ"
            );
            let wrong_sender = &authorized_sender[1..];
            ensure!(payment_entry::validate(
                txn.chain_id().id(),
                txn.sender(),
                script.code(),
                script.ty_args(),
                script.args(),
                wrong_sender,
                &loader,
                &func,
                &mut meter,
                &mut context
            )
            .is_err());
            let other = loader.load_script(
                &config,
                &mut meter,
                &mut context,
                include_bytes!("../../../proofs/move-core-session/fixture/check.mv"),
                &[],
            )?;
            ensure!(
                payment_entry::validate(
                    txn.chain_id().id(),
                    txn.sender(),
                    script.code(),
                    script.ty_args(),
                    script.args(),
                    authorized_sender,
                    &loader,
                    &other,
                    &mut meter,
                    &mut context
                )
                .is_err(),
                "accepted a different loaded script"
            );
            println!(
                "validated {} identical BCS arguments, SHA3-256 {:x}, remaining internal gas {}",
                actual.len(),
                aptos_crypto::HashValue::sha3_256_of(&bcs::to_bytes(&actual)?),
                u64::from(before)
            );
        });
        Ok(())
    })
}
