//! Native-only oracle for the signed agent payment's V1 supply change, not fee or output parity.
use anyhow::{ensure, Result};
use aptos_gas_meter::AptosGasMeter;
use aptos_gas_schedule::gas_feature_versions::{RELEASE_V1_10, RELEASE_V1_27};
use aptos_types::{
    account_config::CoinInfoResource,
    state_store::{state_key::StateKey, TStateView},
    transaction::{AuxiliaryInfo, TransactionOutput},
    write_set::TransactionWrite,
    AptosCoinType,
};
use aptos_types::{on_chain_config::FeatureFlag, transaction::TransactionPayload};
use aptos_vm::transaction_metadata::TransactionMetadata;
use aptos_vm::{data_cache::AsMoveResolver, gas::make_prod_gas_meter, move_vm_ext::SessionId};
use aptos_vm_types::{
    module_and_script_storage::AsAptosCodeStorage, resolver::NoopBlockSynchronizationKillSwitch,
};
use move_core_types::account_address::AccountAddress;
use move_core_types::transaction_argument::convert_txn_args;
use move_vm_runtime::execution_tracing::NoOpTraceRecorder;
use move_vm_runtime::{
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    LegacyLoaderConfig, ScriptLoader,
};
use std::io::Read;

#[allow(dead_code)]
mod native_prologue;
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
        ensure!(
            script.code()
                == include_bytes!(
                    "../../../proofs/move-core-session/fixture/payment-loader/agent_pay.mv"
                ),
            "unsupported payment script"
        );
        let feature_version = env.gas_feature_version();
        let features = env.features();
        let modules = parent.as_aptos_code_storage(env);
        let resolver = parent.as_move_resolver();
        let md = TransactionMetadata::new(txn, &AuxiliaryInfo::default());
        let mut session = vm.new_session(
            &resolver,
            SessionId::txn_meta(&md),
            Some(md.as_user_transaction_context()),
        );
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
            session.execute_loaded_function(
                func,
                expected,
                &mut meter,
                &mut context,
                &loader,
                &mut NoOpTraceRecorder,
            )?;
        });
        let cfg = &env
            .storage_gas_params()
            .as_ref()
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .change_set_configs;
        let mut effects = session.finish(cfg, &modules)?;
        let hex = |v: &[u8]| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
        ensure!(
            effects.aggregator_v1_delta_set().len() == 1
                && effects.aggregator_v1_write_set().is_empty(),
            "unexpected aggregator changes: {:?}",
            effects.aggregator_v1_delta_set()
        );
        let (key, delta) = effects.aggregator_v1_delta_set().first_key_value().unwrap();
        let coin_key =
            StateKey::resource_typed::<CoinInfoResource<AptosCoinType>>(&AccountAddress::ONE)?;
        let ci: CoinInfoResource<AptosCoinType> =
            bcs::from_bytes(parent.get_state_value(&coin_key)?.unwrap().bytes())?;
        ensure!(*key == ci.supply_aggregator_state_key());
        let key = key.clone();
        let delta = *delta;
        let before = parent.get_state_value(&key)?.unwrap();
        effects.try_materialize_aggregator_v1_delta_set(parent)?;
        let op = effects.aggregator_v1_write_set().get(&key).unwrap();
        let after = op.as_state_value().unwrap();
        let mut bytes = Vec::new();
        std::io::stdin().read_to_end(&mut bytes)?;
        let reference: Vec<TransactionOutput> = bcs::from_bytes(&bytes)?;
        ensure!(
            reference.len() == 1
                && reference[0].status()
                    == &aptos_types::transaction::TransactionStatus::Keep(
                        aptos_types::transaction::ExecutionStatus::Success
                    ),
            "expected one successful reference output"
        );
        let ref_op = reference[0]
            .write_set()
            .as_v0()
            .get(&key)
            .ok_or_else(|| anyhow::anyhow!("reference missing supply write"))?;
        ensure!(
            op == ref_op,
            "oracle materialization differs from actual canonical VM output"
        );
        println!(
            "{}",
            serde_json::json!({"before_bcs":hex(&bcs::to_bytes(&before)?),"after_bcs":hex(&bcs::to_bytes(&after)?),"before_u128":bcs::from_bytes::<u128>(before.bytes())?.to_string(),"after_u128":bcs::from_bytes::<u128>(after.bytes())?.to_string(),"before_no_metadata":before.metadata().is_none(),"after_no_metadata":after.metadata().is_none(),"state_key_encoded":hex(key.encoded()),"original_delta":format!("{:?}",delta),"original_delta_inner":format!("{:?}",delta.into_inner()),"write_op_bcs":hex(&bcs::to_bytes(op)?),"write_op_equal_to_canonical":true})
        );
        Ok(())
    })
}
