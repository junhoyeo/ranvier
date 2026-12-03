//! Native-only oracle for the regular-sequence, single-payer Ed25519 script prologue.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    move_utils::as_move_value::AsMoveValue,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{
        authenticator::TransactionAuthenticator, AuxiliaryInfo, AuxiliaryInfoTrait,
        ReplayProtector, SignedTransaction, TransactionPayload,
    },
};
use aptos_vm::{
    data_cache::AsMoveResolver, move_vm_ext::SessionId, transaction_metadata::TransactionMetadata,
    AptosVM, VMValidator,
};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use move_core_types::{ident_str, value::MoveValue};
use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
use move_vm_types::gas::UnmeteredGasMeter;
use ranvier_aptos_executor::{wire::decode_snapshot, StateSnapshot};
use std::{env, fs};

pub(crate) struct Parent {
    version: u64,
    values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}

fn main() -> Result<()> {
    run(|_, _, _, _, _| Ok(()))
}

pub(crate) fn run(
    after: impl FnOnce(&Parent, &AptosEnvironment, &AptosVM, &SignedTransaction, &[u8]) -> Result<()>,
) -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [snapshot, expected_root, signed] = args.as_slice() else {
        anyhow::bail!("usage: native_prologue PARENT.bcs ROOT_HEX SIGNED.bcs");
    };
    let rows = decode_snapshot(&fs::read(snapshot)?)?;
    ensure!(
        Some(rows.root.as_str()) == expected_root.to_str(),
        "wrong parent"
    );
    let values = rows
        .entries
        .into_iter()
        .map(|(key, value)| Ok((bcs::from_bytes(&key)?, bcs::from_bytes(&value)?)))
        .collect::<Result<StateSnapshot>>()?;
    let parent = Parent {
        version: rows.version,
        values,
    };
    let bytes = fs::read(signed)?;
    let txn: SignedTransaction = bcs::from_bytes(&bytes)?;
    ensure!(
        bcs::to_bytes(&txn)? == bytes,
        "noncanonical signed transaction"
    );
    ensure!(
        matches!(
            txn.authenticator_ref(),
            TransactionAuthenticator::Ed25519 { .. }
        ) && matches!(txn.payload(), TransactionPayload::Script(_))
            && matches!(txn.replay_protector(), ReplayProtector::SequenceNumber(_)),
        "requires a single-payer legacy Ed25519 sequence-number script"
    );
    let env = AptosEnvironment::new(&parent);
    let features = env.features();
    ensure!(
        (features.is_account_abstraction_enabled()
            || features.is_derivable_account_abstraction_enabled())
            && features.is_transaction_payload_v2_enabled(),
        "not unified_prologue_v2"
    );
    let vm = AptosVM::new(&env, &parent);
    let modules = parent.as_aptos_code_storage(&env);
    // This invokes the real signature, gas and prologue checks, but the validator drops its session.
    let validation = vm.validate_transaction(txn.clone(), &parent, &modules);
    ensure!(
        validation.status().is_none(),
        "native validator: {:?}",
        validation.status()
    );
    let checked = txn.check_signature()?;
    let data = TransactionMetadata::new(&checked, &AuxiliaryInfo::new_empty());
    let resolver = parent.as_move_resolver();
    let mut session = vm.new_session(
        &resolver,
        SessionId::prologue_meta(&data),
        Some(data.as_user_transaction_context()),
    );
    // Same argument order and Move representations as the pinned run_script_prologue branch.
    let args = [
        MoveValue::Signer(data.sender()),
        data.authentication_proof()
            .optional_auth_key()
            .as_move_value(),
        data.replay_protector().to_move_value(),
        MoveValue::vector_address(data.secondary_signers()),
        MoveValue::Vector(
            data.secondary_authentication_proofs
                .iter()
                .map(|p| p.optional_auth_key().as_move_value())
                .collect(),
        ),
        MoveValue::U64(data.gas_unit_price().into()),
        MoveValue::U64(data.max_gas_amount().into()),
        MoveValue::U64(data.expiration_timestamp_secs()),
        MoveValue::U8(data.chain_id().id()),
        MoveValue::Bool(false),
    ]
    .iter()
    .map(|v| {
        v.simple_serialize()
            .context("cannot serialize prologue argument")
    })
    .collect::<Result<Vec<_>>>()?;
    let serialized_sender = args[0].clone();
    let ret = session.execute_function_bypass_visibility(
        &"0x1::transaction_validation".parse()?,
        ident_str!("unified_prologue_v2"),
        vec![],
        args,
        &mut UnmeteredGasMeter,
        &mut TraversalContext::new(&TraversalStorage::new()),
        &modules,
    )?;
    let cfg = &env
        .storage_gas_params()
        .as_ref()
        .map_err(|e| anyhow::anyhow!("storage gas parameters: {e}"))?
        .change_set_configs;
    let effects = session.finish(cfg, &modules)?;
    let record = serde_json::json!({
        "parent_root": rows.root, "version": rows.version,
        "signed_sha3": format!("{:x}", HashValue::sha3_256_of(&bytes)),
        "sender": data.sender().to_hex_literal(), "sequence": checked.sequence_number(),
        "gas_feature_version": env.gas_feature_version(),
        "function": "0x1::transaction_validation::unified_prologue_v2",
        "returns": ret.return_values.len(), "mutable_outputs": ret.mutable_reference_outputs.len(),
        "resource_writes": effects.resource_write_set().len(),
        "aggregator_writes": effects.aggregator_v1_write_set().len(),
        "aggregator_deltas": effects.aggregator_v1_delta_set().len(),
        "delayed_changes": effects.delayed_field_change_set().len(), "events": effects.events().len(),
    });
    ensure!(
        ret.return_values.is_empty()
            && ret.mutable_reference_outputs.is_empty()
            && effects == aptos_vm_types::change_set::VMChangeSet::empty(),
        "unexpected prologue effects: {record}"
    );
    println!("{record}");
    after(&parent, &env, &vm, &checked, &serialized_sender)
}
