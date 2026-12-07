// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated local v3 execution diagnostic; not a transition or proof program.
#![no_main]

use aptos_block_executor::{code_cache_global_manager::AptosModuleCacheManager,
    txn_commit_hook::NoOpTransactionCommitHook, txn_provider::default::DefaultTxnProvider};
use aptos_crypto::HashValue;
use aptos_types::{account_address::AccountAddress,
    block_executor::{config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata},
    chain_id::ChainId, on_chain_config::{FeatureFlag, Features, GasScheduleV2, OnChainConfig},
    state_store::{state_key::StateKey, TStateView}, transaction::{signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        ExecutionStatus, PersistedAuxiliaryInfo, SignedTransaction, Transaction, TransactionStatus},
    vm_status::VMStatus};
use aptos_vm::block_executor::AptosVMBlockExecutorWrapper;
use aptos_vm_environment::environment::AptosEnvironment;
use ranvier_aptos_executor::{authenticated_state::{CumulativeOverlay, WitnessState},
    execution_spec::{CompiledExecutionSpecV1, DelayedFieldOptimizationV1},
    proving_work_spec::Calibrated, v3_cost_facts,
    v3_replay_envelope::{DecodedReplay, Limits, ReplayEnvelope},
    wire::general_user_output, ExecutionSettings};
use std::sync::Arc;

sp1_zkvm::entrypoint!(main);

/// Comparison inputs only; these are not authority or public values.
#[derive(serde::Serialize, serde::Deserialize)]
struct DiagnosticExpected {
    outputs_sha3: [u8; 32],
    post_root: [u8; 32],
    da_commitment: [u8; 32],
}

pub fn main() {
    let spec = CompiledExecutionSpecV1::from_embedded(
        include_bytes!("../fixtures/chain184-v6-genesis-spec.bcs"),
        include_bytes!("../fixtures/chain184-v6-genesis-spec-digest.bin"),
    ).expect("invalid compiled diagnostic spec");
    spec.spec().check_v3_execution_mode(ranvier_core::Mode::SequentialOnly).expect("execution mode");
    // Computed from the same compiled spec object; not yet emitted as a PV.
    let spec_commitment = spec.spec().v3_spec_commitment().expect("spec component commitment");
    assert_eq!(&spec_commitment,
        include_bytes!("../fixtures/chain184-v6-genesis-spec-commitment.bin"), "diagnostic spec commitment mismatch");
    // Diagnostic only: read_vec allocates before these limits can be checked.
    let envelope_bytes = sp1_zkvm::io::read_vec();
    let witness_bytes = sp1_zkvm::io::read_vec();
    let expected_bytes = sp1_zkvm::io::read_vec();
    assert!(witness_bytes.len() <= 8 * 1024 * 1024 && expected_bytes.len() == 96,
        "diagnostic input too large");
    let limits = Limits { max_envelope_bytes: 1024 * 1024, max_deposit_items: 0,
        max_forced_items: 0, max_ordinary_items: 2, max_forced_signed_bytes: 0,
        max_ordinary_signed_bytes: 1024 * 1024 };
    let replay = DecodedReplay::decode(&envelope_bytes, &limits).expect("replay envelope");
    let ReplayEnvelope::V1(input) = replay.envelope();
    let expected: DiagnosticExpected = bcs::from_bytes(&expected_bytes).expect("diagnostic expected values");
    assert_eq!(bcs::to_bytes(&expected).expect("expected encoding"), expected_bytes);
    assert_eq!(replay.da_commitment().expect("DA hash"), expected.da_commitment);
    assert_eq!(input.spec_commitment, spec_commitment, "envelope spec commitment mismatch");
    assert_eq!(spec.spec().genesis_state_root, Calibrated::Value(input.parent_root),
        "diagnostic parent is not compiled genesis");
    assert_eq!(spec.spec().genesis_version, Calibrated::Value(input.parent_version),
        "diagnostic parent version is not compiled genesis");
    assert_eq!(input.mode, 0, "diagnostic requires normal mode");
    assert_eq!(input.ordinary.len(), 2);
    let post_version = input.parent_version.checked_add(2).expect("version overflow");
    let state = WitnessState::new(HashValue::new(input.parent_root), input.parent_version, &witness_bytes)
        .expect("sparse witness");
    let feature_key = StateKey::on_chain_config::<Features>().expect("features key");
    let feature_value = state.get_state_value(&feature_key).expect("features read").expect("missing features");
    assert_eq!(spec.spec().features_bcs, Calibrated::Value(feature_value.bytes().to_vec()), "features mismatch");
    let features: Features = bcs::from_bytes(feature_value.bytes()).expect("invalid features");
    assert_eq!(bcs::to_bytes(&features).expect("feature encoding"), feature_value.bytes().to_vec());
    for flag in [FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS, FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE, FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE] {
        assert!(!features.is_enabled(flag), "unsupported concurrent feature");
    }
    assert!(features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE), "implicit accounts disabled");
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>().expect("gas key");
    let gas_value = state.get_state_value(&gas_key).expect("gas read").expect("missing gas schedule");
    let gas: GasScheduleV2 = bcs::from_bytes(gas_value.bytes()).expect("invalid gas schedule");
    assert_eq!(bcs::to_bytes(&gas).expect("gas encoding"), gas_value.bytes().to_vec());
    assert_eq!(spec.spec().gas_schedule_hash,
        Calibrated::Value(*HashValue::sha3_256_of(gas_value.bytes()).as_ref()), "gas hash mismatch");
    {
        // This candidate root is still caller-bound in the diagnostic. The
        // vault must authenticate it before any use as accepted state.
        let environment = AptosEnvironment::new_with_verifier_config(
            &state, spec.spec().v3_verifier_config().expect("spec verifier"));
        spec.spec().check_authenticated_gas_minimum(
            &state, HashValue::new(input.parent_root), input.parent_version, &environment,
        ).expect("gas minimum mismatch");
    }
    let chain_id = ChainId::fetch_config(&state).expect("chain id");
    assert_eq!(spec.spec().chain_id, Calibrated::Value(chain_id.id()), "chain id mismatch");
    // input.chain_id is the L1 EVM U256, not this L2 ChainId. It remains
    // untrusted here and must be checked against the vault deployment on L1.
    let mut transactions = Vec::new();
    for bytes in &input.ordinary {
        let transaction: SignedTransaction = bcs::from_bytes(bytes).expect("signed transaction");
        assert_eq!(&bcs::to_bytes(&transaction).expect("signed encoding"), bytes);
        spec.spec().check_user_gas_price(transaction.gas_unit_price()).expect("gas price");
        transactions.push(SignatureVerifiedTransaction::from(Transaction::UserTransaction(transaction)));
    }
    let info = (0..transactions.len()).map(|i| AuxiliaryInfo::new(
        PersistedAuxiliaryInfo::V1 { transaction_index: u32::try_from(i).expect("index") }, None)).collect();
    let block = DefaultTxnProvider::new(transactions, info);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).use_current_thread()
        .spawn_handler(|_| Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no guest threads")))
        .build().expect("single-thread pool");
    let mut config = BlockExecutorConfig::new_maybe_block_limit(1, Some(ExecutionSettings::default().max_gas_per_block));
    config.local.allow_fallback = false;
    config.local.module_cache_config.prefetch_framework_code = false;
    let minimum_gas_price = match &spec.spec().minimum_user_gas_unit_price {
        Calibrated::Value(value) if *value > 0 => *value,
        _ => panic!("missing spec minimum gas price"),
    };
    let gas_schedule_hash = match &spec.spec().gas_schedule_hash {
        Calibrated::Value(value) => *value,
        _ => panic!("missing spec gas schedule hash"),
    };
    let manager = AptosModuleCacheManager::new_with_spec_verifier(
        spec.spec().v3_verifier_config().expect("spec verifier"), minimum_gas_price, gas_schedule_hash);
    assert_eq!(spec.spec().delayed_field_optimization,
        Calibrated::Value(DelayedFieldOptimizationV1::Disabled), "unsupported delayed policy");
    let outputs = AptosVMBlockExecutorWrapper::execute_block_on_thread_pool::<
        _, NoOpTransactionCommitHook<VMStatus>, _>(Arc::new(pool), &block, &state, &manager,
            config, TransactionSliceMetadata::unknown(), None).expect("sequential execution")
        .into_transaction_outputs_forced();
    assert_eq!(outputs.len(), input.ordinary.len());
    let reserved: Vec<AccountAddress> = spec.spec().reserved_addresses.iter()
        .copied().map(AccountAddress::new).collect();
    let mut before = CumulativeOverlay::new(&state);
    for output in &outputs {
        assert!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success)),
            "fixture transaction did not succeed");
        general_user_output::check_user_output(&before, output, &reserved)
            .expect("user output guard");
        before.apply(output).expect("output overlay");
    }
    let roots = state.roots_after(&outputs).expect("post roots");
    assert_eq!(roots.len(), outputs.len());
    assert_eq!(roots.last().expect("missing post root").as_ref(), &expected.post_root);
    let output_bytes = bcs::to_bytes(&outputs).expect("output encoding");
    assert_eq!(HashValue::sha3_256_of(&output_bytes).as_ref(), &expected.outputs_sha3);
    assert_eq!(post_version, input.parent_version + outputs.len() as u64);
    state.ensure_no_extra().expect("witness closure");
    // This diagnostic handles only zero issuance and zero forced records.
    // Cost inputs come from the same parsed bytes, witness and VM outputs.
    let cost = v3_cost_facts::evaluate_ordinary_kept_batch(
        &spec, &witness_bytes, &input.ordinary, &outputs,
    ).expect("provisional proving cost rejected");
    assert!(spec.spec().validate_for_finalization(spec.digest()).is_err());
    println!("unqualified_v3_cost_diagnostic gas_used_total={} proving_cost_total={}",
        cost.gas_used_total, cost.proving_cost_total);
    // No public values: root, queue, effects and spec are not yet qualified.
}
