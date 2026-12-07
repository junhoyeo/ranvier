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
        ExecutionStatus, PersistedAuxiliaryInfo, SignedTransaction, Transaction, TransactionOutput, TransactionStatus},
    vm_status::VMStatus};
use move_core_types::language_storage::TypeTag;
use aptos_vm::block_executor::AptosVMBlockExecutorWrapper;
use aptos_vm_environment::environment::AptosEnvironment;
use ranvier_aptos_executor::{authenticated_state::{CumulativeOverlay, WitnessState},
    execution_spec::{CompiledExecutionSpecV1, DelayedFieldOptimizationV1},
    proving_work_spec::Calibrated, tao_system_dispatch::{self, Deposit as SystemDeposit},
    v3_cost_facts,
    v3_replay_envelope::{DecodedReplay, Limits, ReplayEnvelope},
    wire::{deposit_transition::move_prefix, general_user_output, v3_boundary_state},
    withdrawal_events, ExecutionSettings};
use ranvier_core::tao_deposits::{DepositPrefix, TaoDeposit};
use ranvier_core::tao_statement::{TaoBoundary, EMPTY_OUTBOX_ROOT};
use ranvier_core::v3_transition::Transition;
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
    // Caps come from the pinned compiled spec, not from this caller.
    let Calibrated::Value(max_deposits) = &spec.spec().proving_work.max_deposits else {
        panic!("uncalibrated issuance cap");
    };
    let limits = Limits { max_envelope_bytes: 1024 * 1024,
        max_deposit_items: usize::try_from(*max_deposits).expect("issuance cap width"),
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
    assert!(input.forced.is_empty(), "diagnostic forbids forced records");
    assert_eq!(input.ordinary.len(), 2, "diagnostic batch is publish+call");
    let batch_items = u64::try_from(input.issuance.len()).expect("issuance count")
        .checked_add(2).expect("batch width");
    let post_version = input.parent_version.checked_add(batch_items).expect("version overflow");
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
        // The root was checked against this build's synthetic genesis pin;
        // that local pin is not production or L1 authority.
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
    // The per-output guards below need the reserved set before any execution.
    let reserved: Vec<AccountAddress> = spec.spec().reserved_addresses.iter()
        .copied().map(AccountAddress::new).collect();
    // Ordered system-deposit issuance dispatch before the user block. Each
    // record folds the native deposit prefix and must advance the Move-owned
    // cursor to exactly the same value before the next record. Any abort in
    // the Move cursor rolls the record back and fails this diagnostic.
    let mut prefix = DepositPrefix::default();
    let mut outputs: Vec<TransactionOutput> = Vec::new();
    let mut before = CumulativeOverlay::new(&state);
    for record in &input.issuance {
        let index = prefix.count;
        prefix = prefix.append(&input.instance, &TaoDeposit {
            move_receiver: record.receiver,
            native_refund_account: record.refund,
            amount_rao: record.amount_rao,
        }).expect("issuance record rejected by prefix fold");
        let output = tao_system_dispatch::dispatch(&before, &SystemDeposit {
            instance: input.instance,
            receiver: AccountAddress::new(record.receiver),
            refund: AccountAddress::new(record.refund),
            index,
            rao: record.amount_rao,
        }).expect("system deposit dispatch");
        assert!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success)),
            "system dispatch was not kept");
        assert_eq!(output.gas_used(), 0, "system dispatch must be zero gas");
        general_user_output::check_user_output(&before, &output, &reserved)
            .expect("system output guard");
        before.apply(&output).expect("system output overlay");
        assert_eq!(move_prefix(&before, &input.instance).expect("deposit cursor"), prefix,
            "Move deposit prefix mismatch");
        outputs.push(output);
    }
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
    // The user block executes over the post-issuance overlay; the overlay is
    // an observation view, so roots still advance from the witness base state.
    let user_outputs = AptosVMBlockExecutorWrapper::execute_block_on_thread_pool::<
        _, NoOpTransactionCommitHook<VMStatus>, _>(Arc::new(pool), &block, &before, &manager,
            config, TransactionSliceMetadata::unknown(), None).expect("sequential execution")
        .into_transaction_outputs_forced();
    assert_eq!(user_outputs.len(), input.ordinary.len());
    for output in &user_outputs {
        assert!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success)),
            "fixture transaction did not succeed");
        general_user_output::check_user_output(&before, output, &reserved)
            .expect("user output guard");
        before.apply(output).expect("output overlay");
    }
    outputs.extend(user_outputs);
    let roots = state.roots_after(&outputs).expect("post roots");
    assert_eq!(roots.len(), outputs.len());
    assert_eq!(roots.last().expect("missing post root").as_ref(), &expected.post_root);
    let output_bytes = bcs::to_bytes(&outputs).expect("output encoding");
    assert_eq!(HashValue::sha3_256_of(&output_bytes).as_ref(), &expected.outputs_sha3);
    assert_eq!(post_version, input.parent_version + outputs.len() as u64);
    state.ensure_no_extra().expect("witness closure");
    // Cost inputs come from the same parsed bytes, witness and VM outputs.
    let cost = v3_cost_facts::evaluate_replay_without_forced(
        &spec, &replay, &witness_bytes, &outputs,
    ).expect("provisional proving cost rejected");
    assert!(spec.spec().validate_for_finalization(spec.digest()).is_err());
    // Provisional #270 public values, all fields from this execution.
    // Old boundary = compiled genesis: the executed prestate must exhibit the
    // genesis values this batch can read (supply and deposit cursor).
    let pre_supply = v3_boundary_state::supply(&state).expect("strict genesis supply read");
    assert_eq!(pre_supply, 0, "old boundary supply is not genesis");
    assert_eq!(move_prefix(&state, &input.instance).expect("genesis deposit cursor"),
        DepositPrefix::default(), "old deposit prefix is not genesis");
    let obligations = withdrawal_events::withdrawal_leaves(
        input.instance, input.epoch, input.height, &outputs,
    ).expect("withdrawal projection");
    assert!(obligations.is_empty(), "diagnostic batch issued withdrawals");
    // No-touch scan: refund, escrow and aggregator effects would have to carry
    // events (counter writes at this genesis), and delayed-field effects are
    // excluded by the asserted disabled feature set and Disabled optimization.
    for output in &outputs {
        for event in output.events() {
            if let TypeTag::Struct(tag) = event.type_tag() {
                assert!(!(tag.address == AccountAddress::ONE
                        && tag.module.as_str() == "tao_deposit"
                        && tag.name.as_str().contains("Refund")),
                    "deposit refund intent in diagnostic batch");
                assert!(!tag.module.as_str().contains("escrow"),
                    "escrow effect in diagnostic batch");
                assert!(!matches!(tag.module.as_str(),
                    "aggregator_v2" | "aggregation_mirror" | "aggregator"),
                    "aggregator effect in diagnostic batch");
            }
        }
    }
    // Fee-account inflow: strict pre/post delta of the on-chain accumulator.
    // The 16-byte layout (burn cap u64, Coin inner u64) fails closed on any
    // other shape; the statement-to-inflow mapping is review-gated.
    let fee_pre = fee_account_balance(&state).expect("genesis fee account read");
    let fee_post = fee_account_balance(&before).expect("post fee account read");
    let fee_delta = fee_post.checked_sub(fee_pre).expect("fee account balance dropped");
    let post_supply = v3_boundary_state::supply(&before).expect("strict post supply read");
    let (forced_to, forced_acc_to) = replay.forced_checkpoint().expect("forced checkpoint");
    let post_root: [u8; 32] = roots.last().expect("missing post root")
        .as_ref().try_into().expect("post root width");
    let outputs_sha3: [u8; 32] = (*HashValue::sha3_256_of(&output_bytes).as_ref()).try_into()
        .expect("outputs digest width");
    let public_values = Transition {
        chain_id: input.chain_id,
        vault: input.vault,
        queue: input.queue,
        instance: input.instance,
        execution_spec_digest: spec_commitment,
        predecessor: input.predecessor,
        height: input.height,
        epoch: input.epoch,
        mode: input.mode,
        pre_root: input.parent_root,
        pre_version: input.parent_version,
        post_root,
        post_version,
        input_count: u64::try_from(input.issuance.len() + input.forced.len() + input.ordinary.len())
            .expect("input count"),
        kept_count: u64::try_from(outputs.len()).expect("kept count"),
        outputs_sha3_256: outputs_sha3,
        da_commitment: replay.da_commitment().expect("DA hash"),
        forced_from: input.forced_from,
        forced_to,
        anchor_block: input.anchor_block,
        forced_acc_to,
        old_boundary: TaoBoundary::default(),
        new_boundary: TaoBoundary {
            deposits_count: prefix.count,
            deposits_digest: prefix.digest,
            deposits_cumulative: prefix.cumulative_rao,
            supply: post_supply,
            issued_withdrawals: 0,
            issued_deposit_refunds: 0,
            fee_account_transferred: fee_delta,
            escrow_deposited: 0,
            escrow_refunded: 0,
        },
        outbox_count: 0,
        outbox_root: EMPTY_OUTBOX_ROOT,
        alpha_effects: ranvier_core::v3_transition::ALPHA_EMPTY,
        gas_used_total: cost.gas_used_total,
        proving_cost_total: cost.proving_cost_total,
    };
    let encoded = public_values.bytes();
    assert_eq!(encoded.len(), ranvier_core::v3_transition::ENCODED_LEN, "PV encoding width");
    sp1_zkvm::io::commit_slice(&encoded);
    println!("unqualified_v3_cost_diagnostic gas_used_total={} proving_cost_total={} \
        deposits={} supply_after={post_supply} fee_in={fee_delta} pv_sha256={}",
        cost.gas_used_total, cost.proving_cost_total, prefix.count,
        ranvier_core::sha256::hex(&public_values.digest()));
}

/// Strict pre/post read of the 0x1 fee-account accumulator. Fails closed on
/// any unexpected resource layout; no default or zero fallback is applied.
fn fee_account_balance(state: &impl TStateView<Key = StateKey>) -> Option<u128> {
    let key = StateKey::resource(&AccountAddress::ONE,
        &"0x1::transaction_fee::TransactionFee".parse().ok()?)?;
    let value = state.get_state_value(&key).ok()??;
    let bytes = value.bytes();
    if bytes.len() != 16 {
        return None;
    }
    let burn = u64::from_le_bytes(bytes[..8].try_into().ok()?);
    let balance = u64::from_le_bytes(bytes[8..].try_into().ok()?);
    if burn > 100 {
        return None;
    }
    Some(u128::from(balance))
}
