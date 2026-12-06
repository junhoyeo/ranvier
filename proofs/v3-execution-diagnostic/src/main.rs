// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated local v3 execution diagnostic; not a transition or proof program.
#![no_main]

use aptos_block_executor::{code_cache_global_manager::AptosModuleCacheManager,
    txn_commit_hook::NoOpTransactionCommitHook, txn_provider::default::DefaultTxnProvider};
use aptos_crypto::HashValue;
use aptos_types::{block_executor::{config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata},
    transaction::{signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo,
        ExecutionStatus, PersistedAuxiliaryInfo, SignedTransaction, Transaction, TransactionStatus},
    vm_status::VMStatus};
use aptos_vm::block_executor::AptosVMBlockExecutorWrapper;
use ranvier_aptos_executor::{authenticated_state::WitnessState, execution_spec::CompiledExecutionSpecV1,
    v3_cost_facts, ExecutionSettings};
use std::sync::Arc;

sp1_zkvm::entrypoint!(main);

/// Local input shape, not the v3 DA envelope. The root is caller-supplied and
/// only authenticates openings relative to that root, not genesis or L1 state.
#[derive(serde::Serialize, serde::Deserialize)]
struct DiagnosticInput {
    parent_root: [u8; 32],
    parent_version: u64,
    signed_transactions: Vec<Vec<u8>>,
}

pub fn main() {
    let spec = CompiledExecutionSpecV1::from_embedded(
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/spec.bcs"),
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/spec-digest.bin"),
    ).expect("invalid compiled diagnostic spec");
    spec.spec().check_v3_execution_mode(ranvier_core::Mode::SequentialOnly).expect("execution mode");
    let input_bytes = sp1_zkvm::io::read_vec();
    let witness_bytes = sp1_zkvm::io::read_vec();
    assert!(input_bytes.len() <= 1024 * 1024 && witness_bytes.len() <= 8 * 1024 * 1024,
        "diagnostic input too large");
    let input: DiagnosticInput = bcs::from_bytes(&input_bytes).expect("diagnostic input");
    assert_eq!(bcs::to_bytes(&input).expect("input encoding"), input_bytes);
    assert!(input.parent_version < u64::MAX && input.signed_transactions.len() == 2);
    let state = WitnessState::new(HashValue::new(input.parent_root), input.parent_version, &witness_bytes)
        .expect("sparse witness");
    let mut transactions = Vec::new();
    for bytes in &input.signed_transactions {
        let transaction: SignedTransaction = bcs::from_bytes(bytes).expect("signed transaction");
        assert_eq!(&bcs::to_bytes(&transaction).expect("signed encoding"), bytes);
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
    let manager = AptosModuleCacheManager::new_with_spec_verifier(
        spec.spec().v3_verifier_config().expect("spec verifier"));
    let outputs = AptosVMBlockExecutorWrapper::execute_block_on_thread_pool::<
        _, NoOpTransactionCommitHook<VMStatus>, _>(Arc::new(pool), &block, &state, &manager,
            config, TransactionSliceMetadata::unknown(), None).expect("sequential execution")
        .into_transaction_outputs_forced();
    assert_eq!(outputs.len(), input.signed_transactions.len());
    for (bytes, output) in input.signed_transactions.iter().zip(&outputs) {
        assert!(matches!(output.status(), TransactionStatus::Keep(ExecutionStatus::Success)),
            "fixture transaction did not succeed");
        v3_cost_facts::kept_item(bytes, output, false).expect("cost facts");
    }
    let roots = state.roots_after(&outputs).expect("post roots");
    assert_eq!(roots.len(), outputs.len());
    state.ensure_no_extra().expect("witness closure");
    assert!(spec.spec().validate_for_finalization(spec.digest()).is_err());
    // No public values: root, queue, effects and spec are not yet qualified.
}
