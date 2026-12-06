// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0

//! Synthetic, attempt-owned outputs for sequential precommit ordering.
//! These are not signed transactions and do not establish profile authorization.
use crate::{
    code_cache_global_manager::AptosModuleCacheManagerGuard,
    combinatorial_tests::{
        mock_executor::{MockEvent, MockTask},
        types::{MockIncarnation, MockTransaction, ValueType},
    },
    errors::{BlockExecutionError, SequentialBlockExecutionError},
    executor::{validate_publish_bijection, validate_publish_destinations, BlockExecutor},
    txn_commit_hook::NoOpTransactionCommitHook,
    txn_provider::default::DefaultTxnProvider,
};
use aptos_types::{
    block_executor::{config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata},
    state_store::{state_key::StateKey, state_value::StateValueMetadata, MockStateView},
    transaction::{AuxiliaryInfo, AuxiliaryInfoTrait},
    write_set::WriteOpKind,
};
use aptos_vm_types::module_write_set::ModuleWrite;
use move_binary_format::file_format::empty_module;
use move_core_types::{account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId};
use move_vm_runtime::{AssumedVerifiedParentModules, VerifierIdentity, WithRuntimeEnvironment};
use std::{collections::BTreeMap, sync::{atomic::Ordering, Arc}};

#[derive(Clone, Copy)]
enum Injection {
    Matched,
    Missing,
    Mismatch,
    Hidden,
}

fn run_synthetic(id: ModuleId, injection: Injection) {
    let mut module = empty_module();
    module.address_identifiers[0] = *id.address();
    module.identifiers[0] = id.name().to_owned();
    let mut bytes = Vec::new();
    module.serialize(&mut bytes).unwrap();
    let hash = move_vm_types::sha3_256(&bytes);
    let value = ValueType::new(Some(bytes.into()), StateValueMetadata::none(), WriteOpKind::Creation);
    let key = StateKey::module_id(&id);
    let mut first: MockIncarnation<StateKey, MockEvent> = MockIncarnation::new(vec![], vec![], vec![], vec![], 0);
    let first_apply_entries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    first.apply_entries = Some(Arc::clone(&first_apply_entries));
    if matches!(injection, Injection::Hidden) {
        // A module-shaped key in the resource category is a synthetic hidden
        // write. The concrete Aptos output matcher must report no candidates.
        first.resource_writes.push((key, value, false));
        first.publish_candidates = None;
    } else {
        first.module_writes = BTreeMap::from([(key, ModuleWrite::new(id.clone(), value))]);
        first.publish_candidates = match injection {
            Injection::Matched => Some(vec![(id.clone(), hash)]),
            Injection::Missing => None,
            Injection::Mismatch => Some(vec![(id.clone(), [0x5a; 32])]),
            Injection::Hidden => unreachable!(),
        };
    }
    let first_tx = MockTransaction::from_behavior(first);
    let mut second: MockIncarnation<StateKey, MockEvent> = MockIncarnation::new(vec![], vec![], vec![], vec![], 0);
    second.publish_candidates = Some(vec![]);
    if matches!(injection, Injection::Matched) && !id.address().is_special()
        && *id.address() != AccountAddress::from_hex_literal("0xa11ce").unwrap()
    {
        second.module_reads.push(id.clone());
    }
    let second_tx = MockTransaction::from_behavior(second);
    let first_calls = match &first_tx {
        MockTransaction::Write { incarnation_counter, .. } => Arc::clone(incarnation_counter),
        _ => unreachable!(),
    };
    let second_calls = match &second_tx {
        MockTransaction::Write { incarnation_counter, .. } => Arc::clone(incarnation_counter),
        _ => unreachable!(),
    };
    let provider = DefaultTxnProvider::new(
        vec![first_tx, second_tx],
        vec![AuxiliaryInfo::auxiliary_info_at_txn_index(0), AuxiliaryInfo::auxiliary_info_at_txn_index(1)],
    );
    let pool = Arc::new(rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap());
    let executor = BlockExecutor::<
        MockTransaction<StateKey, MockEvent>, MockTask<StateKey, MockEvent>, MockStateView<StateKey>,
        NoOpTransactionCommitHook<usize>, DefaultTxnProvider<MockTransaction<StateKey, MockEvent>, AuxiliaryInfo>, AuxiliaryInfo,
    >::new(BlockExecutorConfig::new_no_block_limit(1), pool, None);
    let mut guard = AptosModuleCacheManagerGuard::none();
    let runtime = guard.environment().runtime_environment();
    let config = runtime.vm_config();
    let identity = VerifierIdentity::new(config.verifier_config.clone(), config.deserializer_config.clone());
    assert!(runtime.install_assumed_verified_parent(AssumedVerifiedParentModules::new(identity, [])));
    let state = MockStateView::<StateKey>::empty();
    let result = executor.execute_transactions_sequential(
        &provider, &state, &TransactionSliceMetadata::unknown(), &mut guard, false,
    );
    assert_eq!(first_calls.load(Ordering::SeqCst), 1, "first attempt was not executed");
    let reserved = id.address().is_special() || *id.address() == AccountAddress::from_hex_literal("0xa11ce").unwrap();
    if reserved || !matches!(injection, Injection::Matched) {
        let expected = if reserved && matches!(injection, Injection::Matched) {
            validate_publish_destinations(&[(id.clone(), hash)]).unwrap_err()
        } else if matches!(injection, Injection::Mismatch) {
            validate_publish_bijection(Some(&[(id.clone(), [0x5a; 32])]), [(id.clone(), Some(hash))]).unwrap_err()
        } else {
            validate_publish_bijection(None, std::iter::empty()).unwrap_err()
        };
        match &result {
            Err(SequentialBlockExecutionError::ErrorToReturn(BlockExecutionError::FatalBlockExecutorError(err))) => assert_eq!(err, &expected),
            _ => panic!("precommit did not return the expected gate error"),
        }
        assert_eq!(first_apply_entries.load(Ordering::SeqCst), 0, "rejected output reached local apply");
        assert_eq!(second_calls.load(Ordering::SeqCst), 0, "later attempt was executed");
        assert_eq!(guard.module_cache().num_modules(), 0, "rejected module reached global cache");
    } else {
        let block = result.expect("nonreserved matched candidate should commit");
        assert_eq!(first_apply_entries.load(Ordering::SeqCst), 1, "positive output did not reach local apply");
        let (outputs, _) = block.into_inner();
        assert_eq!(second_calls.load(Ordering::SeqCst), 1);
        assert_eq!(outputs[1].module_read_results.len(), 1);
        assert!(outputs[1].module_read_results[0].is_some(), "later attempt did not see committed module metadata");
    }
}

#[test]
fn every_reserved_destination_is_rejected_before_later_execution() {
    for value in 0u8..=15 {
        let mut address = [0u8; AccountAddress::LENGTH];
        address[AccountAddress::LENGTH - 1] = value;
        run_synthetic(ModuleId::new(AccountAddress::new(address), Identifier::new("m").unwrap()), Injection::Matched);
    }
    run_synthetic("0xa11ce::m".parse().unwrap(), Injection::Matched);
}

#[test]
fn missing_mismatched_and_hidden_signals_stop_before_later_execution() {
    let id: ModuleId = "0x10::m".parse().unwrap();
    for injection in [Injection::Missing, Injection::Mismatch, Injection::Hidden] {
        run_synthetic(id.clone(), injection);
    }
}

#[test]
fn matched_nonreserved_module_metadata_is_visible_to_later_attempt() {
    run_synthetic("0x10::m".parse().unwrap(), Injection::Matched);
}
