//! Scheduler-invariant and golden-equivalence tests for hinted parallel replay.
//!
//! These tests are pure local constructions: a schedule the validator can prove
//! correct must be accepted, and any schedule that is not the conflict free
//! schedule derived from the validator's own observed traces must fail closed
//! with serial semantics as the comparison baseline.

use ranvier_core::executor::Mode;
use ranvier_core::json::Json;
use ranvier_core::models::{
    BlockContext, GasParameters, InputManifest, PolicyModuleDescriptor, ResultReceipt, Transaction,
    TransactionResult, VmDescriptor,
};
use ranvier_core::state::{self, apply_writes};
use ranvier_node::execution::{reference_backend, SharedBackend};
use ranvier_node::hint::ExecutionHint;
use ranvier_node::keys::{attestation_message, Hotkey, Scheme};
use ranvier_node::miner::SignedReceipt;
use ranvier_node::validator::{ReplayMode, Validator, DEFAULT_DEADLINE_MS, DEFAULT_TAU_MS};
use std::collections::BTreeMap;

fn state_with(accounts: &[(&str, i64)]) -> Json {
    let mut accounts_map = BTreeMap::new();
    let mut sequences = BTreeMap::new();
    for (name, balance) in accounts {
        let mut entry = BTreeMap::new();
        entry.insert("balance".to_string(), Json::Int(*balance));
        accounts_map.insert(name.to_string(), Json::Object(entry));
        sequences.insert(name.to_string(), Json::Int(0));
    }
    let mut root = BTreeMap::new();
    root.insert("accounts".to_string(), Json::Object(accounts_map));
    root.insert("capabilities".to_string(), Json::Object(BTreeMap::new()));
    root.insert("objects".to_string(), Json::Object(BTreeMap::new()));
    root.insert("sequences".to_string(), Json::Object(sequences));
    Json::Object(root)
}

fn transfer(from: &str, sequence: i64, to: &str, amount: i64) -> Transaction {
    let mut payload = BTreeMap::new();
    payload.insert("kind".to_string(), Json::Str("transfer".to_string()));
    payload.insert("to".to_string(), Json::Str(to.to_string()));
    payload.insert("amount".to_string(), Json::Int(amount));
    Transaction {
        index: 0,
        sender: from.to_string(),
        sequence_number: sequence,
        payload: Json::Object(payload),
    }
}

fn manifest_for(state: &Json, transactions: Vec<Transaction>) -> InputManifest {
    let transactions = transactions
        .into_iter()
        .enumerate()
        .map(|(index, mut transaction)| {
            transaction.index = index as i64;
            transaction
        })
        .collect();
    InputManifest {
        version: 1,
        network_domain: "ranvier-testnet".to_string(),
        epoch: 0,
        round: 0,
        parent_state_root: state::state_root(state),
        gas_parameters: GasParameters {
            max_gas_per_tx: 200_000,
            gas_unit_price: 100,
        },
        vm: VmDescriptor {
            name: "ranvier-reference".to_string(),
            version: "0.1.0".to_string(),
        },
        policy_module: PolicyModuleDescriptor {
            address: "0xranvier".to_string(),
            module: "payment_vault".to_string(),
            version: 1,
        },
        block_context: BlockContext {
            height: 1,
            hash: "ab".repeat(32),
            timestamp_secs: 1_000,
        },
        transactions,
    }
}

/// Execute the transactions wave by wave, the way a replay under `waves` would,
/// and assemble the receipt a miner running that schedule would attest.
fn receipt_for_schedule(
    backend: &SharedBackend,
    manifest: &InputManifest,
    state: &Json,
    waves: &[Vec<usize>],
) -> (
    ResultReceipt,
    Vec<Vec<ranvier_core::executor::TransactionTrace>>,
) {
    let mut working = state.clone();
    let mut slots: Vec<Option<TransactionResult>> = vec![None; manifest.transactions.len()];
    let mut wave_traces = Vec::new();
    for wave in waves {
        let mut writes = Vec::new();
        let mut traces = Vec::new();
        for index in wave {
            let transaction = &manifest.transactions[*index];
            let (result, trace) = backend
                .execute_single(manifest, transaction, &working)
                .unwrap();
            if result.status == "success" {
                writes.extend(result.writes.iter().cloned());
            }
            traces.push(trace);
            slots[*index] = Some(result);
        }
        working = apply_writes(&working, &writes).unwrap();
        wave_traces.push(traces);
    }
    let transactions: Vec<TransactionResult> = slots
        .into_iter()
        .enumerate()
        .map(|(index, slot)| slot.unwrap_or_else(|| panic!("slot {index} was never executed")))
        .collect();
    let total_gas_used = transactions.iter().map(|result| result.gas_used).sum();
    let receipt = ResultReceipt {
        manifest_digest: manifest.digest(),
        parent_state_root: state::state_root(state),
        final_state_root: state::state_root(&working),
        worker_name: manifest.vm.name.clone(),
        worker_version: manifest.vm.version.clone(),
        transactions,
        total_gas_used,
    };
    receipt.validate().unwrap();
    (receipt, wave_traces)
}

fn sign_receipt(
    receipt: ResultReceipt,
    waves: Vec<Vec<i64>>,
    claimed_reads: Vec<Vec<String>>,
    claimed_writes: Vec<Vec<String>>,
) -> SignedReceipt {
    let hotkey = Hotkey::from_seed(Scheme::Ed25519, [42u8; 32]).unwrap();
    let output_digest = receipt.digest();
    let signature =
        hotkey.sign_hex(&attestation_message(&receipt.manifest_digest, &output_digest).unwrap());
    let mut signed = SignedReceipt::new(
        receipt,
        &hotkey,
        "ed25519".to_string(),
        signature,
        12,
        "ranvier-reference/0.1.0".to_string(),
        "parallel_only".to_string(),
        12_000,
    )
    .unwrap();
    signed.hint = Some(ExecutionHint {
        version: ranvier_node::hint::HINT_VERSION,
        manifest_digest: signed.input_digest.clone(),
        output_digest: output_digest.clone(),
        waves,
        reads: claimed_reads,
        writes: claimed_writes,
    });
    signed
}

fn validator() -> Validator {
    Validator::new(
        None,
        reference_backend(),
        DEFAULT_TAU_MS,
        DEFAULT_DEADLINE_MS,
        "validator:test",
    )
}

fn independent_wave(accounts: usize, width: usize) -> (Json, InputManifest) {
    let names: Vec<_> = (0..accounts).map(|i| format!("account{i}")).collect();
    let entries: Vec<_> = names.iter().map(|name| (name.as_str(), 10)).collect();
    let state = state_with(&entries);
    let txs = names[..2 * width]
        .chunks_exact(2)
        .map(|pair| transfer(&pair[0], 0, &pair[1], 1))
        .collect();
    let manifest = manifest_for(&state, txs);
    (state, manifest)
}

#[test]
fn prepared_wave_preserves_serial_results_and_traces() {
    let (state, mut manifest) = independent_wave(64, 32);
    manifest.transactions[0].sequence_number = 1; // discard
    manifest.transactions[1]
        .payload
        .as_object_mut()
        .unwrap()
        .insert("amount".into(), Json::Int(11)); // abort
    let backend = reference_backend();
    let serial = backend
        .execute_traced(&manifest, &state, Mode::SequentialOnly)
        .unwrap();
    let run = backend.prepare_wave(&manifest, &state).unwrap();
    for (i, tx) in manifest.transactions.iter().enumerate() {
        let (result, trace) = run(tx).unwrap();
        assert_eq!(result, serial.outcome.receipt.transactions[i]);
        assert_eq!(trace, serial.traces[i]);
    }
    let hint = ExecutionHint::from_trace(&serial);
    assert_eq!(hint.waves.len(), 1);
    let signed = sign_receipt(
        serial.outcome.receipt.clone(),
        hint.waves,
        hint.reads,
        hint.writes,
    );
    for workers in [1, 4] {
        let check = validator()
            .verify_with(
                &signed,
                &manifest,
                Some(&state),
                ReplayMode::Parallel { workers },
            )
            .unwrap();
        assert!(
            check.accepted && check.replay.hint_verified,
            "{:?}",
            check.mismatches
        );
        assert_eq!(
            check.expected_digest.as_deref(),
            Some(serial.outcome.receipt.digest()).as_deref()
        );
    }
}

/// Bounded diagnostic: release mode, single thread, unsigned reference transactions.
/// Includes the once-per-wave scan, but excludes state construction and receipt hashing.
#[test]
#[ignore = "manual release measurement; no timing threshold"]
fn measure_wave_entry_validation() {
    let (state, manifest) = independent_wave(4096, 128);
    let backend = reference_backend();
    let mut samples = [Vec::new(), Vec::new()];
    for round in 0..8 {
        for prepared in [round % 2 == 0, round % 2 != 0] {
            let start = std::time::Instant::now();
            if prepared {
                let run = backend.prepare_wave(&manifest, &state).unwrap();
                for tx in &manifest.transactions {
                    std::hint::black_box(run(tx).unwrap());
                }
            } else {
                for tx in &manifest.transactions {
                    std::hint::black_box(backend.execute_single(&manifest, tx, &state).unwrap());
                }
            }
            let micros = start.elapsed().as_micros();
            if round > 0 {
                samples[usize::from(prepared)].push(micros);
            }
        }
    }
    for (path, mut times) in ["standalone per transaction", "once per wave"]
        .into_iter()
        .zip(samples)
    {
        times.sort_unstable();
        eprintln!(
            "{path}: 4096 accounts, 128 transactions; median {} us; samples {times:?}",
            times[3]
        );
    }
}

/// A dependent transaction scheduled behind its dependency: honest canonical
/// schedule, golden equivalence between parallel and serial replay.
#[test]
fn an_honest_schedule_is_accepted_and_matches_serial() {
    let backend = reference_backend();
    let state = state_with(&[("alice", 1_000), ("bob", 0), ("carol", 500)]);
    let manifest = manifest_for(
        &state,
        vec![
            transfer("alice", 0, "bob", 100),
            transfer("bob", 0, "carol", 50),
        ],
    );
    let traced = backend
        .execute_traced(&manifest, &state, Mode::SequentialOnly)
        .unwrap();
    let serial = traced.outcome.clone();
    let hint = ExecutionHint::from_trace(&traced);
    let signed = sign_receipt(
        serial.receipt.clone(),
        hint.waves.clone(),
        hint.reads.clone(),
        hint.writes.clone(),
    );
    let outcome = validator()
        .verify_with(
            &signed,
            &manifest,
            Some(&state),
            ReplayMode::Parallel { workers: 4 },
        )
        .unwrap();
    assert!(outcome.accepted, "mismatches: {:?}", outcome.mismatches);
    assert!(outcome.replay.hint_verified);
    assert_eq!(outcome.expected_digest, Some(serial.receipt.digest()));
}

/// The schedule reorders a dependent transaction ahead of its dependency while
/// the receipt is rebuilt under the same reordered execution. Every per wave
/// check passes, so only the order invariant against the authoritative observed
/// traces can reject it, and the comparison baseline becomes the serial receipt.
#[test]
fn a_reordered_schedule_fails_closed_against_observed_traces() {
    let backend = reference_backend();
    let state = state_with(&[("alice", 1_000), ("bob", 0), ("carol", 500)]);
    let manifest = manifest_for(
        &state,
        vec![
            transfer("alice", 0, "bob", 100),
            transfer("bob", 0, "carol", 50),
        ],
    );
    // Hostile schedule: transaction 1 runs before transaction 0. Its payment
    // reads the pre transfer balance and aborts insufficient funds.
    let waves = [vec![1usize], vec![0usize]];
    let (receipt, wave_traces) = receipt_for_schedule(&backend, &manifest, &state, &waves);
    let reads: Vec<Vec<String>> = vec![
        wave_traces[1][0].reads.clone(),
        wave_traces[0][0].reads.clone(),
    ];
    let writes: Vec<Vec<String>> = vec![
        wave_traces[1][0].writes.clone(),
        wave_traces[0][0].writes.clone(),
    ];
    let claimed_waves = vec![vec![1i64], vec![0i64]];
    let signed = sign_receipt(receipt, claimed_waves, reads, writes);

    let serial = backend
        .execute(&manifest, &state, Mode::SequentialOnly)
        .unwrap();
    let outcome = validator()
        .verify_with(
            &signed,
            &manifest,
            Some(&state),
            ReplayMode::Parallel { workers: 4 },
        )
        .unwrap();
    assert!(!outcome.accepted, "mis-ordered schedule must fail closed");
    assert!(!outcome.replay.hint_verified);
    assert!(
        outcome
            .mismatches
            .iter()
            .any(|item| item.contains("conflict free schedule")),
        "mismatches: {:?}",
        outcome.mismatches
    );
    assert_eq!(
        outcome.expected_digest.as_deref(),
        Some(serial.receipt.digest()).as_deref()
    );
}

/// A sequence dependent transaction scheduled ahead of its dependency. Running
/// transaction 1 first makes it a sequence mismatch discard (it observes
/// `sequences/alice` before transaction 0 increments it), and the receipt a
/// miner rebuilds under that schedule carries the discard. Every per wave check
/// passes: each wave holds one transaction. Only the order invariant against
/// the authoritative observed traces distinguishes the schedule from the
/// canonical one, which is what the fix adds. The aborted and discarded
/// transactions keep their reads in the trace, so the dependency is visible.
#[test]
fn a_sequence_dependent_transaction_cannot_be_scheduled_ahead_of_its_dependency() {
    let backend = reference_backend();
    let state = state_with(&[("alice", 1_000), ("bob", 0), ("carol", 500)]);
    let manifest = manifest_for(
        &state,
        vec![
            transfer("alice", 0, "bob", 100),
            transfer("alice", 1, "carol", 50),
        ],
    );

    // The honest sequential schedule keeps the dependency order.
    let traced = backend
        .execute_traced(&manifest, &state, Mode::SequentialOnly)
        .unwrap();
    assert_eq!(
        ranvier_node::hint::build_waves(&traced.traces),
        vec![vec![0], vec![1]]
    );

    // Hostile: transaction 1 first, receipt rebuilt under that order.
    let waves = [vec![1usize], vec![0usize]];
    let (receipt, wave_traces) = receipt_for_schedule(&backend, &manifest, &state, &waves);
    assert_eq!(
        receipt.transactions[1].status, "discard",
        "precondition: the reordered discard"
    );
    let reads = vec![
        wave_traces[0][0].reads.clone(),
        wave_traces[1][0].reads.clone(),
    ];
    let writes = vec![
        wave_traces[0][0].writes.clone(),
        wave_traces[1][0].writes.clone(),
    ];
    let claimed_waves = vec![vec![1i64], vec![0i64]];
    let signed = sign_receipt(receipt, claimed_waves, reads, writes);

    let serial = backend
        .execute(&manifest, &state, Mode::SequentialOnly)
        .unwrap();
    assert_eq!(
        serial.receipt.transactions[1].status, "success",
        "precondition: serial succeeds"
    );
    let outcome = validator()
        .verify_with(
            &signed,
            &manifest,
            Some(&state),
            ReplayMode::Parallel { workers: 4 },
        )
        .unwrap();
    assert!(!outcome.accepted, "mis-ordered schedule must fail closed");
    assert!(!outcome.replay.hint_verified);
    assert!(
        outcome
            .mismatches
            .iter()
            .any(|item| item.contains("conflict free schedule")),
        "mismatches: {:?}",
        outcome.mismatches
    );
    assert_eq!(
        outcome.expected_digest.as_deref(),
        Some(serial.receipt.digest()).as_deref()
    );

    // Golden equivalence: the honest schedule is accepted and reproduces the
    // serial commitment exactly.
    let honest = ExecutionHint::from_trace(&traced);
    let honest_signed = sign_receipt(
        serial.receipt.clone(),
        honest.waves.clone(),
        honest.reads.clone(),
        honest.writes.clone(),
    );
    let outcome = validator()
        .verify_with(
            &honest_signed,
            &manifest,
            Some(&state),
            ReplayMode::Parallel { workers: 4 },
        )
        .unwrap();
    assert!(outcome.accepted, "mismatches: {:?}", outcome.mismatches);
    assert!(outcome.replay.hint_verified);
}
