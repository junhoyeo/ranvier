//! Matched local diagnostics, not a proof or production admission.
#![no_main]
sp1_zkvm::entrypoint!(main);
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::{Features, GasSchedule, GasScheduleV2},
    state_store::state_key::{inner::StateKeyInner, StateKey},
    transaction::SignedTransaction,
};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;

pub fn main() {
    let root = sp1_zkvm::io::read_vec();
    let witness = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    assert_eq!(root.len(), 33, "root plus selector");
    let assume_verified = match root[32] {
        0 => false,
        1 => true,
        _ => panic!("invalid selector"),
    };
    let root = HashValue::from_slice(&root[..32]).expect("32-byte parent root");
    let rows: Vec<WitnessRow> = bcs::from_bytes(&witness).expect("witness rows");
    let state = WitnessState::new(root, 0, &witness).expect("authenticated witness");
    let tx: SignedTransaction = bcs::from_bytes(&signed).expect("signed transaction");
    // Same identity derivation in both runs; it is NOT a parent-validity proof.
    let identity = state
        .diagnostic_verifier_identity()
        .expect("verifier identity");
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })
    .expect("executor");
    let _ = move_vm_runtime::take_verified_module_cache_misses();
    let outputs = if assume_verified {
        vm.execute_assuming_verified_parent(
            &state,
            vec![tx.clone()],
            Mode::SequentialOnly,
            identity,
        )
    } else {
        vm.execute(&state, vec![tx.clone()], Mode::SequentialOnly)
    }
    .expect("VM execution");
    let misses = move_vm_runtime::take_verified_module_cache_misses();
    // The runtime records at most 4096 entries. Strictly below the limit
    // establishes that this invocation list was not truncated.
    assert!(misses.len() < 4096, "verifier miss list saturated");
    let parent = state.authenticated_module_rows();
    let parent_misses = misses
        .iter()
        .filter(|hash| parent.iter().any(|(_, h)| h == *hash))
        .count();
    if assume_verified {
        assert_eq!(
            parent_misses, 0,
            "authenticated parent module passed to verifier"
        );
    } else {
        assert!(!misses.is_empty(), "cold verifier was not invoked");
        assert!(
            parent_misses > 0,
            "no authenticated parent module passed to verifier"
        );
    }
    assert_eq!(outputs.len(), 1);
    // Apply the same output restrictions to both measurements.
    let forbidden = [
        StateKey::on_chain_config::<Features>().expect("features key"),
        StateKey::on_chain_config::<GasSchedule>().expect("gas v1 key"),
        StateKey::on_chain_config::<GasScheduleV2>().expect("gas v2 key"),
    ];
    for (key, _) in outputs[0].write_set().write_op_iter() {
        assert!(!forbidden.contains(key), "verifier config write");
        if let StateKeyInner::AccessPath(path) = key.inner() {
            assert!(path.try_get_module_id().is_none(), "module write");
        }
    }
    assert!(state.missing_keys().expect("missing accesses").is_empty());
    assert_eq!(
        state.accessed_keys().expect("accesses").len(),
        rows.len(),
        "unused witness"
    );
    let output = bcs::to_bytes(&outputs[0]).expect("output BCS");
    // Keep the complete canonical TransactionOutput separate from diagnostics.
    // Counts are invocation counts only while the bounded list is not saturated.
    let diagnostic =
        bcs::to_bytes(&(output, misses, parent_misses as u64)).expect("diagnostic BCS");
    sp1_zkvm::io::commit_slice(&diagnostic);
}
