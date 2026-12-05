//! Scratch-only local replay. Never register or prove this guest.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;

pub fn main() {
    let root = sp1_zkvm::io::read_vec();
    let witness = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let root = HashValue::from_slice(&root).expect("32-byte parent root");
    let rows: Vec<WitnessRow> = bcs::from_bytes(&witness).expect("witness rows");
    let state = WitnessState::new(root, 0, &witness).expect("authenticated witness");
    // Scratch assumption only: parent module bytes were verified before capture.
    move_vm_runtime::mark_module_hashes_verified(
        state.module_row_hashes().expect("module hashes").into_iter().map(|digest| *digest.as_ref()),
    );
    let tx: SignedTransaction = bcs::from_bytes(&signed).expect("signed transaction");
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })
    .expect("executor");
    let outputs = vm
        .execute(&state, vec![tx], Mode::SequentialOnly)
        .expect("VM execution");
    assert_eq!(outputs.len(), 1);
    let output = bcs::to_bytes(&outputs[0]).expect("output BCS");
    assert!(state.missing_keys().expect("missing accesses").is_empty());
    assert_eq!(
        state.accessed_keys().expect("accesses").len(),
        rows.len(),
        "unused witness"
    );
    eprintln!("SCRATCH_AA_WARM_EXECUTION_DONE");
    // Diagnostic output is not a settlement statement or authorization.
    sp1_zkvm::io::commit_slice(&output);
}
