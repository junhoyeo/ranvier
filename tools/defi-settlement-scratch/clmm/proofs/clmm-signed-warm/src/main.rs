//! Scratch measurement only. Caller-supplied root is not an accepted ledger head.
//! No settlement, module-profile, publication or payment-effect checks are made.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
sp1_zkvm::entrypoint!(main);
pub fn main() {
    use aptos_crypto::HashValue;
    use aptos_types::transaction::SignedTransaction;
    use ranvier_aptos_executor::{authenticated_state::WitnessState, AptosExecutor, ExecutionSettings};
    use ranvier_core::Mode;
    let root_bytes = sp1_zkvm::io::read_vec();
    let tx_bytes = sp1_zkvm::io::read_vec();
    let witness_bytes = sp1_zkvm::io::read_vec();
    assert!(root_bytes.len() == 32 && tx_bytes.len() <= 1024 * 1024 && witness_bytes.len() <= 8 * 1024 * 1024);
    let root = HashValue::from_slice(&root_bytes).expect("root");
    let tx: SignedTransaction = bcs::from_bytes(&tx_bytes).expect("transaction");
    assert_eq!(bcs::to_bytes(&tx).expect("encoding"), tx_bytes);
    let witness = WitnessState::new(root, 0, &witness_bytes).expect("witness");
    use aptos_types::on_chain_config::{FeatureFlag, Features, OnChainConfig};
    let features = Features::fetch_config(&witness).expect("features");
    assert!(!features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS), "unsupported delayed fields");
    // Measurement-only assumption: parent module bytes are treated as already
    // verified. Authentication alone DOES NOT prove prior verification.
    move_vm_runtime::mark_module_hashes_verified(
        witness.module_row_hashes().expect("module hashes").into_iter().map(|h| *h.as_ref()));
    // AptosExecutor::execute performs signature validation and the full VM transaction path.
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings::default()).expect("executor");
    let output = vm.execute(&witness, vec![tx], Mode::SequentialOnly).expect("execute");
    // This experiment accepts no module writes. This rejects publication; it
    // does not implement a verified-publish policy for a general batch.
    for (key, _) in output[0].write_set().write_op_iter() {
        if let aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) = key.inner() {
            assert!(path.try_get_module_id().is_none(), "module writes unsupported");
        }
    }
    witness.ensure_no_extra().expect("missing or unused witness rows");
    sp1_zkvm::io::commit_slice(&bcs::to_bytes(&output[0]).expect("output"));
}
