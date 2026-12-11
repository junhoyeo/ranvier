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
    let selector = sp1_zkvm::io::read_vec();
    assert!(selector == [0] || selector == [1], "invalid selector");
    assert!(root_bytes.len() == 32 && tx_bytes.len() <= 1024 * 1024 && witness_bytes.len() <= 8 * 1024 * 1024);
    let root = HashValue::from_slice(&root_bytes).expect("root");
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&tx_bytes).expect("transactions");
    assert!(!txs.is_empty() && txs.len() <= 100);
    assert_eq!(bcs::to_bytes(&txs).expect("encoding"), tx_bytes);
    let witness = WitnessState::new(root, 0, &witness_bytes).expect("witness");
    use aptos_types::on_chain_config::{FeatureFlag, Features, OnChainConfig};
    let features = Features::fetch_config(&witness).expect("features");
    assert!(!features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS), "unsupported delayed fields");
    // Both variants derive the diagnostic config identity from this witness.
    // This does not establish a previously verified or accepted parent.
    let identity = witness.diagnostic_verifier_identity().expect("verifier identity");
    // AptosExecutor::execute performs signature validation and the full VM transaction path.
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings::default()).expect("executor");
    let parent_hashes = witness.module_row_hashes().expect("parent module hashes");
    assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty(), "preexisting misses");
    let output = if selector == [0] {
        vm.execute(&witness, txs, Mode::SequentialOnly).expect("cold execute")
    } else {
        vm.execute_assuming_verified_parent(&witness, txs, Mode::SequentialOnly, identity)
            .expect("assumed-parent execute")
    };
    // This snapshot's runtime records at most 4096 verifier invocations.
    // Reject a saturated buffer so the emitted length is an exact count.
    let misses = move_vm_runtime::take_verified_module_cache_misses();
    assert!(misses.len() < 4096, "verifier miss buffer saturated");
    if selector == [0] {
        assert!(!misses.is_empty(), "cold path recorded no verifier invocations");
    } else {
        assert!(misses.iter().all(|hash| !parent_hashes.iter().any(|p| p.as_ref() == hash)),
            "authenticated parent module reached verifier");
    }
    // This experiment accepts no module writes. This rejects publication; it
    // does not implement a verified-publish policy for a general batch.
    use aptos_types::{on_chain_config::{GasSchedule, GasScheduleV2}, state_store::state_key::StateKey};
    let config_keys = [StateKey::on_chain_config::<Features>().expect("feature key"),
        StateKey::on_chain_config::<GasSchedule>().expect("gas key"),
        StateKey::on_chain_config::<GasScheduleV2>().expect("gas v2 key")];
    for item in &output {
        for (key, _) in item.write_set().write_op_iter() {
            assert!(!config_keys.contains(key), "verifier config writes unsupported");
            if let aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path) = key.inner() {
                assert!(path.try_get_module_id().is_none(), "module writes unsupported");
            }
        }
    }
    witness.ensure_no_extra().expect("missing or unused witness rows");
    // Commit the complete canonical TransactionOutput vector as bytes and the
    // full recorded hash list; consumers compare the first field independently.
    let output_bytes = bcs::to_bytes(&output).expect("output");
    sp1_zkvm::io::commit_slice(&bcs::to_bytes(&(output_bytes, misses)).expect("result"));
}
