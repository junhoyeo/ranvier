// SPDX-License-Identifier: AGPL-3.0-or-later
//! Measurement only: parent module verification is assumed, not established.
#![no_main]
core::arch::global_asm!(include_str!("../memcmp.s"));
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_types::transaction::SignedTransaction;
use ranvier_aptos_executor::{authenticated_state::WitnessState, wire::chain184_envelope, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;

pub fn main() {
    let witness_bytes = sp1_zkvm::io::read_vec();
    let envelope = sp1_zkvm::io::read_vec();
    let warm = sp1_zkvm::io::read_vec();
    assert!(warm == [0] || warm == [1]);
    let root = HashValue::from_hex("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0").unwrap();
    let witness = WitnessState::new(root, 7, &witness_bytes).expect("witness");
    let ordered = HashValue::sha3_256_of(&envelope);
    let signed = chain184_envelope::open_payment_sparse(&witness, &envelope, ordered).expect("envelope");
    let transactions: Vec<SignedTransaction> = bcs::from_bytes(&signed).expect("signed txs");
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings::default()).expect("executor");
    move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
    let _ = move_vm_runtime::take_verified_module_cache_misses();
    let output = if warm[0] == 1 {
        let identity = witness.diagnostic_verifier_identity().expect("authenticated config");
        vm.execute_assuming_verified_parent(&witness, transactions, Mode::SequentialOnly, identity).expect("warm")
    } else {
        vm.execute(&witness, transactions, Mode::SequentialOnly).expect("cold")
    };
    let misses = move_vm_runtime::take_verified_module_cache_misses();
    let encoded = bcs::to_bytes(&output).expect("output BCS");
    sp1_zkvm::io::commit_slice(&(encoded.len() as u32).to_le_bytes());
    sp1_zkvm::io::commit_slice(&encoded);
    sp1_zkvm::io::commit_slice(&(misses.len() as u32).to_le_bytes());
    for hash in misses { sp1_zkvm::io::commit_slice(&hash); }
}
