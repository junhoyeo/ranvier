// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only local execution diagnostic. Not an admission or proof program.
#![no_main]

sp1_zkvm::entrypoint!(main);
pub fn main() {
    use aptos_crypto::HashValue;
    use aptos_types::transaction::{SignedTransaction, TransactionStatus};
    use ranvier_aptos_executor::{authenticated_state::WitnessState, AptosExecutor, ExecutionSettings};
    use ranvier_core::Mode;

    let root_bytes = sp1_zkvm::io::read_vec();
    let version_bytes = sp1_zkvm::io::read_vec();
    let signed_bytes = sp1_zkvm::io::read_vec();
    let witness_bytes = sp1_zkvm::io::read_vec();
    assert_eq!(root_bytes.len(), 32);
    assert_eq!(version_bytes.len(), 8);
    assert!(signed_bytes.len() <= 1024 * 1024 && witness_bytes.len() <= 8 * 1024 * 1024);
    let root = HashValue::from_slice(&root_bytes).expect("parent root");
    let version = u64::from_be_bytes(version_bytes.try_into().expect("version"));
    assert!(version < u64::MAX);
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed_bytes).expect("signed vector");
    assert!(!txs.is_empty() && bcs::to_bytes(&txs).expect("signed encoding") == signed_bytes);
    let witness = WitnessState::new(root, version, &witness_bytes).expect("witness");
    let vm = AptosExecutor::new(ExecutionSettings { concurrency_level: 1, ..Default::default() })
        .expect("executor");
    let outputs = vm.execute(&witness, txs.clone(), Mode::SequentialOnly).expect("execution");
    assert_eq!(outputs.len(), txs.len());
    assert!(outputs.iter().all(|out| matches!(out.status(), TransactionStatus::Keep(_))));
    let roots = witness.roots_after(&outputs).expect("post roots");
    let post_root = roots.last().expect("missing post root");
    witness.ensure_no_extra().expect("witness closure");
    let output_bytes = bcs::to_bytes(&outputs).expect("output encoding");
    // A local framing only, not settlement public values.
    sp1_zkvm::io::commit_slice(&(output_bytes.len() as u64).to_be_bytes());
    sp1_zkvm::io::commit_slice(&output_bytes);
    sp1_zkvm::io::commit_slice(post_root.as_ref());
}
