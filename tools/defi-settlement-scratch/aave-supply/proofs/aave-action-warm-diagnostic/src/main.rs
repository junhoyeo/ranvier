//! Unqualified measurement only. Input root/version are supplied by the host.
//! This is not a payment statement, lending statement, or chain acceptance proof.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_types::transaction::{ExecutionStatus, SignedTransaction, TransactionStatus};
use ranvier_aptos_executor::{authenticated_state::WitnessState, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;

pub fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let context = sp1_zkvm::io::read_vec();
    assert!(witness.len() <= 8 * 1024 * 1024 && signed.len() <= 16384 && context.len() == 40, "bad inputs");
    let root = HashValue::from_slice(&context[..32]).expect("root");
    let version = u64::from_le_bytes(context[32..40].try_into().expect("version"));
    let tx: SignedTransaction = bcs::from_bytes(&signed).expect("signed BCS");
    assert_eq!(bcs::to_bytes(&tx).expect("encode"), signed, "noncanonical tx");
    tx.clone().verify_signature().expect("signature");
    let view = WitnessState::new(root, version, &witness).expect("invalid openings");
    // Diagnostic only: assume authenticated parent module bytes were already
    // verified. The local root does not establish that assumption.
    move_vm_runtime::mark_module_hashes_verified(view.module_row_hashes().expect("module rows").into_iter().map(|digest| *digest.as_ref()));
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings { concurrency_level: 1, ..Default::default() }).expect("executor");
    let out = vm.execute(&view, vec![tx], Mode::SequentialOnly).expect("VM");
    assert!(out.len() == 1 && out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success), "not successful");
    let post = view.root_after(&out[0]).expect("post root");
    view.ensure_no_extra().expect("unused opening");
    let mut public = b"ranvier/aave-supply-measurement/v0\0".to_vec();
    public.extend_from_slice(root.as_ref());
    public.extend_from_slice(&version.to_le_bytes());
    public.extend_from_slice(HashValue::sha3_256_of(&signed).as_ref());
    public.extend_from_slice(HashValue::sha3_256_of(&bcs::to_bytes(&out).expect("output BCS")).as_ref());
    public.extend_from_slice(post.as_ref());
    sp1_zkvm::io::commit_slice(&public);
}
