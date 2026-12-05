//! Unqualified measurement only. Input root/version are supplied by the host.
//! This is not a payment statement, lending statement, or chain acceptance proof.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
sp1_zkvm::entrypoint!(main);
use aptos_crypto::HashValue;
use aptos_types::{on_chain_config::{Features, GasSchedule, GasScheduleV2}, state_store::state_key::{StateKey, inner::StateKeyInner}, transaction::{ExecutionStatus, SignedTransaction, TransactionStatus}};
use ranvier_aptos_executor::{authenticated_state::WitnessState, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;

pub fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let context = sp1_zkvm::io::read_vec();
    let mode = sp1_zkvm::io::read_vec();
    assert!(mode == [0] || mode == [1], "invalid diagnostic mode");
    assert!(witness.len() <= 8 * 1024 * 1024 && signed.len() <= 16384 && context.len() == 40, "bad inputs");
    let root = HashValue::from_slice(&context[..32]).expect("root");
    let version = u64::from_le_bytes(context[32..40].try_into().expect("version"));
    let tx: SignedTransaction = bcs::from_bytes(&signed).expect("signed BCS");
    assert_eq!(bcs::to_bytes(&tx).expect("encode"), signed, "noncanonical tx");
    tx.clone().verify_signature().expect("signature");
    let view = WitnessState::new(root, version, &witness).expect("invalid openings");
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings { concurrency_level: 1, ..Default::default() }).expect("executor");
    // Same input, VM and authenticated verifier identity in both modes.
    // Warm explicitly assumes the parent modules were verified under this identity.
    let identity = view.diagnostic_verifier_identity().expect("verifier identity");
    // The existing scoped runtime records the first 4096 local module verifier
    // calls by hash. Drain before execution and reject saturation below.
    let _ = move_vm_runtime::take_verified_module_cache_misses();
    let out = if mode[0] == 0 {
        vm.execute(&view, vec![tx], Mode::SequentialOnly).expect("cold VM")
    } else {
        vm.execute_assuming_verified_parent(&view, vec![tx], Mode::SequentialOnly, identity).expect("assumed warm VM")
    };
    let misses = move_vm_runtime::take_verified_module_cache_misses();
    assert!(misses.len() < 4096, "module verifier miss sample saturated");
    let authenticated: Vec<[u8; 32]> = view.module_row_hashes().expect("module rows").into_iter().map(|h| *h.as_ref()).collect();
    let authenticated_misses = misses.iter().filter(|h| authenticated.contains(h)).count() as u64;
    if mode[0] == 0 { assert!(!misses.is_empty(), "cold had no local module verification"); }
    else { assert_eq!(authenticated_misses, 0, "authenticated parent module verified in warm mode"); }
    let features = StateKey::on_chain_config::<Features>().expect("feature key");
    let gas = StateKey::on_chain_config::<GasSchedule>().expect("gas key");
    let gas_v2 = StateKey::on_chain_config::<GasScheduleV2>().expect("gas v2 key");
    for output in &out {
        for (key, _) in output.write_set().write_op_iter() {
            assert!(key != &features && key != &gas && key != &gas_v2, "verifier configuration write");
            if let StateKeyInner::AccessPath(path) = key.inner() {
                assert!(path.try_get_module_id().is_none(), "module write");
            }
        }
    }
    assert!(out.len() == 1 && out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success), "not successful");
    let post = view.root_after(&out[0]).expect("post root");
    view.ensure_no_extra().expect("unused opening");
    let mut public = b"ranvier/aave-supply-measurement/v0\0".to_vec();
    public.extend_from_slice(root.as_ref());
    public.extend_from_slice(&version.to_le_bytes());
    public.extend_from_slice(HashValue::sha3_256_of(&signed).as_ref());
    public.extend_from_slice(HashValue::sha3_256_of(&bcs::to_bytes(&out).expect("output BCS")).as_ref());
    public.extend_from_slice(post.as_ref());
    // After the original fixed-size projection, emit complete canonical output
    // bytes, the list of recorded local module verifier calls, and the count
    // that correspond to authenticated witness module hashes.
    let output_bcs = bcs::to_bytes(&out).expect("output BCS");
    let diagnostic = bcs::to_bytes(&(output_bcs, misses, authenticated_misses)).expect("diagnostic BCS");
    sp1_zkvm::io::commit_slice(&public);
    sp1_zkvm::io::commit_slice(&diagnostic);
}
