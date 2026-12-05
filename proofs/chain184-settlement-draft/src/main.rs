//! SOURCE ONLY: not built, tested, sized, or proof eligible.
#![no_main]

// SP1 6.10 links a byte-at-a-time compiler-builtins memcmp. The guest-only
// replacement compares aligned complete words and never reads beyond n.
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("memcmp.s"));
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let envelope = sp1_zkvm::io::read_vec();
    let context_bytes = sp1_zkvm::io::read_vec();
    assert!(witness.len() <= 8 * 1024 * 1024 && envelope.len() == 989
        && context_bytes.len() <= 4096, "oversized or invalid inputs");
    let context = bcs::from_bytes(&context_bytes).expect("invalid context BCS");
    let public = ranvier_aptos_executor::wire::chain184_settlement::execute(
        &witness, &envelope, context).expect("settlement derivation rejected");
    sp1_zkvm::io::commit_slice(&public);
}
