//! SOURCE-ONLY local qualification; not built, tested, or proof eligible.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let witness = sp1_zkvm::io::read_vec();
    let signed_vector = sp1_zkvm::io::read_vec();
    assert!(witness.len() <= 8 * 1024 * 1024, "oversized witness");
    assert_eq!(signed_vector.len(), 871, "wrong signed-vector length");
    let public = ranvier_aptos_executor::wire::chain184_sparse_qualification::execute(
        &witness,
        &signed_vector,
    )
    .expect("sparse qualification rejected");
    sp1_zkvm::io::commit_slice(&public);
}
