//! Local qualification only. No L1 admission or funded proof semantics.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    assert_eq!(parent.len(), 590_752, "wrong fixture parent length");
    let signed_vector = sp1_zkvm::io::read_vec();
    assert_eq!(
        signed_vector.len(),
        871,
        "wrong fixture signed-vector length"
    );
    let public =
        ranvier_aptos_executor::wire::chain184_qualification::execute(&parent, &signed_vector)
            .expect("qualification inputs or execution rejected");
    // The executor has derived the result; no expected output is read as input.
    sp1_zkvm::io::commit_slice(&public);
}
