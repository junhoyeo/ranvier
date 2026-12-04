//! Local sparse deposit interpreter qualification; not a settlement verifier.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let openings = sp1_zkvm::io::read_vec();
    let witness = sp1_zkvm::io::read_vec();
    let values = ranvier_aptos_executor::wire::sparse_deposit_transition::execute_chain83_genesis_deposits_sparse(&witness, &openings)
        .expect("invalid sparse local deposit transition");
    sp1_zkvm::io::commit_slice(&values.encode());
}
