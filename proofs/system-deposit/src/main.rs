//! Bounded local qualification. Never register this program as a funded settlement verifier.
#![no_main]
sp1_zkvm::entrypoint!(main);

pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let witness = sp1_zkvm::io::read_vec();
    let values = ranvier_aptos_executor::wire::execute_chain83_genesis_deposits(&parent, &witness)
        .expect("invalid local deposit transition");
    sp1_zkvm::io::commit_slice(&values.encode());
}
