//! Compilation diagnostic only. Do not register a program key for this guest.
#![no_main]

sp1_zkvm::entrypoint!(main);

pub fn main() {
    let parent = sp1_zkvm::io::read_vec();
    let batch = sp1_zkvm::io::read_vec();
    ranvier_aptos_executor::wire::execute(&parent, &batch, ranvier_core::Mode::SequentialOnly, 1)
        .expect("native signed transaction execution");
}
