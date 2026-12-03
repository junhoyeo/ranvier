//! SOURCE ONLY. Deliberately non-committing: no settlement proof can be produced.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    // Missing authenticated accepted head, publication, complete boundary,
    // settlement pins, and their bindings to the sparse executor.
    panic!("settlement inputs and derivation not authenticated");
}
