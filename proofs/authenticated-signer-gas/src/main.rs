#![no_main]
use ranvier_authenticated_signer_gas::signer_base_cost;
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let root: [u8; 32] = sp1_zkvm::io::read_vec()
        .try_into()
        .expect("expected parent root");
    let witness = sp1_zkvm::io::read_vec();
    let (version, cost) = signer_base_cost(&root, &witness).expect("invalid gas schedule");
    sp1_zkvm::io::commit_slice(&bcs::to_bytes(&(b"RVSGAS01", root, version, cost)).unwrap());
}
