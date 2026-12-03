//! Isolated fail-closed test. Not a settlement guest.
#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    let _: <aptos_dkg::pvss::chunky::Transcript<ark_bn254::Bn254> as aptos_dkg::pvss::traits::Transcript>::PublicParameters = Default::default();
    sp1_zkvm::io::commit(&1u64);
}
