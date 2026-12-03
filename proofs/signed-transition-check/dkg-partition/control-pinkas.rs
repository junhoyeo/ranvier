#![no_main]
sp1_zkvm::entrypoint!(main);
pub fn main() {
    use aptos_dkg::weighted_vuf::{
        pinkas::{PinkasWUF, PublicParameters, RandomizedPKs},
        traits::WeightedVUF,
    };
    use group::Group;
    let pp =
        PublicParameters::from(&aptos_dkg::pvss::das::PublicParameters::default_with_bls_base());
    let bytes = bcs::to_bytes(&(
        blstrs::G1Projective::identity(),
        Vec::<blstrs::G1Projective>::new(),
    ))
    .unwrap();
    let delta: RandomizedPKs = bcs::from_bytes(&bytes).unwrap();
    let _ = PinkasWUF::augment_pubkey(&pp, vec![], delta);
    sp1_zkvm::io::commit(&1u64);
}
