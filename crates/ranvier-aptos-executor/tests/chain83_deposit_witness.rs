use ranvier_core::tao_deposit_witness::DepositWitness;

const WITNESS: &[u8] = include_bytes!("../../../fixtures/chain83-deposit-witness/witness-v1.bcs");

/// The offline wire envelope layout, replicated for the collision check: an
/// 8-byte ASCII tag must lead every tagged wire type.
#[derive(serde::Serialize, serde::Deserialize)]
struct WireBatch {
    tag: [u8; 8],
    build_identity: String,
    chain_id: u8,
    parent_version: u64,
    parent_root: aptos_crypto::HashValue,
    transactions: Vec<Vec<u8>>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct WireParent {
    tag: [u8; 8],
    version: u64,
    values: ranvier_aptos_executor::StateSnapshot,
}

fn is_wire_tag(tag: &[u8; 8]) -> bool {
    tag == b"RVAPAR01" || tag == b"RVABAT01" || tag == b"RVRBAT01"
}

#[test]
fn witness_does_not_collide_with_tagged_wire_types() {
    // The untagged witness vector is qualification-domain-scoped, not
    // structurally disjoint for arbitrary bytes: raw BCS can misparse it as a
    // tagged struct with garbage fields. The wire entry points stay safe
    // because every one requires an exact leading tag, which the pinned
    // instance bytes cannot produce.
    for tag in [b"RVAPAR01", b"RVABAT01", b"RVRBAT01"] {
        assert!(!WITNESS.starts_with(tag));
    }
    assert!(!ranvier_aptos_executor::wire::is_test_tao_batch(WITNESS));
    // Decoding through the wire snapshot path fails closed on the tag.
    assert!(ranvier_aptos_executor::wire::decode_snapshot(WITNESS).is_err());
    // Even a permissive struct decode that misparses the witness as a batch
    // cannot produce a tagged wire value: no tag field can equal a wire tag.
    if let Ok(batch) = bcs::from_bytes::<WireBatch>(WITNESS) {
        assert!(!is_wire_tag(&batch.tag));
    }
    if let Ok(parent) = bcs::from_bytes::<WireParent>(WITNESS) {
        assert!(!is_wire_tag(&parent.tag));
        assert_ne!(bcs::to_bytes(&parent).unwrap().as_slice(), WITNESS);
    }
    // The witness itself still decodes and re-encodes exactly.
    let decoded = DepositWitness::decode(WITNESS).unwrap();
    assert_eq!(decoded.encode().as_slice(), WITNESS);
    assert!(decoded.verifies_fold());
}
