use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    wire::chain184_envelope::{
        encode_payment, encode_payment_sparse, open_payment, open_payment_sparse,
    },
};

const SIGNED: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/signed.bcs");
const FRAME: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/payment.bcs");
const PARENT: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/parent.bcs");
const SPARSE_FRAME: &[u8] = include_bytes!("../fixtures/chain184-payment-pins/envelope.bcs");
const SPARSE_WITNESS: &[u8] = include_bytes!("../fixtures/chain184-payment-pins/witness.bcs");

#[test]
fn two_signed_transactions_match_the_independent_wire_vector() {
    let expected =
        HashValue::from_hex("11aed0c66e10160caee6a143cfe17a976c94026d3147718376e9da3d6907b8a6")
            .unwrap();
    assert_eq!(encode_payment(SIGNED).unwrap(), FRAME);
    assert_eq!(open_payment(PARENT, FRAME, expected).unwrap(), SIGNED);
    assert!(open_payment(PARENT, FRAME, HashValue::zero()).is_err());
    let mut wrong = PARENT.to_vec();
    wrong[8] ^= 1; // valid BCS, different parent version
    assert!(open_payment(&wrong, FRAME, expected).is_err());
    let mut wrong_root = PARENT.to_vec();
    *wrong_root.last_mut().unwrap() ^= 1;
    assert!(open_payment(&wrong_root, FRAME, expected).is_err());
    for i in [0, 9, 73, 74, 82, FRAME.len() - 1] {
        let mut altered = FRAME.to_vec();
        altered[i] ^= 1;
        assert!(open_payment(PARENT, &altered, HashValue::sha3_256_of(&altered)).is_err());
    }
    // Signed BCS count + two 435-byte transactions measured independently.
    let reversed = [&SIGNED[..1], &SIGNED[436..], &SIGNED[1..436]].concat();
    assert!(encode_payment(&reversed).is_err());
}

#[test]
fn sparse_and_legacy_parent_profiles_are_distinct_and_fail_closed() {
    let sparse_root =
        HashValue::from_hex("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")
            .unwrap();
    let sparse_ordered =
        HashValue::from_hex("60beee14b3758a793b6923ed3431b9c5c70646d55abaa04e9872c3207ed72ccf")
            .unwrap();
    let legacy_ordered =
        HashValue::from_hex("11aed0c66e10160caee6a143cfe17a976c94026d3147718376e9da3d6907b8a6")
            .unwrap();
    let witness = WitnessState::new(sparse_root, 7, SPARSE_WITNESS).unwrap();
    assert_ne!(FRAME, SPARSE_FRAME);
    assert_eq!(encode_payment(SIGNED).unwrap(), FRAME);
    assert_eq!(encode_payment_sparse(SIGNED).unwrap(), SPARSE_FRAME);
    assert_eq!(HashValue::sha3_256_of(SPARSE_FRAME), sparse_ordered);
    assert_eq!(
        open_payment_sparse(&witness, SPARSE_FRAME, sparse_ordered).unwrap(),
        SIGNED
    );
    assert_eq!(open_payment(PARENT, FRAME, legacy_ordered).unwrap(), SIGNED);
    assert!(open_payment_sparse(&witness, FRAME, legacy_ordered).is_err());
    assert!(open_payment(PARENT, SPARSE_FRAME, sparse_ordered).is_err());
    assert!(open_payment_sparse(&witness, SPARSE_FRAME, HashValue::zero()).is_err());
}
