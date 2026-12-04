use aptos_crypto::HashValue;
use ranvier_aptos_executor::wire::chain184_envelope::{encode_payment, open_payment};

const SIGNED: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/signed.bcs");
const FRAME: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/payment.bcs");
const PARENT: &[u8] = include_bytes!("../../../fixtures/chain184-payment-envelope/parent.bcs");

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
