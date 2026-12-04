use ranvier_core::{
    alpha_effects::{digest, PaymentEffect, PaymentState},
    sha256::{hex, hex_decode},
};
fn h(s: &str) -> [u8; 32] {
    hex_decode(s).unwrap().try_into().unwrap()
}
fn state(
    vault: u64,
    remaining: u64,
    receipts: u64,
    n0: bool,
    n1: bool,
    payee: u64,
) -> PaymentState {
    PaymentState {
        vault,
        grant_remaining: remaining,
        receipts,
        nonce0_used: n0,
        nonce1_used: n1,
        payee_balance: payee,
    }
}
fn rows() -> Vec<PaymentEffect> {
    let a = PaymentEffect {
        signed_sha3: h("e2bb64e05a634c82e292d1709ca101493221000476c5948443a9f7cf58298495"),
        asset_type_bcs_sha3: h("68db67515651eca3c792c429745b8b71d49c65050e235ca88ec6435131dadd85"),
        metadata: h("08a3c1df0e99d4bc1974884f66daba92cc7d4d727a07bc6bb56c013a1ec72a95"),
        fixture_module_sha3: h("929748b22199ebe18284ee73947e831ab99a20fc460b70db8b29780626d88a8c"),
        vault_module_sha3: h("a86fa4ce207070ba114100ec552ecfa5d0676e82dd53dc16d6d6aba2e04d20ea"),
        owner: h("00000000000000000000000000000000000000000000000000000000000a11ce"),
        agent: h("248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"),
        sponsor: h("3c52b58f3afaeec111bfa14981a0ab8fbee70751534f14f37d6f9b9d673943de"),
        payee: h("39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"),
        sequence: 0,
        nonce: 0,
        requested: 17,
        paid: 17,
        grant_id: 1,
        grant_total: 100,
        status: 0,
        abort_code: 0,
        before: state(100, 100, 0, false, false, 0),
        after: state(83, 83, 1, true, false, 17),
    };
    let mut b = a.clone();
    b.signed_sha3 = h("339d7f567637ce7b734593d3de82817a45b63a25eeb3ae7a9d0553925fbee0f6");
    b.sequence = 1;
    b.nonce = 1;
    b.requested = 84;
    b.paid = 0;
    b.status = 1;
    b.abort_code = 204;
    b.before = a.after;
    b.after = a.after;
    vec![a, b]
}
fn calc(rows: &[PaymentEffect]) -> [u8; 32] {
    digest(
        &[0x11; 32],
        0,
        1,
        &h("31d09e806a6c07495eefd0277981628a4d4b2d867534897119319780632403c4"),
        &h("dfb51a9f8ce06b695d2ae364ee78450fa15a47243063e1b034e0843a29d5c859"),
        &h("cf4ec37feeca9f67ce32c63ce7242215a7afc9fb934461d81aa451c9cd673b0a"),
        &h("d4c5034e8d85858145bac1103ced3a0eec1385156a4ab239145a680c7b7ae177"),
        rows,
    )
}
#[test]
fn native_combined_vector_and_bound_fields() {
    let input = rows();
    let expected = calc(&input);
    assert_eq!(
        hex(&expected),
        "3137a04034765d56bafe6976f99d77f0c9e27dca8effa7aa8a942d8c96f28c46"
    );
    let mut altered = input.clone();
    altered.swap(0, 1);
    assert_ne!(calc(&altered), expected);
    let mut altered = input.clone();
    altered[0].asset_type_bcs_sha3[0] ^= 1;
    assert_ne!(calc(&altered), expected);
    let mut altered = input.clone();
    altered[0].before.vault += 1;
    assert_ne!(calc(&altered), expected);
    let mut altered = input.clone();
    altered[0].payee[0] ^= 1;
    assert_ne!(calc(&altered), expected);
}
