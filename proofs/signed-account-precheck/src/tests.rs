use super::*;
#[path = "../../authenticated-module-read/fixture/root.rs"]
mod fixture;
const AGENT: &[u8] = include_bytes!("../fixtures/agent_pay.signed.bcs");
const AGENT_ACCOUNT: &[u8] =
    include_bytes!("../../authenticated-module-read/fixture/account-read.bcs");
const OWNER: &[u8] = include_bytes!("../fixtures/owner.signed.bcs");
const OWNER_ACCOUNT: &[u8] = include_bytes!("../fixtures/owner.witness.bcs");

#[test]
fn signed_sender_and_script_come_from_authenticated_bytes() {
    let checked = precheck_signed_script(&fixture::ROOT, AGENT, AGENT_ACCOUNT).unwrap();
    assert_eq!(
        checked.sender,
        AccountAddress::from_hex_literal(
            "0x8fe00e46afcea09f642e0f71c73b7b8a853c49283494ec1401a463dffd463cdb"
        )
        .unwrap()
    );
    assert_eq!(checked.sequence_number, 1);
    assert_eq!(checked.chain_id, 4);
    assert_eq!(checked.gas_unit_price, 100);
    assert_eq!(
        format!("{:x}", Sha3_256::digest(&checked.script.code)),
        "cd4ac1bd979ede129ae4b8576a41174b4ebaf253b80182aa822b5c93d2eff685"
    );
}

#[test]
fn stored_key_is_authoritative_even_when_different_from_address() {
    let checked = precheck_signed_script(&fixture::ROOT, OWNER, OWNER_ACCOUNT).unwrap();
    assert_eq!(
        checked.sender,
        AccountAddress::from_hex_literal("0xa11ce").unwrap()
    );
    assert_eq!(checked.sequence_number, 4);
    let (value, siblings): (&[u8], Vec<[u8; 32]>) = bcs::from_bytes(OWNER_ACCOUNT).unwrap();
    let stored = verify_account_read(&fixture::ROOT, &checked.sender, value, &siblings).unwrap();
    assert_eq!(checked.authentication_key, stored.authentication_key);
    let wrong_key = include_bytes!("../fixtures/wrong-key.signed.bcs");
    assert_eq!(
        precheck_signed_script(&fixture::ROOT, wrong_key, AGENT_ACCOUNT).err(),
        Some("stored authentication key mismatch")
    );
}

#[test]
fn previous_parent_sequence_and_swapped_account_are_rejected() {
    let before: [u8; 32] = *include_bytes!("../fixtures/before-a.root");
    let witness = include_bytes!("../fixtures/before-a.witness.bcs");
    assert_eq!(
        precheck_signed_script(&before, AGENT, witness).err(),
        Some("stored sequence mismatch")
    );
    assert!(precheck_signed_script(&fixture::ROOT, AGENT, OWNER_ACCOUNT).is_err());
}

#[test]
fn malformed_or_unsigned_bytes_are_rejected() {
    let mut bad = AGENT.to_vec();
    bad.push(0);
    assert!(precheck_signed_script(&fixture::ROOT, &bad, AGENT_ACCOUNT).is_err());
    let mut bad = AGENT.to_vec();
    let sig_start = bad.len() - 64;
    bad[sig_start] ^= 1;
    assert_eq!(
        precheck_signed_script(&fixture::ROOT, &bad, AGENT_ACCOUNT).err(),
        Some("invalid Ed25519 signature")
    );
}

#[test]
fn context_authenticates_both_framework_resources() {
    let chain = include_bytes!("../fixtures/chain.witness.bcs");
    let clock = include_bytes!("../fixtures/clock.witness.bcs");
    assert!(precheck_script_context(&fixture::ROOT, AGENT, AGENT_ACCOUNT, chain, clock).is_ok());
    assert!(precheck_script_context(&fixture::ROOT, AGENT, AGENT_ACCOUNT, clock, chain).is_err());
    for (signed, why) in [
        (
            include_bytes!("../fixtures/expired.signed.bcs").as_slice(),
            "transaction expired",
        ),
        (
            include_bytes!("../fixtures/wrong-chain.signed.bcs").as_slice(),
            "transaction chain ID mismatch",
        ),
        (
            include_bytes!("../fixtures/sequence-limit.signed.bcs").as_slice(),
            "transaction sequence too large",
        ),
    ] {
        assert_eq!(
            precheck_script_context(&fixture::ROOT, signed, OWNER_ACCOUNT, chain, clock).err(),
            Some(why)
        );
    }
}
