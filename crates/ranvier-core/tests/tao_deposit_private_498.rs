//! Recompute the exact private-runtime observation, not evidence of L1 finality.
use ranvier_core::{
    json,
    sha256::hex_decode,
    tao_deposits::{DepositPrefix, TaoDeposit},
    Json,
};

fn word(v: &Json) -> [u8; 32] {
    hex_decode(v.as_str().unwrap().strip_prefix("0x").unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn observed(v: &Json) -> DepositPrefix {
    let row = v.as_array().unwrap();
    let prefix = row[1].as_array().unwrap();
    DepositPrefix {
        count: row[0].as_i64().unwrap() as u64,
        digest: word(&prefix[0]),
        cumulative_rao: prefix[1].as_i64().unwrap() as u128,
    }
}

#[test]
fn forwarded_private_498_exact_contiguous_suffix() {
    let evidence = json::parse(include_str!(
        "../../../docs/evidence/tao-forwarded-inbox-498.json"
    ))
    .unwrap();
    let instance = word(evidence.get("instance").unwrap());
    let refund = word(evidence.get("refund").unwrap());
    // The qualification transaction calldata uses bytes.fromhex("22" * 32).
    let receiver = [0x22; 32];
    let mut prefix = DepositPrefix::default();
    let mut deposits = Vec::new();
    let mut prefixes = vec![prefix];
    for row in evidence.get("transactions").unwrap().as_array().unwrap() {
        if row.get("label").unwrap().as_str() != Some("append exact deposit") {
            continue;
        }
        assert_eq!(row.get("status").unwrap().as_str(), Some("0x1"));
        assert_eq!(observed(row.get("before").unwrap()), prefix);
        let value = row.get("input_value").unwrap().as_i64().unwrap() as u64;
        assert_eq!(value % 1_000_000_000, 0);
        let deposit = TaoDeposit {
            move_receiver: receiver,
            native_refund_account: refund,
            amount_rao: value / 1_000_000_000,
        };
        prefix = prefix.append(&instance, &deposit).unwrap();
        assert_eq!(prefix, observed(row.get("after").unwrap()));
        deposits.push(deposit);
        prefixes.push(prefix);
    }
    assert_eq!(deposits.len(), 2);
    assert!(prefixes[1].verifies_suffix(&instance, &deposits[1..], prefixes[2]));
    assert!(!prefixes[1].verifies_suffix(&instance, &deposits, prefixes[2]));
}
