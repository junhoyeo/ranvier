use ranvier_core::{
    json,
    sha256::hex_decode,
    tao_deposits::{DepositPrefix, TaoDeposit},
    Json,
};

fn bytes(row: &Json, name: &str) -> [u8; 32] {
    hex_decode(row.get(name).unwrap().as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn validate_ordered_deposits_against_independent_wire_vector() {
    let v = json::parse(include_str!(
        "../../../fixtures/tao-deposits/prefix-v1.json"
    ))
    .unwrap();
    let instance = bytes(&v, "instance");
    let mut deposits = Vec::new();
    let mut prefixes = vec![DepositPrefix::default()];
    for row in v.get("deposits").unwrap().as_array().unwrap() {
        let d = TaoDeposit {
            move_receiver: bytes(row, "move_receiver"),
            native_refund_account: bytes(row, "native_refund_account"),
            amount_rao: row
                .get("amount_rao")
                .unwrap()
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        };
        let old = *prefixes.last().unwrap();
        assert_eq!(row.get("index").unwrap().as_i64(), Some(old.count as i64));
        let next = old.append(&instance, &d).unwrap();
        assert_eq!(next.digest, bytes(row, "prefix_digest"));
        assert_eq!(
            next.cumulative_rao,
            row.get("cumulative_rao")
                .unwrap()
                .as_str()
                .unwrap()
                .parse::<u128>()
                .unwrap()
        );
        deposits.push(d);
        prefixes.push(next);
    }
    let (start, mid, end) = (prefixes[0], prefixes[1], prefixes[2]);
    assert!(start.verifies_suffix(&instance, &deposits, end));
    assert!(mid.verifies_suffix(&instance, &deposits[1..], end));
    assert!(!mid.verifies_suffix(&instance, &deposits, end));
    assert!(!start.verifies_suffix(&[0; 32], &deposits, end));
    let mut permuted = deposits.clone();
    permuted.reverse();
    assert!(!start.verifies_suffix(&instance, &permuted, end));
    let mut altered = deposits.clone();
    altered[0].native_refund_account = deposits[1].native_refund_account;
    assert!(!start.verifies_suffix(&instance, &altered, end));
    altered = deposits.clone();
    altered[0].move_receiver = deposits[1].move_receiver;
    assert!(!start.verifies_suffix(&instance, &altered, end));
    assert!(!start.verifies_suffix(
        &instance,
        &deposits,
        DepositPrefix {
            cumulative_rao: 0,
            ..end
        }
    ));
    assert!(start
        .append(
            &instance,
            &TaoDeposit {
                amount_rao: 0,
                ..deposits[0]
            }
        )
        .is_none());
    assert!(DepositPrefix {
        count: u64::MAX,
        ..end
    }
    .append(&instance, &deposits[0])
    .is_none());
    assert!(DepositPrefix {
        cumulative_rao: u128::MAX,
        ..end
    }
    .append(&instance, &deposits[0])
    .is_none());
}
