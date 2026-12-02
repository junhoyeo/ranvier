use ranvier_core::settlement_v2::{BatchPublicationV2, Boundary, Kind, Leaf, Prefix, Statement};
use ranvier_core::sha256::{hex, sha256};

fn wide(n: u8) -> u128 {
    (1 << 72) + u128::from(n)
}

fn boundary(n: u8) -> Boundary {
    Boundary {
        version: 0x10200 + u64::from(n),
        state_root: [n + 1; 32],
        deposits: Prefix {
            count: u64::from(n + 2),
            hash: [n + 3; 32],
        },
        deposited_prefix_amount: wide(n + 4),
        forced: Prefix {
            count: u64::from(n + 5),
            hash: [n + 6; 32],
        },
        merged_prefix: [n + 12; 32],
        supply: wide(n + 7),
        issued: [wide(n + 8), wide(n + 9), wide(n + 10), wide(n + 11)],
    }
}

#[test]
fn statement_bytes() {
    let publication = BatchPublicationV2 {
        instance: [1; 32],
        predecessor: [3; 32],
        epoch: 5,
        mode: 1,
        l1_height: 0x20304,
        l1_timestamp_secs: 1796227200,
        start: Prefix {
            count: 39,
            hash: [28; 32],
        },
        end: 71,
        visible_tail: Prefix {
            count: 78,
            hash: [60; 32],
        },
        ordered_inputs: [48; 32],
        policy: [61; 32],
    }
    .bytes();
    assert_eq!(
        hex(&publication),
        include_str!("../../../contracts/rollup-v2/test/vectors/publication.hex")
            .trim()
            .strip_prefix("0x")
            .unwrap()
    );
    let s = Statement {
        instance: [1; 32],
        asset: [2; 32],
        predecessor: [3; 32],
        height: 0x0102030405060708,
        epoch: 5,
        mode: 1,
        old: boundary(16),
        new: boundary(32),
        publication_record: sha256(&publication),
        ordered_inputs: [48; 32],
        context: [49; 32],
        effects: [50; 32],
        outbox_count: 4,
        outbox_root: [51; 32],
        outbox_amounts: [wide(52), wide(53), wide(54), wide(55)],
        exit_entitlements: [56; 32],
    };
    for (bytes, expected) in [
        (
            s.bytes(),
            include_str!("../../../contracts/rollup-v2/test/vectors/statement.hex"),
        ),
        (
            Statement::default().bytes(),
            include_str!("../../../contracts/rollup-v2/test/vectors/zero-statement.hex"),
        ),
    ] {
        assert_eq!(hex(&bytes), expected.trim().strip_prefix("0x").unwrap());
    }
}

#[test]
fn leaf_bytes_and_disposition() {
    let mut l = Leaf {
        instance: [1; 32],
        asset: [2; 32],
        epoch: 5,
        height: 0x0102030405060708,
        index: 7,
        intent: [57; 32],
        kind: Kind::Provider,
        amount: 0x1020304,
        beneficiary: [58; 32],
    };
    let expected = include_str!("../../../contracts/rollup-v2/test/vectors/leaf.hex");
    assert_eq!(
        hex(&l.bytes().unwrap()),
        expected.trim().strip_prefix("0x").unwrap()
    );
    l.amount = 0;
    assert!(l.bytes().is_none());
    l.amount = 1;
    l.kind = Kind::Burn;
    assert!(l.bytes().is_none());
    l.beneficiary = [0; 32];
    assert!(l.bytes().is_some());
    l.kind = Kind::Refund;
    assert!(l.bytes().is_none());
}
