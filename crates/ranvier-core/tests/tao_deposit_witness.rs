use ranvier_core::{
    json,
    sha256::{hex, hex_decode, sha256},
    tao_deposit_witness::{DepositWitness, SystemDepositPublicValues, WitnessError, PUBLIC_DOMAIN},
    tao_deposits::DepositPrefix,
    Json,
};

const WITNESS_BCS: &[u8] =
    include_bytes!("../../../fixtures/chain83-deposit-witness/witness-v1.bcs");
const PUBLIC_BIN: &[u8] =
    include_bytes!("../../../fixtures/chain83-deposit-witness/expected-public-v1.bin");

fn fixture() -> Json {
    json::parse(include_str!(
        "../../../fixtures/chain83-deposit-witness/witness-v1.json"
    ))
    .unwrap()
}

fn bytes32(row: &Json, name: &str) -> [u8; 32] {
    hex_decode(row.get(name).unwrap().as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn u128(row: &Json, name: &str) -> u128 {
    row.get(name).unwrap().as_str().unwrap().parse().unwrap()
}

fn prefix(row: &Json) -> DepositPrefix {
    DepositPrefix {
        count: row.get("count").unwrap().as_i64().unwrap() as u64,
        digest: bytes32(row, "digest"),
        cumulative_rao: u128(row, "cumulative_rao"),
    }
}

fn witness_from_fixture() -> DepositWitness {
    let v = fixture();
    let w = v.get("witness").unwrap();
    DepositWitness {
        instance: bytes32(&v, "instance"),
        pre_version: w.get("pre_version").unwrap().as_i64().unwrap() as u64,
        pre_state_root: bytes32(w, "pre_state_root"),
        old: prefix(w.get("old").unwrap()),
        end: prefix(w.get("end").unwrap()),
        records: w
            .get("records")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|row| ranvier_core::tao_deposits::TaoDeposit {
                move_receiver: bytes32(row, "receiver"),
                native_refund_account: bytes32(row, "refund"),
                amount_rao: row
                    .get("amount_rao")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .parse()
                    .unwrap(),
            })
            .collect(),
    }
}

fn public_from_fixture() -> SystemDepositPublicValues {
    let v = fixture();
    let w = v.get("witness").unwrap();
    let p = v.get("public").unwrap();
    SystemDepositPublicValues {
        instance: bytes32(&v, "instance"),
        pre_version: w.get("pre_version").unwrap().as_i64().unwrap() as u64,
        pre_state_root: bytes32(w, "pre_state_root"),
        old: prefix(w.get("old").unwrap()),
        end: prefix(w.get("end").unwrap()),
        post_version: p.get("post_version").unwrap().as_i64().unwrap() as u64,
        post_state_root: bytes32(p, "post_state_root"),
        outputs_sha3: bytes32(p, "outputs_sha3"),
        pre_total_supply: u128(p, "pre_total_supply"),
        post_total_supply: u128(p, "post_total_supply"),
    }
}

#[test]
fn committed_witness_decodes_and_reencodes_canonically() {
    let v = fixture();
    let w = v.get("witness").unwrap();
    assert_eq!(
        WITNESS_BCS.len(),
        w.get("length").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        hex(&sha256(WITNESS_BCS)),
        *w.get("sha256").unwrap().as_str().unwrap()
    );
    let decoded = DepositWitness::decode(WITNESS_BCS).unwrap();
    assert_eq!(decoded.encode(), WITNESS_BCS);
    assert_eq!(decoded, witness_from_fixture());
    // The witness prefix of the public values must match the witness exactly.
    let mut from_witness = SystemDepositPublicValues::witness_prefix(&decoded);
    from_witness.post_version = 2;
    let expected = public_from_fixture();
    from_witness.post_state_root = expected.post_state_root;
    from_witness.outputs_sha3 = expected.outputs_sha3;
    from_witness.pre_total_supply = expected.pre_total_supply;
    from_witness.post_total_supply = expected.post_total_supply;
    assert_eq!(from_witness, expected);
}

#[test]
fn committed_public_bytes_encode_byte_identically() {
    let v = fixture();
    let p = v.get("public").unwrap();
    assert_eq!(
        PUBLIC_BIN.len(),
        p.get("length").unwrap().as_i64().unwrap() as usize
    );
    assert_eq!(
        hex(&sha256(PUBLIC_BIN)),
        *p.get("sha256").unwrap().as_str().unwrap()
    );
    assert_eq!(public_from_fixture().encode().as_slice(), PUBLIC_BIN);
    assert!(PUBLIC_BIN.starts_with(PUBLIC_DOMAIN));
    assert_eq!(PUBLIC_DOMAIN.len(), 40);
}

#[test]
fn fold_from_records_lands_on_end_and_observed_checkpoints() {
    let v = fixture();
    let decoded = DepositWitness::decode(WITNESS_BCS).unwrap();
    assert!(decoded.verifies_fold());
    assert_eq!(decoded.fold().unwrap(), decoded.end);
    // Per-record fold endpoints equal the independently readback history.
    let mut prefix = decoded.old;
    let checkpoints = v
        .get("fold")
        .unwrap()
        .get("checkpoints")
        .unwrap()
        .as_array()
        .unwrap();
    for (record, checkpoint) in decoded.records.iter().zip(checkpoints) {
        prefix = prefix.append(&decoded.instance, record).unwrap();
        assert_eq!(prefix, prefix_from_json(checkpoint));
    }
    assert_eq!(prefix, decoded.end);
    assert_eq!(
        u128(v.get("fold").unwrap(), "vault_free_rao"),
        decoded.end.cumulative_rao
    );
}

fn prefix_from_json(row: &Json) -> DepositPrefix {
    prefix(row)
}

#[test]
fn dispatch_indices_derive_from_old_count() {
    let decoded = DepositWitness::decode(WITNESS_BCS).unwrap();
    assert_eq!(decoded.dispatch_index(0), Some(0));
    assert_eq!(decoded.dispatch_index(1), Some(1));
    let mut exhausted = decoded.clone();
    exhausted.old.count = u64::MAX;
    assert_eq!(exhausted.dispatch_index(0), Some(u64::MAX));
    assert_eq!(exhausted.dispatch_index(1), None);
}

#[test]
fn decode_fails_closed_on_structural_mutations() {
    // Trailing byte.
    let mut bytes = WITNESS_BCS.to_vec();
    bytes.push(0);
    assert_eq!(
        DepositWitness::decode(&bytes),
        Err(WitnessError::TrailingBytes)
    );
    // Truncated tail (one byte short): the record count no longer fits the
    // remaining bytes, so the bounded-count guard rejects it; fail closed.
    assert!(DepositWitness::decode(&WITNESS_BCS[..WITNESS_BCS.len() - 1]).is_err());
    // Truncated record: the count no longer fits the remaining bytes, so the
    // bounded-count guard rejects it before any per-record read; both
    // classifications are fail-closed.
    assert!(DepositWitness::decode(&WITNESS_BCS[..185 + 72 + 10]).is_err());
    // Non-minimal record count 2 encoded as 0x82 0x00.
    let mut nonminimal = WITNESS_BCS.to_vec();
    nonminimal[184] = 0x82;
    nonminimal.insert(185, 0x00);
    assert_eq!(
        DepositWitness::decode(&nonminimal),
        Err(WitnessError::NonMinimalUleb128)
    );
    // Count overruns the remaining bytes.
    let mut overrun = WITNESS_BCS.to_vec();
    overrun[184] = 0xFF;
    overrun.extend_from_slice(&[0x7F; 3]);
    assert_eq!(
        DepositWitness::decode(&overrun),
        Err(WitnessError::TooManyRecords)
    );
    // Extra structurally valid record: decode still fails closed because the
    // #116 fold can never consume a zero-amount record.
    let mut extra = WITNESS_BCS.to_vec();
    extra[184] = 3;
    extra.extend_from_slice(&[0; 72]);
    assert_eq!(
        DepositWitness::decode(&extra),
        Err(WitnessError::ZeroAmountRecord)
    );
}

#[test]
fn fold_is_content_order_and_instance_sensitive() {
    let decoded = DepositWitness::decode(WITNESS_BCS).unwrap();
    let mut swapped = decoded.clone();
    swapped.records.reverse();
    assert!(!swapped.verifies_fold());
    let mut changed_receiver = decoded.clone();
    changed_receiver.records[0].move_receiver = decoded.records[1].move_receiver;
    assert!(!changed_receiver.verifies_fold());
    let mut changed_refund = decoded.clone();
    changed_refund.records[0].native_refund_account = [0x41; 32];
    assert!(!changed_refund.verifies_fold());
    let mut changed_amount = decoded.clone();
    changed_amount.records[0].amount_rao += 1;
    assert!(!changed_amount.verifies_fold());
    let mut wrong_old = decoded.clone();
    wrong_old.old.count = 1;
    assert!(!wrong_old.verifies_fold());
    let mut wrong_instance = decoded.clone();
    wrong_instance.instance = [0x55; 32];
    assert!(!wrong_instance.verifies_fold());
    let mut wrong_end = decoded.clone();
    wrong_end.end.cumulative_rao = 0;
    assert!(!wrong_end.verifies_fold());
}

#[test]
fn public_bytes_are_commitment_sensitive() {
    let expected = public_from_fixture().encode();
    let mutations = [
        SystemDepositPublicValues {
            post_version: 3,
            ..public_from_fixture()
        },
        SystemDepositPublicValues {
            post_state_root: [1; 32],
            ..public_from_fixture()
        },
        SystemDepositPublicValues {
            outputs_sha3: [2; 32],
            ..public_from_fixture()
        },
        SystemDepositPublicValues {
            post_total_supply: 0,
            ..public_from_fixture()
        },
        SystemDepositPublicValues {
            pre_version: 1,
            ..public_from_fixture()
        },
    ];
    for mutated in mutations {
        assert_ne!(mutated.encode(), expected);
    }
    // Supplies must equal the mint conservation boundary.
    let p = public_from_fixture();
    assert_eq!(p.pre_total_supply, p.old.cumulative_rao);
    assert_eq!(p.post_total_supply, p.end.cumulative_rao);
}
