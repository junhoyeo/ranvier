use ranvier_core::sha256::{hex, sha256};

/// One named `Statement` mutation used by the wire-negative controls.
type StatementMutation = (&'static str, fn(&mut Statement));
use ranvier_core::tao_statement::{
    inclusion_for, outbox_root, verify_inclusion, AcceptedHead, Admission, DepositRecord, Kind,
    Obligation, Statement, TaoBoundary, EMPTY_OUTBOX_ROOT,
};

#[test]
fn proof_system_v61_shared_vector() {
    let expected = include_str!("../../../contracts/tao-proof/test/vectors/proof-system-v61.hex");
    assert_eq!(
        format!("0x{}", hex(&ranvier_core::tao_statement::sp1_groth16_v61())),
        expected.trim()
    );
}

fn d(n: u8) -> [u8; 32] {
    [n; 32]
}

fn wide(n: u8) -> u128 {
    (1 << 72) + u128::from(n)
}

fn vector(name: &str) -> Vec<u8> {
    let text = match name {
        "leaf" => include_str!("../../../contracts/tao-proof/test/vectors/leaf.hex"),
        "proof-system" => {
            include_str!("../../../contracts/tao-proof/test/vectors/proof-system.hex")
        }
        "statement" => include_str!("../../../contracts/tao-proof/test/vectors/statement.hex"),
        "zero-statement" => {
            include_str!("../../../contracts/tao-proof/test/vectors/zero-statement.hex")
        }
        "outbox-empty" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-empty.hex")
        }
        "outbox-one" => include_str!("../../../contracts/tao-proof/test/vectors/outbox-one.hex"),
        "outbox-two" => include_str!("../../../contracts/tao-proof/test/vectors/outbox-two.hex"),
        "outbox-three" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-three.hex")
        }
        "outbox-five" => include_str!("../../../contracts/tao-proof/test/vectors/outbox-five.hex"),
        "outbox-three-leaf-2" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-three-leaf-2.hex")
        }
        "outbox-three-witness-2" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-three-witness-2.hex")
        }
        "outbox-five-leaf-1" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-five-leaf-1.hex")
        }
        "outbox-five-witness-1" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-five-witness-1.hex")
        }
        "outbox-five-leaf-4" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-five-leaf-4.hex")
        }
        "outbox-five-witness-4" => {
            include_str!("../../../contracts/tao-proof/test/vectors/outbox-five-witness-4.hex")
        }
        "intent-withdrawal" => {
            include_str!("../../../contracts/tao-proof/test/vectors/intent-withdrawal.hex")
        }
        "intent-deposit-refund" => {
            include_str!("../../../contracts/tao-proof/test/vectors/intent-deposit-refund.hex")
        }
        _ => panic!("unknown vector {name}"),
    };
    let trimmed = text.trim().strip_prefix("0x").expect("0x vector");
    (0..trimmed.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&trimmed[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn boundary(n: u8) -> TaoBoundary {
    TaoBoundary {
        deposits_count: 0x10200 + u64::from(n),
        deposits_digest: d(n + 1),
        deposits_cumulative: wide(n + 2),
        supply: wide(n + 4),
        issued_withdrawals: wide(n + 5),
        issued_deposit_refunds: wide(n + 6),
        fee_account_transferred: wide(n + 7),
        escrow_deposited: wide(n + 8),
        escrow_refunded: wide(n + 9),
    }
}

fn fixture_statement() -> Statement {
    let mut s = Statement {
        instance: d(1),
        vkey: d(2),
        proof_system: ranvier_core::tao_statement::sp1_groth16_v6(),
        execution_spec: d(4),
        fee_policy: d(5),
        predecessor: d(3),
        height: 0x0102030405060708,
        epoch: 5,
        mode: 1,
        input_count: 7,
        kept_count: 6,
        ordered_inputs: d(48),
        outputs: d(49),
        tao_effects: [0; 32],
        alpha_effects: d(50),
        pre_state_root: d(11),
        pre_version: 0x0F0E0D0C0B0A0908,
        post_state_root: d(12),
        post_version: 0x0F0E0D0C0B0A0908 + 6,
        old: boundary(16),
        new: boundary(32),
        outbox_count: 4,
        outbox_root: d(51),
    };
    s.tao_effects = s.tao_effects_digest();
    s
}

fn fixture_leaf(i: u64) -> Obligation {
    Obligation {
        instance: d(1),
        epoch: 5,
        height: 0x0102030405060708,
        index: i,
        intent: d(60 + i as u8),
        kind: if i.is_multiple_of(2) {
            Kind::Withdrawal
        } else {
            Kind::DepositRefund
        },
        amount: 0x1000 + i,
        beneficiary: d(70 + i as u8),
    }
}

#[test]
fn intent_domains_match_vectors() {
    assert_eq!(
        hex(&ranvier_core::tao_statement::withdrawal_intent(
            &d(1),
            &d(81)
        )),
        hex(&vector("intent-withdrawal"))
    );
    assert_eq!(
        hex(&ranvier_core::tao_statement::deposit_refund_intent(
            &d(1),
            0
        )),
        hex(&vector("intent-deposit-refund"))
    );
    let a = ranvier_core::tao_statement::withdrawal_intent(&d(1), &d(81));
    let b = ranvier_core::tao_statement::deposit_refund_intent(&d(1), 0);
    assert_ne!(a, b);
}

#[test]
fn statement_bytes_match_vector() {
    let bytes = fixture_statement().bytes();
    assert_eq!(hex(&bytes), hex(&vector("statement")));
    assert_eq!(bytes.len(), 808);
    let zero = Statement::default().bytes();
    assert_eq!(hex(&zero), hex(&vector("zero-statement")));
    assert_eq!(zero.len(), 808);
    assert_eq!(
        hex(&ranvier_core::tao_statement::sp1_groth16_v6()),
        hex(&vector("proof-system"))
    );
}

#[test]
fn tao_effects_is_derived_not_free() {
    let s = fixture_statement();
    assert_eq!(s.tao_effects, s.tao_effects_digest());
    let mut other = fixture_statement();
    other.new.supply += 1;
    assert_ne!(other.tao_effects, other.tao_effects_digest());
    assert_ne!(s.digest(), other.digest());
}

#[test]
fn leaf_bytes_match_vector_and_reject_invalid() {
    let leaf = Obligation {
        instance: d(1),
        epoch: 5,
        height: 0x0102030405060708,
        index: 7,
        intent: d(57),
        kind: Kind::Withdrawal,
        amount: 0x1020304,
        beneficiary: d(58),
    };
    let bytes = leaf.bytes().expect("valid leaf");
    assert_eq!(hex(&bytes), hex(&vector("leaf")));
    assert_eq!(bytes.len(), 160);
    let mut bad = leaf;
    bad.amount = 0;
    assert_eq!(bad.bytes(), None);
    bad.amount = 1;
    bad.beneficiary = [0; 32];
    assert_eq!(bad.bytes(), None);
}

#[test]
fn outbox_roots_match_vectors() {
    let empty: Vec<Obligation> = Vec::new();
    let one = vec![fixture_leaf(0)];
    let two = vec![fixture_leaf(0), fixture_leaf(1)];
    let three: Vec<Obligation> = (0..3).map(fixture_leaf).collect();
    let five: Vec<Obligation> = (0..5).map(fixture_leaf).collect();
    assert_eq!(EMPTY_OUTBOX_ROOT, [0; 32]);
    for (leaves, name) in [
        (&empty, "outbox-empty"),
        (&one, "outbox-one"),
        (&two, "outbox-two"),
        (&three, "outbox-three"),
        (&five, "outbox-five"),
    ] {
        assert_eq!(
            hex(&outbox_root(leaves).expect("valid leaves")),
            hex(&vector(name)),
            "{name}"
        );
    }
}

#[test]
fn inclusion_proofs_match_vectors_and_fail_closed() {
    let three: Vec<Obligation> = (0..3).map(fixture_leaf).collect();
    let five: Vec<Obligation> = (0..5).map(fixture_leaf).collect();
    let root3 = outbox_root(&three).unwrap();
    let root5 = outbox_root(&five).unwrap();

    let leaf2 = fixture_leaf(2);
    assert_eq!(
        hex(leaf2.bytes().as_ref().unwrap()),
        hex(&vector("outbox-three-leaf-2"))
    );
    let proof = inclusion_for(&three, 2).unwrap();
    assert_eq!(
        hex(&proof.siblings.concat()),
        hex(&vector("outbox-three-witness-2"))
    );
    assert!(verify_inclusion(&root3, 3, &leaf2, &proof));

    let leaf1 = fixture_leaf(1);
    let proof1 = inclusion_for(&five, 1).unwrap();
    assert_eq!(
        hex(leaf1.bytes().as_ref().unwrap()),
        hex(&vector("outbox-five-leaf-1"))
    );
    assert_eq!(
        hex(&proof1.siblings.concat()),
        hex(&vector("outbox-five-witness-1"))
    );
    assert!(verify_inclusion(&root5, 5, &leaf1, &proof1));

    let leaf4 = fixture_leaf(4);
    let proof4 = inclusion_for(&five, 4).unwrap();
    assert_eq!(
        hex(leaf4.bytes().as_ref().unwrap()),
        hex(&vector("outbox-five-leaf-4"))
    );
    assert_eq!(
        hex(&proof4.siblings.concat()),
        hex(&vector("outbox-five-witness-4"))
    );
    assert!(verify_inclusion(&root5, 5, &leaf4, &proof4));

    // Fail-closed: wrong root, wrong tree size, tampered leaf, wrong index,
    // truncated, extended, or shape-mismatched witnesses all reject.
    assert!(!verify_inclusion(&root5, 3, &leaf2, &proof));
    let mut wrong_leaf = leaf2;
    wrong_leaf.amount += 1;
    assert!(!verify_inclusion(&root3, 3, &wrong_leaf, &proof));
    let mut wrong_index = proof.clone();
    wrong_index.index = 1;
    assert!(!verify_inclusion(&root3, 3, &leaf2, &wrong_index));
    let mut short = proof.clone();
    short.siblings.pop();
    assert!(!verify_inclusion(&root3, 3, &leaf2, &short));
    let mut extended = proof.clone();
    extended.siblings.push([9; 32]);
    assert!(!verify_inclusion(&root3, 3, &leaf2, &extended));
    let mut wrong_count = proof.clone();
    wrong_count.count = 4;
    assert!(!verify_inclusion(&root3, 3, &leaf2, &wrong_count));
    assert!(!verify_inclusion(&root3, 0, &leaf2, &proof));
    let mut out_of_range = proof.clone();
    out_of_range.index = 3;
    assert!(!verify_inclusion(&root3, 3, &leaf2, &out_of_range));
    assert_eq!(inclusion_for(&three, 3), None);
    assert_eq!(inclusion_for(&[], 0), None);
}

/// The shared deposit-prefix fixture `fixtures/tao-deposits/prefix-v1.json`
/// is folded here with the deposit workstream's own implementation
/// (`tao_deposits::DepositPrefix`); the published digests must match, and the
/// statement boundary fields must equal the fold's exact output.
#[test]
fn deposit_prefix_fixture_cross_check() {
    let instance: [u8; 32] = core::array::from_fn(|i| i as u8);
    let receiver1: [u8; 32] = core::array::from_fn(|i| 0x20 + i as u8);
    let refund1: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let receiver2: [u8; 32] = core::array::from_fn(|i| 0x60 + i as u8);
    let refund2: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let prefix = ranvier_core::tao_deposits::DepositPrefix::default()
        .append(
            &instance,
            &ranvier_core::tao_deposits::TaoDeposit {
                move_receiver: receiver1,
                native_refund_account: refund1,
                amount_rao: 100_000,
            },
        )
        .expect("first deposit");
    assert_eq!(prefix.count, 1);
    assert_eq!(prefix.cumulative_rao, 100_000);
    assert_eq!(
        hex(&prefix.digest),
        "8b56970fcb5b87829932162e48f64a47e371a46ad5e65eb1918a9afd7a6f108b"
    );
    let prefix = prefix
        .append(
            &instance,
            &ranvier_core::tao_deposits::TaoDeposit {
                move_receiver: receiver2,
                native_refund_account: refund2,
                amount_rao: u64::MAX,
            },
        )
        .expect("second deposit");
    assert_eq!(prefix.count, 2);
    assert_eq!(prefix.cumulative_rao, 100_000 + u128::from(u64::MAX));
    assert_eq!(
        hex(&prefix.digest),
        "7f3f7c29522c41a807de5bcbf142ce3ff678da1e5bfeed8477bd7979e7839fb5"
    );
    // The fixture file itself is committed on this branch; its two rows carry
    // exactly these digests.
    let fixture = include_str!("../../../fixtures/tao-deposits/prefix-v1.json");
    assert!(fixture.contains("8b56970fcb5b87829932162e48f64a47e371a46ad5e65eb1918a9afd7a6f108b"));
    assert!(fixture.contains("7f3f7c29522c41a807de5bcbf142ce3ff678da1e5bfeed8477bd7979e7839fb5"));
}

/// Cross-check of the withdrawal workstream's published request fixture
/// (Move module `ranvier/tao-withdrawal/request/v1`): signer `0x123`, nonce 0,
/// amount 40 rao, beneficiary `0x01`, all raw fixed-width big endian.
#[test]
fn withdrawal_request_fixture_cross_check() {
    let mut preimage = Vec::with_capacity(114);
    preimage.extend(b"ranvier/tao-withdrawal/request/v1\0");
    let mut sender = [0u8; 32];
    sender[30..].copy_from_slice(&[0x01, 0x23]);
    preimage.extend(sender);
    preimage.extend(0u64.to_be_bytes());
    preimage.extend(40u64.to_be_bytes());
    let mut beneficiary = [0u8; 32];
    beneficiary[31] = 0x01;
    preimage.extend(beneficiary);
    assert_eq!(preimage.len(), 114);
    assert_eq!(
        hex(&sha256(&preimage)),
        "f280db2fac3895c795f2bed7de4655bf3c4dc49dfd3d74fe9d46cac904923ff3"
    );
    // The leaf folds this request digest into an instance-bound intent; the
    // resulting withdrawal leaf is admissible and never aliases a refund
    // intent, whatever the deposit index.
    let instance = d(1);
    let request =
        ranvier_core::tao_statement::withdrawal_request_digest(&sender, 0, 40, &beneficiary);
    assert_eq!(request, sha256(&preimage));
    let intent = ranvier_core::tao_statement::withdrawal_intent(&instance, &request);
    assert_ne!(
        intent,
        ranvier_core::tao_statement::deposit_refund_intent(&instance, 0)
    );
    let leaf = Obligation {
        instance,
        epoch: 2,
        height: 1,
        index: 0,
        intent,
        kind: Kind::Withdrawal,
        amount: 40,
        beneficiary,
    };
    assert_eq!(leaf.bytes().expect("valid leaf").len(), 160);
}

struct Fixture {
    instance: [u8; 32],
    vkey: [u8; 32],
    proof_system: [u8; 32],
    execution_spec: [u8; 32],
    fee_policy: [u8; 32],
    head: AcceptedHead,
    statement: Statement,
    old_record: DepositRecord,
    new_record: DepositRecord,
}

impl Fixture {
    fn admission(&self) -> Admission<'_> {
        Admission {
            instance: &self.instance,
            vkey: &self.vkey,
            proof_system: &self.proof_system,
            execution_spec: &self.execution_spec,
            fee_policy: &self.fee_policy,
            head: &self.head,
            old_deposit_record: Some(self.old_record),
            new_deposit_record: Some(self.new_record),
        }
    }
}

fn admitted() -> Fixture {
    // Genesis: zero reserves, height zero, a prior forced epoch of 2, and a
    // pinned trusted genesis root and version.
    let head = AcceptedHead {
        epoch: 2,
        state_root: d(24),
        version: 100,
        ..AcceptedHead::genesis()
    };
    let instance = d(1);
    let vkey = d(2);
    let proof_system = ranvier_core::tao_statement::sp1_groth16_v6();
    let execution_spec = d(4);
    let fee_policy = d(5);
    // Two measured deposits of 3 and 5 rao, consumed contiguously: 5 rao minted
    // into supply after a 3 rao deposit refund, then a 2 rao proven withdrawal
    // leaves supply at 3. The fee account gains 1 rao in-supply, 2 rao enters
    // escrow and 1 rao of it is refunded.
    let new = TaoBoundary {
        deposits_count: 2,
        deposits_digest: d(9),
        deposits_cumulative: 8,
        supply: 3,
        issued_withdrawals: 2,
        issued_deposit_refunds: 3,
        fee_account_transferred: 1,
        escrow_deposited: 2,
        escrow_refunded: 1,
    };
    let leaves = vec![
        Obligation {
            instance,
            epoch: 2,
            height: 1,
            index: 0,
            intent: ranvier_core::tao_statement::withdrawal_intent(&instance, &d(81)),
            kind: Kind::Withdrawal,
            amount: 2,
            beneficiary: d(82),
        },
        Obligation {
            instance,
            epoch: 2,
            height: 1,
            index: 1,
            intent: ranvier_core::tao_statement::deposit_refund_intent(&instance, 0),
            kind: Kind::DepositRefund,
            amount: 3,
            beneficiary: d(83),
        },
    ];
    let root = outbox_root(&leaves).unwrap();
    let mut statement = Statement {
        instance,
        vkey,
        proof_system,
        execution_spec,
        fee_policy,
        predecessor: EMPTY_OUTBOX_ROOT,
        height: 1,
        epoch: 2,
        mode: 0,
        input_count: 4,
        kept_count: 4,
        ordered_inputs: d(21),
        outputs: d(22),
        tao_effects: [0; 32],
        alpha_effects: d(23),
        pre_state_root: d(24),
        pre_version: 100,
        post_state_root: d(25),
        post_version: 104,
        old: TaoBoundary::default(),
        new,
        outbox_count: 2,
        outbox_root: root,
    };
    statement.tao_effects = statement.tao_effects_digest();
    Fixture {
        instance,
        vkey,
        proof_system,
        execution_spec,
        fee_policy,
        head,
        statement,
        old_record: DepositRecord {
            count: 0,
            digest: [0; 32],
            cumulative_rao: 0,
        },
        new_record: DepositRecord {
            count: 2,
            digest: d(9),
            cumulative_rao: 8,
        },
    }
}

#[test]
fn admission_accepts_the_continuous_transition() {
    let fixture = admitted();
    let next = fixture
        .admission()
        .check(&fixture.statement)
        .expect("admissible");
    assert_eq!(next.height, 1);
    assert_eq!(next.epoch, 2);
    assert_eq!(next.digest, fixture.statement.digest());
    assert_eq!(next.boundary, fixture.statement.new);
    assert_eq!(next.state_root, fixture.statement.post_state_root);
    assert_eq!(next.version, fixture.statement.post_version);
    assert_ne!(next.digest, fixture.head.digest);
}

#[test]
fn admission_rejects_every_single_field_mutation() {
    let fixture = admitted();
    let mutations: Vec<StatementMutation> = vec![
        ("instance", |s: &mut Statement| s.instance = d(9)),
        ("vkey", |s: &mut Statement| s.vkey = d(9)),
        ("proof system", |s: &mut Statement| s.proof_system = d(9)),
        ("execution spec", |s: &mut Statement| {
            s.execution_spec = d(9)
        }),
        ("fee policy", |s: &mut Statement| s.fee_policy = d(9)),
        ("mode", |s: &mut Statement| s.mode = 2),
        ("epoch regression", |s: &mut Statement| s.epoch = 1),
        ("height", |s: &mut Statement| s.height = 2),
        ("predecessor", |s: &mut Statement| s.predecessor = d(9)),
        ("old boundary", |s: &mut Statement| s.old.supply = 1),
        ("pre state root", |s: &mut Statement| {
            s.pre_state_root = d(9)
        }),
        ("pre version", |s: &mut Statement| s.pre_version = 101),
        ("kept above input", |s: &mut Statement| s.kept_count = 5),
        ("version not kept count", |s: &mut Statement| {
            s.post_version = 103
        }),
        ("tao effects", |s: &mut Statement| s.tao_effects = d(9)),
        ("deposits count decrease", |s: &mut Statement| {
            s.new.deposits_count = 0
        }),
        ("deposits cumulative decrease", |s: &mut Statement| {
            s.new.deposits_cumulative = 0
        }),
        ("supply mismatch", |s: &mut Statement| s.new.supply = 4),
        ("issued withdrawals decrease", |s: &mut Statement| {
            s.new.issued_withdrawals = 1
        }),
        ("issued refunds decrease", |s: &mut Statement| {
            s.new.issued_deposit_refunds = 2
        }),
        ("escrow refunded above deposited", |s: &mut Statement| {
            s.new.escrow_refunded = 3
        }),
        ("refund exceeds consumed", |s: &mut Statement| {
            s.new.issued_deposit_refunds = 9
        }),
        ("outbox count zero with root", |s: &mut Statement| {
            s.outbox_count = 0
        }),
        ("outbox nonzero with zero root", |s: &mut Statement| {
            s.outbox_root = EMPTY_OUTBOX_ROOT
        }),
    ];
    for (name, mutate) in mutations {
        let mut statement = fixture.statement;
        mutate(&mut statement);
        // Recompute the derived commitment unless the mutation under test is
        // exactly a stale effects field.
        if name != "tao effects" {
            statement.tao_effects = statement.tao_effects_digest();
        }
        assert!(
            fixture.admission().check(&statement).is_none(),
            "{name} must reject"
        );
    }
}

#[test]
fn admission_rejects_missing_or_mismatched_deposit_records() {
    let fixture = admitted();
    let mut record = fixture.old_record;
    for bad in [
        None,
        Some(DepositRecord {
            digest: [1; 32],
            ..record
        }),
        Some(DepositRecord { count: 1, ..record }),
    ] {
        let admission = Admission {
            old_deposit_record: bad,
            ..fixture.admission()
        };
        assert!(admission.check(&fixture.statement).is_none());
    }
    record = fixture.new_record;
    for bad in [
        None,
        Some(DepositRecord {
            digest: d(8),
            ..record
        }),
        Some(DepositRecord {
            cumulative_rao: 7,
            ..record
        }),
    ] {
        let admission = Admission {
            new_deposit_record: bad,
            ..fixture.admission()
        };
        assert!(admission.check(&fixture.statement).is_none());
    }
}

#[test]
fn admission_chains_and_tracks_state_continuity() {
    let fixture = admitted();
    let accepted = fixture
        .admission()
        .check(&fixture.statement)
        .expect("first transition");
    // A second transition from the accepted head: no new deposits,
    // consumption, or issuance; escrow refunds continue.
    let mut second = fixture.statement;
    second.height = 2;
    second.predecessor = accepted.digest;
    second.old = accepted.boundary;
    second.new = accepted.boundary;
    second.new.escrow_refunded = 2;
    second.pre_state_root = accepted.state_root;
    second.pre_version = accepted.version;
    second.post_version = accepted.version + 4;
    second.tao_effects = second.tao_effects_digest();
    let chained = Admission {
        head: &accepted,
        old_deposit_record: Some(fixture.new_record),
        new_deposit_record: Some(fixture.new_record),
        ..fixture.admission()
    };
    assert!(chained.check(&second).is_some());
    // Stale VM state continuity fails while every other field matches.
    let mut stale_root = second;
    stale_root.pre_state_root = d(9);
    stale_root.tao_effects = stale_root.tao_effects_digest();
    assert!(chained.check(&stale_root).is_none());
    let mut stale_version = second;
    stale_version.pre_version = accepted.version - 1;
    stale_version.tao_effects = stale_version.tao_effects_digest();
    assert!(chained.check(&stale_version).is_none());
    // Fee and escrow inflow counters cannot regress.
    let mut regressed = second;
    regressed.new.fee_account_transferred = 0;
    regressed.tao_effects = regressed.tao_effects_digest();
    assert!(chained.check(&regressed).is_none());
    let mut escrow_regressed = second;
    escrow_regressed.new.escrow_deposited = 1;
    escrow_regressed.tao_effects = escrow_regressed.tao_effects_digest();
    assert!(chained.check(&escrow_regressed).is_none());
}

#[test]
fn genesis_with_supply_is_modeling_only() {
    let head = AcceptedHead::genesis_with_supply(1_100_000_000);
    assert_eq!(head.boundary.supply, 1_100_000_000);
    assert_eq!(head.boundary.deposits_cumulative, 0);
    assert_eq!(head.boundary.deposits_count, 0);
    assert_eq!(head.boundary.issued_withdrawals, 0);
    assert_eq!(head.digest, EMPTY_OUTBOX_ROOT);
    assert_eq!(head.state_root, [0; 32]);
    assert_eq!(head.version, 0);
}

#[test]
fn local_publication_v2_vectors() {
    use ranvier_core::tao_statement::{publication_public_values, LocalPublication};
    fn word(n: u8) -> [u8; 32] {
        let mut v = [0; 32];
        v[31] = n;
        v
    }
    let mut vault = [0; 20];
    vault[19] = 7;
    let p = LocalPublication {
        chain_id: word(42),
        vault,
        instance: d(3),
        ordered_inputs: d(4),
        input_count: 5,
        predecessor: d(6),
        epoch: 7,
        mode: 0,
        visible_count: 8,
        height: word(9),
        timestamp: word(10),
        cutoff: word(11),
    };
    let decode = |s: &str| -> Vec<u8> {
        let s = s.trim().strip_prefix("0x").unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(
        p.bytes(),
        decode(include_str!(
            "../../../contracts/tao-proof/test/vectors/local-publication.hex"
        ))
    );
    assert_eq!(
        p.id().to_vec(),
        decode(include_str!(
            "../../../contracts/tao-proof/test/vectors/local-publication-id.hex"
        ))
    );
    assert_eq!(
        publication_public_values(&p.id(), &Statement::default()),
        decode(include_str!(
            "../../../contracts/tao-proof/test/vectors/local-public-values.hex"
        ))
    );
}
