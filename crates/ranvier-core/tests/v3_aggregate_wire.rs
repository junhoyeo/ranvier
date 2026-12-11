// SPDX-License-Identifier: AGPL-3.0-or-later
//! Cross-language and adversarial coverage for the experimental v3 aggregate
//! codec. The binary fixtures are independently produced by the Python
//! reference; they are synthetic composition values, not proofs.

use ranvier_core::{
    sha256::{hex, sha256},
    tao_statement::TaoBoundary,
    v3_aggregate::{
        compose, AggregateError, AggregateTransition, DecodeError as AggregateDecodeError,
        ALPHA_EMPTY, DOMAIN as AGGREGATE_DOMAIN, ENCODED_LEN as AGGREGATE_ENCODED_LEN,
        MAX_CHILDREN, SP1_KOALABEAR_MODULUS,
    },
    v3_transition::{
        DecodeError as TransitionDecodeError, Transition, DOMAIN as TRANSITION_DOMAIN,
        ENCODED_LEN as TRANSITION_ENCODED_LEN,
    },
};

const VK: [u32; 8] = [
    0x0102_0304,
    0x1122_3344,
    0x5566_7788,
    0x19aa_bbcc,
    0x5dee_ff00,
    0x0bad_f00d,
    0x6eed_beef,
    0x5ead_beef,
];

fn fixture_children() -> Vec<Transition> {
    [
        include_bytes!("../../../fixtures/v3-aggregate/child-0.bin") as &[u8],
        include_bytes!("../../../fixtures/v3-aggregate/child-1.bin") as &[u8],
    ]
    .into_iter()
    .map(|bytes| Transition::from_bytes(bytes).expect("independent child vector decodes"))
    .collect()
}

fn relink_after_first_change(rows: &mut [Transition]) {
    for index in 1..rows.len() {
        rows[index].predecessor = rows[index - 1].digest();
    }
}

#[test]
fn independent_python_fixture_recomposes_byte_for_byte() {
    let children = fixture_children();
    assert_eq!(
        children[0].bytes(),
        include_bytes!("../../../fixtures/v3-aggregate/child-0.bin")
    );
    assert_eq!(
        children[1].bytes(),
        include_bytes!("../../../fixtures/v3-aggregate/child-1.bin")
    );
    assert_eq!(
        hex(&children[0].digest()),
        "adba7fa95ef64a575b4a45c83af8cc347c72c4f354c41f45e5146b4770af3097"
    );
    assert_eq!(
        hex(&children[1].digest()),
        "d078f600fa40561d8bef8f7510a33a63d222bacb5915d6cca38e8d9861907053"
    );

    let aggregate = compose(VK, &children).expect("valid fixture composition");
    let expected = include_bytes!("../../../fixtures/v3-aggregate/aggregate.bin");
    assert_eq!(aggregate.bytes(), expected);
    assert_eq!(aggregate.bytes().len(), AGGREGATE_ENCODED_LEN);
    assert_eq!(
        hex(&aggregate.digest()),
        "b4b7a79bc8d94b3c7befe6e3951a5f1a3be41ccf8d8a65d128b2eb0650edb471"
    );
    assert_eq!(aggregate.successor, children[1].digest());
    assert_ne!(aggregate.successor, aggregate.digest());

    let decoded = AggregateTransition::from_bytes(expected).expect("aggregate vector decodes");
    assert_eq!(decoded, aggregate);
    assert_eq!(decoded.bytes(), expected);
}

#[test]
fn aggregate_decoder_has_exact_framing_and_keeps_semantic_checks_separate() {
    let bytes = include_bytes!("../../../fixtures/v3-aggregate/aggregate.bin");
    for length in 0..AGGREGATE_ENCODED_LEN {
        assert_eq!(
            AggregateTransition::from_bytes(&bytes[..length]),
            Err(AggregateDecodeError::InvalidLength {
                expected: AGGREGATE_ENCODED_LEN,
                actual: length,
            }),
            "truncation at {length} bytes"
        );
    }

    let mut one_extra = bytes.to_vec();
    one_extra.push(0);
    assert_eq!(
        AggregateTransition::from_bytes(&one_extra),
        Err(AggregateDecodeError::InvalidLength {
            expected: AGGREGATE_ENCODED_LEN,
            actual: AGGREGATE_ENCODED_LEN + 1,
        })
    );
    let mut suffixed = bytes.to_vec();
    suffixed.extend(AGGREGATE_DOMAIN);
    assert_eq!(
        AggregateTransition::from_bytes(&suffixed),
        Err(AggregateDecodeError::InvalidLength {
            expected: AGGREGATE_ENCODED_LEN,
            actual: AGGREGATE_ENCODED_LEN + AGGREGATE_DOMAIN.len(),
        })
    );
    let mut wrong_domain = bytes.to_vec();
    wrong_domain[AGGREGATE_DOMAIN.len() - 1] = 1;
    assert_eq!(
        AggregateTransition::from_bytes(&wrong_domain),
        Err(AggregateDecodeError::InvalidDomain)
    );

    // Decoding only fixes the wire frame. The compose entry point owns field
    // canonicality, because the child list is absent from an aggregate value.
    let mut noncanonical_key = bytes.to_vec();
    noncanonical_key[AGGREGATE_DOMAIN.len()..AGGREGATE_DOMAIN.len() + 4]
        .copy_from_slice(&SP1_KOALABEAR_MODULUS.to_be_bytes());
    assert!(AggregateTransition::from_bytes(&noncanonical_key).is_ok());
}

#[test]
fn structural_decoders_round_trip_asymmetric_nonsemantic_bytes() {
    let mut transition = vec![0u8; TRANSITION_ENCODED_LEN];
    transition[..TRANSITION_DOMAIN.len()].copy_from_slice(TRANSITION_DOMAIN);
    for (index, byte) in transition[TRANSITION_DOMAIN.len()..].iter_mut().enumerate() {
        *byte = ((index * 73 + 19) & 0xff) as u8;
    }
    let transition_decoded = Transition::from_bytes(&transition).expect("asymmetric transition");
    assert_eq!(transition_decoded.bytes(), transition);
    assert_eq!(transition_decoded.digest(), sha256(&transition));

    let mut aggregate = vec![0u8; AGGREGATE_ENCODED_LEN];
    aggregate[..AGGREGATE_DOMAIN.len()].copy_from_slice(AGGREGATE_DOMAIN);
    for (index, byte) in aggregate[AGGREGATE_DOMAIN.len()..].iter_mut().enumerate() {
        *byte = ((index * 149 + 101) & 0xff) as u8;
    }
    let aggregate_decoded =
        AggregateTransition::from_bytes(&aggregate).expect("asymmetric aggregate");
    assert_eq!(aggregate_decoded.bytes(), aggregate);
    assert_eq!(aggregate_decoded.digest(), sha256(&aggregate));
}

#[test]
fn ordered_commitments_bind_count_and_each_descriptor() {
    let rows = fixture_children();
    let baseline = compose(VK, &rows).expect("baseline");
    let one = compose(VK, &rows[..1]).expect("prefix is valid");
    assert_eq!(one.child_count, 1);
    assert_ne!(one.children_digest, baseline.children_digest);
    assert_ne!(one.outboxes_digest, baseline.outboxes_digest);
    assert_ne!(one.da_digest, baseline.da_digest);
    assert_ne!(
        one.forced_checkpoints_digest,
        baseline.forced_checkpoints_digest
    );

    let mut changed = rows.clone();
    changed[1].outbox_count = 1;
    changed[1].outbox_root = [0xa1; 32];
    let outbox_changed = compose(VK, &changed).expect("changed outbox remains structurally valid");
    assert_ne!(outbox_changed.outboxes_digest, baseline.outboxes_digest);

    let mut changed = rows.clone();
    changed[1].da_commitment = [0xa2; 32];
    let da_changed = compose(VK, &changed).expect("changed DA remains structurally valid");
    assert_ne!(da_changed.da_digest, baseline.da_digest);

    let mut changed = rows.clone();
    changed[1].forced_acc_to = [0xa3; 32];
    let forced_changed =
        compose(VK, &changed).expect("changed checkpoint remains structurally valid");
    assert_ne!(
        forced_changed.forced_checkpoints_digest,
        baseline.forced_checkpoints_digest
    );

    let mut different_vk = VK;
    different_vk[7] ^= 1;
    let vk_changed = compose(different_vk, &rows).expect("canonical changed key");
    assert_ne!(vk_changed.children_digest, baseline.children_digest);
}

#[test]
fn compose_rejects_child_key_capacity_and_child_local_violations() {
    let rows = fixture_children();
    assert_eq!(compose(VK, &[]), Err(AggregateError::EmptyChildren));
    assert_eq!(
        compose(VK, &vec![rows[0].clone(); MAX_CHILDREN + 1]),
        Err(AggregateError::TooManyChildren {
            max: MAX_CHILDREN,
            actual: MAX_CHILDREN + 1,
        })
    );
    assert_eq!(compose([0; 8], &rows), Err(AggregateError::ZeroChildVk));
    let mut noncanonical_vk = VK;
    noncanonical_vk[3] = SP1_KOALABEAR_MODULUS;
    assert_eq!(
        compose(noncanonical_vk, &rows),
        Err(AggregateError::NonCanonicalChildVkWord {
            index: 3,
            word: SP1_KOALABEAR_MODULUS,
        })
    );

    let mut bad = rows.clone();
    bad[0].mode = 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::UnknownMode { index: 0, mode: 1 })
    );

    let mut bad = rows.clone();
    bad[0].forced_from = [0xff; 32];
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::ForcedRangeDecreases { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].kept_count = bad[0].input_count + 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::KeptExceedsInput { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].post_version += 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::PostVersionMismatch { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].pre_version = u64::MAX;
    bad[0].kept_count = 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::PostVersionOverflow { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].outbox_count = 0;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::OutboxMismatch { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].alpha_effects = [0; 32];
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::AlphaEffectsMismatch { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].post_root = bad[0].pre_root;
    bad[0].forced_to = bad[0].forced_from;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::NoProgress { index: 0 })
    );
}

#[test]
fn compose_rejects_boundary_adjacency_context_and_accounting_breaks() {
    let rows = fixture_children();

    let mut bad = rows.clone();
    bad[0].new_boundary.supply = 99;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::SupplyMismatch { index: 0 })
    );

    let mut bad = rows.clone();
    bad[0].old_boundary.escrow_deposited = 2;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::BoundaryDecreases {
            index: 0,
            field: "escrow deposited",
        })
    );

    let mut bad = rows.clone();
    bad[0].old_boundary.escrow_refunded = 1;
    bad[0].new_boundary.escrow_deposited = 1;
    bad[0].new_boundary.escrow_refunded = 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::BoundaryInvariant {
            index: 0,
            field: "escrow refunded bound",
        })
    );

    let mut bad = rows.clone();
    bad[0].old_boundary.fee_account_transferred = 1;
    bad[0].old_boundary.escrow_deposited = 2;
    bad[0].old_boundary.escrow_refunded = 2;
    bad[0].new_boundary.fee_account_transferred = 1;
    bad[0].new_boundary.escrow_deposited = 2;
    bad[0].new_boundary.escrow_refunded = 2;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::BoundaryInvariant {
            index: 0,
            field: "escrow refunded bound",
        })
    );

    let mut bad = rows.clone();
    bad[0].new_boundary.fee_account_transferred = 1;
    bad[0].new_boundary.escrow_deposited = 2;
    bad[0].new_boundary.escrow_refunded = 2;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::BoundaryInvariant {
            index: 0,
            field: "escrow refunded bound",
        })
    );

    let mut bad = rows.clone();
    bad[1].anchor_block[31] ^= 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::ContextMismatch {
            index: 1,
            field: "anchor block",
        })
    );

    let mut bad = rows.clone();
    bad[1].predecessor = [0x55; 32];
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::PredecessorMismatch { index: 1 })
    );

    let mut bad = rows.clone();
    bad[1].height += 1;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::HeightDiscontinuity { index: 1 })
    );

    let mut bad = rows.clone();
    bad[1].pre_root = [0x66; 32];
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::StateBoundaryMismatch {
            index: 1,
            field: "state root",
        })
    );

    let mut bad = rows.clone();
    bad[1].forced_from = [0; 32];
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::ForcedContinuityMismatch { index: 1 })
    );

    let mut bad = rows.clone();
    bad[0].height = u64::MAX;
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::HeightOverflow { index: 1 })
    );

    let mut bad = rows;
    bad[0].input_count = u64::MAX;
    relink_after_first_change(&mut bad);
    assert_eq!(
        compose(VK, &bad),
        Err(AggregateError::AccountingOverflow {
            field: "input count",
        })
    );
}

#[test]
fn cumulative_fee_refund_bound_allows_refund_larger_than_that_childs_fee() {
    let mut child = fixture_children().remove(0);
    child.old_boundary = TaoBoundary {
        deposits_count: 0,
        deposits_digest: [0; 32],
        deposits_cumulative: 0,
        supply: 1_000,
        issued_withdrawals: 0,
        issued_deposit_refunds: 0,
        fee_account_transferred: 1_000,
        escrow_deposited: 0,
        escrow_refunded: 0,
    };
    child.new_boundary = TaoBoundary {
        deposits_count: 0,
        deposits_digest: [0; 32],
        deposits_cumulative: 0,
        supply: 1_000,
        issued_withdrawals: 0,
        issued_deposit_refunds: 0,
        fee_account_transferred: 1_001,
        escrow_deposited: 1_000,
        escrow_refunded: 500,
    };
    child.alpha_effects = ALPHA_EMPTY;
    let aggregate = compose(VK, &[child]).expect("cumulative fee/refund balance remains valid");
    assert_eq!(aggregate.new_boundary.escrow_refunded, 500);
}

#[test]
fn transition_decoder_rejects_the_documented_907_byte_suffix() {
    let mut bytes = include_bytes!("../../../fixtures/v3-aggregate/child-0.bin").to_vec();
    bytes.push(0);
    assert_eq!(
        Transition::from_bytes(&bytes),
        Err(TransitionDecodeError::InvalidLength {
            expected: TRANSITION_ENCODED_LEN,
            actual: TRANSITION_ENCODED_LEN + 1,
        })
    );
}

#[test]
fn supply_intermediate_overflow_matches_solidity_even_when_refunded() {
    let mut child = fixture_children().remove(0);
    child.old_boundary.supply = u128::MAX;
    child.new_boundary.supply = u128::MAX;
    child.new_boundary.deposits_count = 1;
    child.new_boundary.deposits_cumulative = 1;
    child.new_boundary.issued_deposit_refunds = 1;
    assert_eq!(
        compose(VK, &[child]),
        Err(AggregateError::BoundaryArithmeticOverflow {
            index: 0,
            field: "supply addition",
        })
    );
}
