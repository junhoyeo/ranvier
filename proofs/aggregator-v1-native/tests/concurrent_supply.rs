//! Host differential of typed V2 arithmetic. No IDs, resolver callbacks, or fee inference.
use anyhow::{Context, Result, ensure};
use move_core_types::{
    language_storage::StructTag,
    value::{IdentifierMappingKind, MoveTypeLayout},
};
use move_vm_types::{
    delayed_values::delayed_field_id::{DelayedFieldID, TryFromMoveValue},
    values::Value,
};
use ranvier_aggregator_v1_upstream::{
    bounded_math::SignedU128::{Negative, Positive},
    delayed_change::DelayedApplyChange,
    delta_change_set::{DeltaOp, DeltaWithMax},
    types::DelayedFieldValue,
};
use ranvier_pinned_state_row::{
    HashValue, StateKey, StateValue,
    account_address::AccountAddress,
    hash::CryptoHash,
    proof::{SparseMerkleLeafNode, SparseMerkleProof},
};
use std::collections::BTreeMap;

const ROOT: [u8; 32] =
    *include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
const OPENING: &[u8] =
    include_bytes!("../../move-core-session/fixture/group-loader/apt-metadata-group.bcs");

fn read(root: [u8; 32], opening: &[u8]) -> Result<(DelayedFieldValue, u32, u128)> {
    // StateReadWitness::Present is variant 0; its path omits the deterministic leaf.
    let (variant, persisted, siblings): (u8, &[u8], Vec<[u8; 32]>) = bcs::from_bytes(opening)?;
    ensure!(variant == 0, "group inclusion required");
    let key = StateKey::resource_group(&AccountAddress::TEN, &"0x1::object::ObjectGroup".parse()?);
    let v: StateValue = bcs::from_bytes(persisted)?;
    ensure!(bcs::to_bytes(&v)? == persisted, "noncanonical state value");
    let leaf = SparseMerkleLeafNode::new(key.hash(), v.hash());
    SparseMerkleProof::new(
        Some(leaf),
        siblings.into_iter().map(HashValue::new).collect(),
    )
    .verify(HashValue::new(root), key.hash(), Some(&v))?;
    let members: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(v.bytes())?;
    let member = members
        .get(&"0x1::fungible_asset::ConcurrentSupply".parse()?)
        .context("missing member")?;
    let (base, max): (u128, u128) = bcs::from_bytes(member)?;
    let (value, width) = DelayedFieldValue::try_from_move_value(
        &MoveTypeLayout::U128,
        Value::u128(base),
        &IdentifierMappingKind::Aggregator,
    )
    .unwrap();
    Ok((value, width, max))
}

// This variant has no ID field. The type parameter does not allocate an ID.
type Change = DelayedApplyChange<DelayedFieldID>;

#[test]
fn signed_trace_arithmetic() {
    let (base, width, max) = read(ROOT, OPENING).unwrap();
    let n = base.clone().into_aggregator_value().unwrap();
    assert_eq!((n, width, max), (18446744073708746249, 16, u128::MAX));
    let add = DeltaWithMax::new(Positive(17), max);
    let fee = DeltaWithMax::new(Negative(43400), max);
    let after_body = Change::AggregatorDelta { delta: add }
        .apply_to_base(base.clone())
        .unwrap();
    assert_eq!(
        after_body,
        DelayedFieldValue::Aggregator(18446744073708746266)
    );
    let out = Change::AggregatorDelta { delta: fee }
        .apply_to_base(after_body)
        .unwrap();
    assert_eq!(out, DelayedFieldValue::Aggregator(18446744073708702866));
    let merged = DeltaOp::create_merged_delta(
        &add.into_op_no_additional_history(),
        &fee.into_op_no_additional_history(),
    )
    .unwrap();
    assert_eq!(
        merged.apply_to(n).unwrap(),
        out.into_aggregator_value().unwrap()
    );
    let (net, history, limit) = merged.into_inner();
    assert_eq!((net, limit), (Negative(43383), max));
    assert_eq!(
        (
            history.max_achieved_positive_delta,
            history.min_achieved_negative_delta,
            history.min_overflow_positive_delta,
            history.max_underflow_negative_delta
        ),
        (17, 43383, None, None)
    );
    // The net subtraction fits at MAX but the earlier addition does not.
    assert!(merged.apply_to(max).is_err());
    assert!(merged.apply_to(43382).is_err());
    let abort_fee = DeltaWithMax::new(Negative(500), max);
    let owner = Change::AggregatorDelta { delta: abort_fee }
        .apply_to_base(base)
        .unwrap();
    assert_eq!(
        abort_fee
            .into_op_no_additional_history()
            .apply_to(n)
            .unwrap(),
        18446744073708745749
    );
    assert_eq!(
        owner
            .try_into_move_value(&MoveTypeLayout::U128, width)
            .unwrap()
            .value_as::<u128>()
            .unwrap(),
        18446744073708745749
    );
}

#[test]
fn rejects_unproved_or_wrongly_typed_inputs() {
    assert!(read(ROOT, &[]).is_err());
    assert!(read([0; 32], OPENING).is_err());
    let mut changed = OPENING.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert!(read(ROOT, &changed).is_err());
    let (base, _, max) = read(ROOT, OPENING).unwrap();
    assert!(base.try_into_move_value(&MoveTypeLayout::U128, 8).is_err());
    let delta = DeltaWithMax::new(Negative(500), max);
    assert!(delta.apply_to(499).is_err());
    assert!(DeltaWithMax::new(Positive(17), max).apply_to(max).is_err());
    assert!(
        DeltaWithMax::create_merged_delta(&delta, &DeltaWithMax::new(Positive(17), max - 1))
            .is_err()
    );
    assert!(
        Change::AggregatorDelta { delta }
            .apply_to_base(DelayedFieldValue::Snapshot(500))
            .is_err()
    );
}
