module ranvier::positive_delayed_snapshot {
 use std::signer;
 use aptos_framework::aggregator_v2::{Self, Aggregator, AggregatorSnapshot};
 use aptos_framework::event;
 struct Store has key { value: Aggregator<u128> }
 #[event] struct SnapshotEvent has drop, store { value: AggregatorSnapshot<u128> }
 public entry fun create(owner: &signer) {
  let value = aggregator_v2::create_unbounded_aggregator_with_value<u128>(17);
  let snapshot = aggregator_v2::snapshot(&value);
  move_to(owner, Store { value });
  event::emit(SnapshotEvent { value: snapshot });
 }
}