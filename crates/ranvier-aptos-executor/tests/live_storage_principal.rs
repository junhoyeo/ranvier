// SPDX-License-Identifier: AGPL-3.0-or-later
use aptos_types::{
    on_chain_config::CurrentTimeMicroseconds,
    state_store::{
        state_key::StateKey,
        state_value::{StateValue, StateValueMetadata},
    },
};
use ranvier_aptos_executor::{storage_principal::live_storage_principal, StateSnapshot};

#[test]
fn sums_all_live_slot_and_byte_deposits_without_u64_overflow() {
    let mut state = StateSnapshot::new();
    assert_eq!(live_storage_principal(&state), 0);
    let time = CurrentTimeMicroseconds { microseconds: 0 };
    state.insert(
        StateKey::raw(b"one"),
        StateValue::new_with_metadata(vec![1].into(), StateValueMetadata::new(u64::MAX, 7, &time)),
    );
    state.insert(
        StateKey::raw(b"two"),
        StateValue::new_with_metadata(vec![2].into(), StateValueMetadata::new(11, 13, &time)),
    );
    state.insert(
        StateKey::raw(b"legacy"),
        StateValue::new_legacy(vec![3].into()),
    );
    assert_eq!(live_storage_principal(&state), u128::from(u64::MAX) + 31);
    state.remove(&StateKey::raw(b"one"));
    assert_eq!(live_storage_principal(&state), 24);
}
