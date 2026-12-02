use ranvier_aggregator_v1_native::{SupplyResolver, TAggregatorV1View, UnsupportedDelayedFields};
use ranvier_aggregator_v1_upstream::resolver::TDelayedFieldView;
use ranvier_pinned_state_row::{StateKey, TableHandle, account_address::AccountAddress};

#[test]
fn unavailable_cell_is_not_absent_or_zero() {
    let root = *include_bytes!("../../pinned-state-row/fixture/before.root");
    let key_bytes = include_bytes!("../../pinned-state-row/fixture/key.bin");
    let key = StateKey::table_item(
        &TableHandle(AccountAddress::new(*include_bytes!(
            "../../pinned-state-row/fixture/handle.bcs"
        ))),
        key_bytes,
    );
    assert!(
        SupplyResolver::new(root, None)
            .get_aggregator_v1_value(&key)
            .is_err()
    );
    let resolver = SupplyResolver::new(
        root,
        Some(include_bytes!(
            "../../pinned-state-row/fixture/before.witness"
        )),
    );
    assert_eq!(
        resolver.get_aggregator_v1_value(&key).unwrap(),
        Some(100000166)
    );
    let wrong = StateKey::table_item(&TableHandle(AccountAddress::ONE), key_bytes);
    assert!(resolver.get_aggregator_v1_value(&wrong).is_err());
}

#[test]
#[should_panic(expected = "unsupported delayed-field ID generation")]
fn delayed_resolver_cannot_generate_an_id() {
    UnsupportedDelayedFields.generate_delayed_field_id(16);
}
