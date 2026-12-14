// SPDX-License-Identifier: AGPL-3.0-or-later
//! Negative controls for the strict v3 accounting reader over synthetic state.
#[path = "../src/wire/v3_accounting.rs"]
#[allow(dead_code)]
mod accounting;
use accounting::{read, BindingState, Consumed, StorageEscrow, HOLDER};
use aptos_types::{
    account_config::{
        FungibleStoreResource, ObjectCoreResource, ObjectGroupResource, TypeInfoResource,
    },
    event::{EventHandle, EventKey},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, table::TableHandle, StateViewResult, TStateView,
    },
};
use move_core_types::{
    account_address::AccountAddress, language_storage::StructTag, move_resource::MoveStructType,
};
pub use ranvier_aptos_executor::profile;
use std::collections::BTreeMap;
/// One named mutation applied to an `ObjectGroupResource` in the negative controls.
type ObjectMutationCase = (&'static str, Box<dyn FnOnce(&mut ObjectGroupResource)>);

type Aggregator = Option<(
    Option<(AccountAddress, AccountAddress, u128)>,
    Option<(u128, u128)>,
)>;

#[derive(Clone)]
struct State(BTreeMap<StateKey, StateValue>);
impl TStateView for State {
    type Key = StateKey;
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn next_version(&self) -> u64 {
        0
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.0.get(key).cloned().map(|v| (0, v)),
        ))
    }
}

fn tag(text: &str) -> StructTag {
    text.parse().unwrap()
}
fn holder() -> AccountAddress {
    HOLDER.parse().unwrap()
}
fn group_key(address: AccountAddress) -> StateKey {
    StateKey::resource_group(&address, &ObjectGroupResource::struct_tag())
}
fn pair() -> TypeInfoResource {
    TypeInfoResource {
        account_address: AccountAddress::ONE,
        module_name: b"tao_coin".to_vec(),
        struct_name: b"TaoCoin".to_vec(),
    }
}
fn table() -> TableHandle {
    TableHandle(AccountAddress::ONE)
}

impl State {
    fn put(&mut self, key: StateKey, value: Vec<u8>) {
        self.0.insert(key, StateValue::new_legacy(value.into()));
    }
    fn put_resource<T: serde::Serialize>(&mut self, address: AccountAddress, tag: &str, value: &T) {
        let key = StateKey::resource(&address, &tag.parse().unwrap()).unwrap();
        self.put(key, bcs::to_bytes(value).unwrap());
    }
    fn put_group(&mut self, address: AccountAddress, group: &ObjectGroupResource) {
        self.put(group_key(address), bcs::to_bytes(group).unwrap());
    }
    fn put_coin_info(&mut self, supply: Aggregator) {
        self.put_resource(
            AccountAddress::ONE,
            "0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>",
            &(b"Tao".to_vec(), b"TAO".to_vec(), 9u8, supply),
        );
    }
}

/// A valid pre-state: inline coin supply 17, inline fungible supply 23,
/// escrow 4 + 5 backed by a frozen untransferable holder store of 9.
struct Fixture {
    state: State,
    holder: ObjectGroupResource,
    metadata: ObjectGroupResource,
}

fn fixture() -> Fixture {
    let mut state = State(BTreeMap::new());
    state.put_resource(
        AccountAddress::ONE,
        "0x1::tao_deposit::Consumed",
        &Consumed {
            binding: BindingState::Bound {
                instance: vec![1; 32],
            },
            next_index: 2,
            cumulative_rao: 30,
            prefix_digest: vec![7; 32],
        },
    );
    state.put_resource(
        AccountAddress::ONE,
        "0x1::transaction_fee::StorageEscrow",
        &StorageEscrow {
            reserved: 4,
            earned: 5,
            holder: holder(),
            transfer_ref: AccountAddress::TEN,
        },
    );
    let mut holder_group = ObjectGroupResource::default();
    holder_group.group.insert(
        ObjectCoreResource::struct_tag(),
        bcs::to_bytes(&ObjectCoreResource::new(
            AccountAddress::ONE,
            false,
            EventHandle::new(EventKey::new(0, holder()), 0),
        ))
        .unwrap(),
    );
    holder_group
        .group
        .insert(tag("0x1::object::Untransferable"), vec![0]);
    holder_group.group.insert(
        FungibleStoreResource::struct_tag(),
        bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::TEN, 9, true)).unwrap(),
    );
    state.put_group(holder(), &holder_group);

    let mut metadata = ObjectGroupResource::default();
    metadata.group.insert(
        tag("0x1::coin::PairedCoinType"),
        bcs::to_bytes(&pair()).unwrap(),
    );
    metadata.group.insert(
        tag("0x1::coin::PairedFungibleAssetRefs"),
        bcs::to_bytes(&(
            Some(AccountAddress::TEN),
            None::<AccountAddress>,
            Some(AccountAddress::TEN),
        ))
        .unwrap(),
    );
    metadata.group.insert(
        tag("0x1::fungible_asset::Supply"),
        bcs::to_bytes(&(23u128, Some(u128::MAX))).unwrap(),
    );
    state.put_group(AccountAddress::TEN, &metadata);
    state.put_resource(
        AccountAddress::ONE,
        "0x1::coin::CoinConversionMap",
        &table(),
    );
    state.put(
        StateKey::table_item(&table(), &bcs::to_bytes(&pair()).unwrap()),
        bcs::to_bytes(&AccountAddress::TEN).unwrap(),
    );
    state.put_coin_info(Some((None, Some((17, u128::MAX)))));
    Fixture {
        state,
        holder: holder_group,
        metadata,
    }
}

impl Fixture {
    fn with_metadata(mut self, edit: impl FnOnce(&mut ObjectGroupResource)) -> State {
        edit(&mut self.metadata);
        self.state.put_group(AccountAddress::TEN, &self.metadata);
        self.state
    }
    fn with_holder(mut self, edit: impl FnOnce(&mut ObjectGroupResource)) -> State {
        edit(&mut self.holder);
        self.state.put_group(holder(), &self.holder);
        self.state
    }
}

fn store(balance: u64, frozen: bool) -> Vec<u8> {
    bcs::to_bytes(&FungibleStoreResource::new(
        AccountAddress::TEN,
        balance,
        frozen,
    ))
    .unwrap()
}
fn core(owner: AccountAddress, ungated: bool) -> Vec<u8> {
    bcs::to_bytes(&ObjectCoreResource::new(
        owner,
        ungated,
        EventHandle::new(EventKey::new(0, holder()), 0),
    ))
    .unwrap()
}

#[test]
fn valid_state_reads_total_supply_and_escrow() {
    let accounting = read(&fixture().state).unwrap();
    assert_eq!(accounting.supply, 40);
    assert_eq!(accounting.holding, 9);
    assert_eq!(accounting.escrow.reserved, 4);
    assert_eq!(accounting.escrow.earned, 5);
    assert_eq!(accounting.consumed.next_index, 2);
}

#[test]
fn aggregator_backed_coin_supply_is_read_from_its_cell() {
    let mut state = fixture().state;
    state.put_coin_info(Some((
        Some((AccountAddress::ONE, AccountAddress::TEN, u128::MAX)),
        None,
    )));
    state.put(
        StateKey::table_item(
            &TableHandle(AccountAddress::ONE),
            AccountAddress::TEN.as_ref(),
        ),
        bcs::to_bytes(&17u128).unwrap(),
    );
    assert_eq!(read(&state).unwrap().supply, 40);
    state.0.remove(&StateKey::table_item(
        &TableHandle(AccountAddress::ONE),
        AccountAddress::TEN.as_ref(),
    ));
    assert!(read(&state).is_err(), "missing aggregator cell");
}

#[test]
fn ambiguous_or_untracked_coin_supply_is_rejected() {
    for supply in [
        None,
        Some((None, None)),
        Some((
            Some((AccountAddress::ONE, AccountAddress::TEN, u128::MAX)),
            Some((17, u128::MAX)),
        )),
    ] {
        let mut state = fixture().state;
        state.put_coin_info(supply);
        assert!(read(&state).is_err());
    }
}

#[test]
fn wrong_pairing_is_rejected() {
    let mut state = fixture().state;
    state.put(
        StateKey::table_item(&table(), &bcs::to_bytes(&pair()).unwrap()),
        bcs::to_bytes(&AccountAddress::ONE).unwrap(),
    );
    assert!(read(&state).is_err(), "wrong reverse pairing");

    let wrong = TypeInfoResource {
        module_name: b"wrong".to_vec(),
        ..pair()
    };
    let state = fixture().with_metadata(|g| {
        g.group.insert(
            tag("0x1::coin::PairedCoinType"),
            bcs::to_bytes(&wrong).unwrap(),
        );
    });
    assert!(read(&state).is_err(), "wrong paired coin type");

    for refs in [
        (None, None, Some(AccountAddress::TEN)),
        (
            Some(AccountAddress::TEN),
            Some(AccountAddress::TEN),
            Some(AccountAddress::TEN),
        ),
        (Some(AccountAddress::TEN), None, None),
    ] {
        let state = fixture().with_metadata(|g| {
            g.group.insert(
                tag("0x1::coin::PairedFungibleAssetRefs"),
                bcs::to_bytes(&refs).unwrap(),
            );
        });
        assert!(read(&state).is_err(), "unexpected capability custody");
    }
}

#[test]
fn fungible_supply_must_be_inline_bounded_and_hook_free() {
    let supply = |current: u128, max: Option<u128>| {
        fixture().with_metadata(move |g| {
            g.group.insert(
                tag("0x1::fungible_asset::Supply"),
                bcs::to_bytes(&(current, max)).unwrap(),
            );
        })
    };
    assert_eq!(read(&supply(23, Some(23))).unwrap().supply, 40);
    assert!(read(&supply(24, Some(23))).is_err(), "current above max");

    let concurrent = fixture().with_metadata(|g| {
        g.group
            .insert(tag("0x1::fungible_asset::ConcurrentSupply"), vec![]);
    });
    assert!(read(&concurrent).is_err(), "inline and concurrent supply");
    let only_concurrent = fixture().with_metadata(|g| {
        g.group.remove(&tag("0x1::fungible_asset::Supply"));
        g.group
            .insert(tag("0x1::fungible_asset::ConcurrentSupply"), vec![]);
    });
    assert!(read(&only_concurrent).is_err(), "concurrent supply only");
    let missing = fixture().with_metadata(|g| {
        g.group.remove(&tag("0x1::fungible_asset::Supply"));
    });
    assert!(read(&missing).is_err(), "no fungible supply");

    for hook in ["DeriveSupply", "DispatchFunctionStore"] {
        let state = fixture().with_metadata(|g| {
            g.group
                .insert(tag(&format!("0x1::fungible_asset::{hook}")), vec![]);
        });
        assert!(read(&state).is_err(), "{hook}");
    }
}

#[test]
fn total_supply_overflow_is_rejected() {
    let mut state = fixture().state;
    state.put_coin_info(Some((None, Some((u128::MAX, u128::MAX)))));
    assert!(read(&state).is_err());
}

#[test]
fn empty_or_garbage_metadata_group_is_rejected() {
    let mut state = fixture().state;
    state.put_group(AccountAddress::TEN, &ObjectGroupResource::default());
    assert!(read(&state).is_err(), "empty group");
    state.put(group_key(AccountAddress::TEN), vec![255]);
    assert!(read(&state).is_err(), "garbage group");
    let mut state = fixture().state;
    state.0.remove(&group_key(AccountAddress::TEN));
    assert!(read(&state).is_err(), "absent group");
}

#[test]
fn secondary_holder_requires_untransferable_frozen_plain_backed_store() {
    let marker = tag("0x1::object::Untransferable");
    let core_tag = ObjectCoreResource::struct_tag();
    let store_tag = FungibleStoreResource::struct_tag();

    let cases: Vec<ObjectMutationCase> = vec![
        (
            "missing marker",
            Box::new({
                let marker = marker.clone();
                move |g| {
                    g.group.remove(&marker);
                }
            }),
        ),
        (
            "wrong owner",
            Box::new({
                let core_tag = core_tag.clone();
                move |g| {
                    g.group.insert(core_tag, core(AccountAddress::TEN, false));
                }
            }),
        ),
        (
            "ungated transfer",
            Box::new({
                let core_tag = core_tag.clone();
                move |g| {
                    g.group.insert(core_tag, core(AccountAddress::ONE, true));
                }
            }),
        ),
        (
            "missing object core",
            Box::new({
                let core_tag = core_tag.clone();
                move |g| {
                    g.group.remove(&core_tag);
                }
            }),
        ),
        (
            "unfrozen store",
            Box::new({
                let store_tag = store_tag.clone();
                move |g| {
                    g.group.insert(store_tag, store(9, false));
                }
            }),
        ),
        (
            "wrong metadata",
            Box::new({
                let store_tag = store_tag.clone();
                move |g| {
                    g.group.insert(
                        store_tag,
                        bcs::to_bytes(&FungibleStoreResource::new(AccountAddress::ONE, 9, true))
                            .unwrap(),
                    );
                }
            }),
        ),
        (
            "missing store",
            Box::new({
                let store_tag = store_tag.clone();
                move |g| {
                    g.group.remove(&store_tag);
                }
            }),
        ),
        (
            "concurrent balance",
            Box::new(|g| {
                g.group.insert(
                    tag("0x1::fungible_asset::ConcurrentFungibleBalance"),
                    vec![],
                );
            }),
        ),
        (
            "balance below escrow",
            Box::new({
                let store_tag = store_tag.clone();
                move |g| {
                    g.group.insert(store_tag, store(8, true));
                }
            }),
        ),
        (
            "balance above escrow",
            Box::new({
                let store_tag = store_tag.clone();
                move |g| {
                    g.group.insert(store_tag, store(10, true));
                }
            }),
        ),
    ];
    for (name, edit) in cases {
        assert!(read(&fixture().with_holder(edit)).is_err(), "{name}");
    }
}

#[test]
fn secondary_holder_garbage_or_absent_group_is_rejected() {
    let mut state = fixture().state;
    state.put(group_key(holder()), vec![255]);
    assert!(read(&state).is_err());
    state.0.remove(&group_key(holder()));
    assert!(read(&state).is_err());
}

#[test]
fn escrow_authority_must_match_the_fixed_holder_and_transfer_ref() {
    for (holder_address, transfer_ref) in [
        (AccountAddress::ONE, AccountAddress::TEN),
        (holder(), AccountAddress::ONE),
    ] {
        let mut state = fixture().state;
        state.put_resource(
            AccountAddress::ONE,
            "0x1::transaction_fee::StorageEscrow",
            &StorageEscrow {
                reserved: 4,
                earned: 5,
                holder: holder_address,
                transfer_ref,
            },
        );
        assert!(read(&state).is_err());
    }
    let mut state = fixture().state;
    state.0.remove(
        &StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::transaction_fee::StorageEscrow".parse().unwrap(),
        )
        .unwrap(),
    );
    assert!(read(&state).is_err(), "missing escrow resource");
}

#[test]
fn deposit_prefix_digest_must_be_32_bytes() {
    let mut state = fixture().state;
    state.put_resource(
        AccountAddress::ONE,
        "0x1::tao_deposit::Consumed",
        &Consumed {
            binding: BindingState::Unbound,
            next_index: 0,
            cumulative_rao: 0,
            prefix_digest: vec![0; 31],
        },
    );
    assert!(read(&state).is_err());
}
