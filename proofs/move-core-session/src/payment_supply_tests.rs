//! Persisted reads required after the signed payment reaches coin conversion. No write simulation.
use super::*;
use move_core_types::{
    transaction_argument::TransactionArgument,
    value::{IdentifierMappingKind, MoveStructLayout},
};
use ranvier_authenticated_module_read::VerifiedResourceGroup;
use ranvier_signed_account_precheck::{apt_fee::primary_apt_store, precheck_signed_script};

const ROOT: [u8; 32] = *include_bytes!("../fixture/payment-loader/parent-root.bin");
const GROUP: &str = "0x1::object::ObjectGroup";
const COIN_INFO: &str = "0x1::coin::CoinInfo<0x1::aptos_coin::AptosCoin>";
const SCHEDULE: &str = "0x1::gas_schedule::GasScheduleV2";

fn code() -> VerifiedCatalog<'static> {
    let mut code = VerifiedCatalog::new(ROOT);
    for (id, bytes) in [
        (
            "0x1::coin",
            include_bytes!("../fixture/payment-supply/coin-module.bcs").as_slice(),
        ),
        (
            "0x1::fungible_asset",
            include_bytes!("../fixture/group-loader/fungible-asset-module.bcs").as_slice(),
        ),
    ] {
        let (value, siblings): (&[u8], Vec<[u8; 32]>) = bcs::from_bytes(bytes).unwrap();
        code.insert(id.parse().unwrap(), value, &siblings).unwrap();
    }
    code
}

#[derive(Deserialize)]
struct CoinInfo {
    name: String,
    symbol: String,
    decimals: u8,
    supply: Option<OptionalAggregator>,
}
#[derive(Deserialize)]
struct OptionalAggregator {
    aggregator: Option<(AccountAddress, AccountAddress, u128)>,
    integer: Option<(u128, u128)>,
}

#[test]
fn signed_payment_opens_v1_supply_and_recipient_store() {
    let signed = include_bytes!("../../signed-account-precheck/fixtures/agent_pay.signed.bcs");
    let account = include_bytes!("../../authenticated-module-read/fixture/account-read.bcs");
    let tx = precheck_signed_script(&ROOT, signed, account).unwrap();
    assert_eq!(
        tx.script.code.as_slice(),
        include_bytes!("../fixture/payment-loader/agent_pay.mv")
    );
    let [_, _, _, TransactionArgument::Address(recipient), TransactionArgument::U64(amount), _] =
        tx.script.args.as_slice()
    else {
        panic!("unexpected agent_pay args")
    };
    assert_eq!(*amount, 17);
    let store = primary_apt_store(recipient);
    let catalog = code();
    let mut w = Witnesses::default();
    for (owner, tag, bytes) in [
        (
            AccountAddress::ONE,
            COIN_INFO,
            include_bytes!("../fixture/payment-supply/coin-info.bcs").as_slice(),
        ),
        (
            AccountAddress::ONE,
            SCHEDULE,
            include_bytes!("../fixture/group-loader/gas-schedule-v2.bcs").as_slice(),
        ),
        (
            store,
            GROUP,
            include_bytes!("../fixture/payment-supply/recipient-group.bcs").as_slice(),
        ),
        (
            AccountAddress::TEN,
            GROUP,
            include_bytes!("../fixture/group-loader/apt-metadata-group.bcs").as_slice(),
        ),
    ] {
        w.resources.insert(
            (owner, tag.parse().unwrap()),
            bcs::from_bytes(bytes).unwrap(),
        );
    }
    // Directory labels locate proofs only. The actual request below derives both V1 identifiers from CoinInfo.
    let handle: AccountAddress =
        "0x1b854694ae746cdbd8d44186ca4929b2b337df21d1c74633be19b2710552fdca"
            .parse()
            .unwrap();
    let row: AccountAddress = "0x0619dc29a0aac8fa146714058e8dd6d2d0f3bdf5f6331907bf91f3acd81e6935"
        .parse()
        .unwrap();
    w.tables.insert(
        (handle, row.to_vec()),
        bcs::from_bytes(include_bytes!("../fixture/payment-supply/v1-supply.bcs")).unwrap(),
    );
    let view = PaymentResolver::new(&catalog, w).unwrap();
    let get = |owner: &AccountAddress, tag: &str| {
        let tag: StructTag = tag.parse().unwrap();
        let md = &view.modules[&tag.module_id()].metadata;
        view.get_resource_bytes_with_metadata_and_layout(owner, &tag, md, None)
            .unwrap()
            .0
    };
    let info: CoinInfo = bcs::from_bytes(&get(&AccountAddress::ONE, COIN_INFO).unwrap()).unwrap();
    assert_eq!(
        (info.name.as_str(), info.symbol.as_str(), info.decimals),
        ("Aptos Coin", "APT", 8)
    );
    let supply = info.supply.unwrap();
    assert!(supply.integer.is_none());
    let (handle, row, limit) = supply.aggregator.unwrap();
    assert_eq!(limit, u128::MAX);
    let data = view
        .resolve_table_entry_bytes_with_layout(&TableHandle(handle), row.as_ref(), None)
        .unwrap()
        .unwrap();
    assert_eq!(bcs::from_bytes::<u128>(&data).unwrap(), 100000166);

    let pair = get(&AccountAddress::TEN, "0x1::coin::PairedCoinType").unwrap();
    assert_eq!(
        bcs::from_bytes::<(AccountAddress, String, String)>(&pair).unwrap(),
        (AccountAddress::ONE, "aptos_coin".into(), "AptosCoin".into())
    );
    let data = get(&store, "0x1::fungible_asset::FungibleStore").unwrap();
    assert_eq!(
        bcs::from_bytes::<(AccountAddress, u64, bool)>(&data).unwrap(),
        (AccountAddress::TEN, 1000000017, false)
    );
}

#[test]
fn committed_concurrent_supply_is_not_a_vm_delayed_field_identifier() {
    let w = bcs::from_bytes(include_bytes!(
        "../fixture/group-loader/apt-metadata-group.bcs"
    ))
    .unwrap();
    let group_tag = GROUP.parse().unwrap();
    let addr = AccountAddress::TEN;
    let group = VerifiedResourceGroup::read(&ROOT, &addr, &group_tag, Some(&w)).unwrap();
    let concurrent: StructTag = "0x1::fungible_asset::ConcurrentSupply".parse().unwrap();
    assert_eq!(
        bcs::from_bytes::<(u128, u128)>(group.member(&concurrent).unwrap()).unwrap(),
        (18446744073708746249, u128::MAX)
    );
    assert!(group
        .member(&"0x1::fungible_asset::Supply".parse().unwrap())
        .is_none());
    let catalog = code();
    let mut witnesses = Witnesses::default();
    witnesses.resources.insert((addr, group_tag), w);
    witnesses.resources.insert(
        (AccountAddress::ONE, SCHEDULE.parse().unwrap()),
        bcs::from_bytes(include_bytes!(
            "../fixture/group-loader/gas-schedule-v2.bcs"
        ))
        .unwrap(),
    );
    let view = PaymentResolver::new(&catalog, witnesses).unwrap();
    // The pinned converter marks *only the first field* of Aggregator<u128> as native.
    let aggregator = MoveTypeLayout::Struct(MoveStructLayout::new(vec![
        MoveTypeLayout::Native(
            IdentifierMappingKind::Aggregator,
            Box::new(MoveTypeLayout::U128),
        ),
        MoveTypeLayout::U128,
    ]));
    let layout = MoveTypeLayout::Struct(MoveStructLayout::new(vec![aggregator]));
    let md = &view.modules[&concurrent.module_id()].metadata;
    assert!(view
        .get_resource_bytes_with_metadata_and_layout(&addr, &concurrent, md, Some(&layout))
        .is_err());
}
