//! Execute only the unchanged optional_aggregator::sub on a proven CoinInfo supply.
#![cfg_attr(target_os = "zkvm", no_main)]
#[allow(dead_code,unused_imports)] #[rustfmt::skip]
#[path="../../../transaction-prologue/src/upstream/prod_configs.rs"] mod prod_configs;
use aptos_native_interface::SafeNativeBuilder;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{ModuleId, StructTag},
    transaction_argument::TransactionArgument,
};
use move_vm_runtime::{
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    move_vm::MoveVM,
    native_extensions::NativeContextExtensions,
    native_functions::make_table_from_iter,
    AsUnsyncModuleStorage, InstantiatedFunctionLoader, LegacyLoaderConfig, RuntimeEnvironment,
};
use move_vm_test_utils::InMemoryStorage;
use ranvier_aggregator_v1_native::{
    aggregator, AggregatorChangeV1, NativeAggregatorContext, SignedU128, SupplyResolver,
    TAggregatorV1View, UnsupportedDelayedFields,
};
use ranvier_authenticated_module_read::{verify_state_read, ReadKey, StateReadWitness};
use ranvier_legacy_production_meter::{fresh_meter, AptosGasMeter, GasAlgebra};
use ranvier_pinned_state_row::{StateKey, TableHandle};
use ranvier_signed_account_precheck::precheck_script_context;
use ranvier_sp1_move_core_session::{
    authenticated_link::VerifiedCatalog,
    payment_state::{PaymentResolver, Witnesses},
};
use ranvier_table_native::{sequence_script_session_hash, SessionPhase};
use serde::Deserialize;
#[derive(Deserialize)]
struct Inputs<'a> {
    signed: &'a [u8],
    account: &'a [u8],
    chain: &'a [u8],
    clock: &'a [u8],
    factory: &'a [u8],
    approved: &'a [u8],
    _group: &'a [u8],
    modules: &'a [u8],
}
// Complete BCS layouts of CoinInfo<APT> and OptionalAggregator from the pinned framework.
type OptionalAggregator = (
    Option<(AccountAddress, AccountAddress, u128)>,
    Option<(u128, u128)>,
);
type CoinInfo = (Vec<u8>, Vec<u8>, u8, Option<OptionalAggregator>);
fn run(root: [u8; 32], inputs: &[u8], coin_w: &[u8], cell_w: &[u8]) -> Vec<u8> {
    let i: Inputs = bcs::from_bytes(inputs).unwrap();
    let tx = precheck_script_context(&root, i.signed, i.account, i.chain, i.clock).unwrap();
    assert_eq!(
        &tx.script.code[..],
        include_bytes!("../../../move-core-session/fixture/payment-loader/agent_pay.mv")
    );
    assert!(tx.script.ty_args.is_empty());
    let [TransactionArgument::Address(_), TransactionArgument::U64(_), TransactionArgument::U64(_), TransactionArgument::Address(_), TransactionArgument::U64(amount), TransactionArgument::U8Vector(_)] =
        &tx.script.args[..]
    else {
        panic!("unsupported payment arguments")
    };
    let (gas, features, _, _, _): (&[u8], &[u8], &[u8], &[u8], &[u8]) =
        bcs::from_bytes(i.factory).unwrap();
    let (mut meter, _) = fresh_meter(&tx, gas, i.approved, features).unwrap();
    let config = ranvier_signer_native_factory::verified_config(root, i.factory);
    let vm_config = prod_configs::aptos_prod_vm_config(
        config.version,
        &config.features,
        &config.timed,
        prod_configs::aptos_prod_ty_builder(config.version, &config.params),
    );
    let delayed = config.features.is_aggregator_v2_delayed_fields_enabled();
    let builder = SafeNativeBuilder::new(
        config.version,
        config.params.natives,
        config.params.vm.misc,
        config.timed,
        config.features,
        None,
    );
    let table = make_table_from_iter(
        AccountAddress::ONE,
        aggregator::make_all(&builder).map(|(name, f)| ("aggregator".to_owned(), name, f)),
    );
    let mut env = RuntimeEnvironment::new_with_config(table, vm_config);
    if delayed {
        env.enable_delayed_field_optimization();
    }
    let catalog = VerifiedCatalog::from_module_witnesses(root, i.modules).unwrap();
    let mut store = InMemoryStorage::new_with_runtime_environment(env);
    for (id, blob) in catalog.modules() {
        store.add_module_bytes(id.address(), id.name(), blob.to_vec().into());
    }
    let coin_tag: StructTag = "0x1::coin::CoinInfo<0x1::aptos_coin::AptosCoin>"
        .parse()
        .unwrap();
    let witness: StateReadWitness = bcs::from_bytes(coin_w).unwrap();
    let bytes = verify_state_read(
        &root,
        ReadKey::Resource(&AccountAddress::ONE, &coin_tag),
        Some(&witness),
    )
    .unwrap()
    .unwrap();
    let (_, _, _, Some(supply)): CoinInfo = bcs::from_bytes(bytes).unwrap() else {
        panic!("missing supply")
    };
    let (Some((h, k, limit)), None) = supply else {
        panic!("requires V1 supply")
    };
    let expected = StateKey::table_item(&TableHandle(h), k.as_ref());
    let hash = sequence_script_session_hash(
        SessionPhase::Txn,
        tx.sender,
        tx.sequence_number,
        &tx.script.code,
    );
    let resolver = SupplyResolver::new(root, Some(cell_w));
    let mut ext = NativeContextExtensions::default();
    ext.add(NativeAggregatorContext::new(
        hash,
        &resolver,
        delayed,
        &UnsupportedDelayedFields,
    ));
    let mut cache = TransactionDataCache::empty();
    let data = PaymentResolver::new(&catalog, Witnesses::default()).unwrap();
    let modules = store.as_unsync_module_storage();
    let traversal = TraversalStorage::new();
    let mut ctx = TraversalContext::new(&traversal);
    let id = ModuleId::new(
        AccountAddress::ONE,
        ident_str!("optional_aggregator").to_owned(),
    );
    let arg = bcs::to_bytes(&supply).unwrap();
    let out = dispatch_loader!(&modules, loader, {
        let f = loader
            .load_instantiated_function(
                &LegacyLoaderConfig {
                    charge_for_dependencies: true,
                    charge_for_ty_tag_dependencies: true,
                },
                &mut meter,
                &mut ctx,
                &id,
                ident_str!("sub"),
                &[],
            )
            .unwrap();
        MoveVM::execute_loaded_function(
            f,
            vec![arg.clone(), bcs::to_bytes(&u128::from(*amount)).unwrap()],
            &mut MoveVmDataCacheAdapter::new(&mut cache, &data, &loader),
            &mut meter,
            &mut ctx,
            &mut ext,
            &loader,
        )
    })
    .unwrap();
    assert!(out.return_values.is_empty());
    let [(0, buf, _)] = &out.mutable_reference_outputs[..] else {
        panic!("expected one mutable reference")
    };
    assert_eq!(buf, &arg);
    assert!(cache.into_effects(&modules).unwrap().accounts().is_empty());
    meter.algebra().check_consistency().unwrap();
    let changes = ext
        .remove::<NativeAggregatorContext>()
        .into_change_set()
        .unwrap();
    assert!(
        changes.delayed_field_changes.is_empty()
            && changes.reads_needing_exchange.is_empty()
            && changes.group_reads_needing_exchange.is_empty()
    );
    let mut deltas = changes.aggregator_v1_changes.into_iter();
    let (key, AggregatorChangeV1::Merge(delta)) = deltas.next().unwrap() else {
        panic!("expected delta")
    };
    assert!(deltas.next().is_none());
    assert_eq!(key, expected);
    let (SignedU128::Negative(n), history, max) = delta.into_inner() else {
        panic!("not a negative delta")
    };
    assert_eq!((n, max), (u128::from(*amount), limit));
    let op = resolver
        .try_convert_aggregator_v1_delta_into_write_op(&key, &delta)
        .unwrap();
    let before = resolver
        .get_aggregator_v1_state_value(&key)
        .unwrap()
        .unwrap();
    let after = op.as_state_value_opt().unwrap();
    bcs::to_bytes(&(
        b"RVAGGV01",
        root,
        key.encoded(),
        n,
        max,
        history.min_achieved_negative_delta,
        history.max_achieved_positive_delta,
        history.min_overflow_positive_delta,
        history.max_underflow_negative_delta,
        &before,
        after,
        &op,
    ))
    .unwrap()
}
#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec().try_into().unwrap();
    let input = sp1_zkvm::io::read_vec();
    let coin = sp1_zkvm::io::read_vec();
    let cell = sp1_zkvm::io::read_vec();
    sp1_zkvm::io::commit_slice(&run(root, &input, &coin, &cell));
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{fs, io::Write};
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [root, input, coin, cell, out] = args.as_slice() else {
        return Err("expected ROOT INPUTS COININFO_OPENING CELL_OPENING NEW_REPORT".into());
    };
    let bytes = run(
        fs::read(root)?.try_into().expect("32-byte root"),
        &fs::read(input)?,
        &fs::read(coin)?,
        &fs::read(cell)?,
    );
    fs::File::create_new(out)?.write_all(&bytes)?;
    Ok(())
}
