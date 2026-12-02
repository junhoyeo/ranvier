//! Run only the pinned regular-sequence, single-payer Move prologue. No signer is returned.
#![cfg_attr(target_os = "zkvm", no_main)]
#[rustfmt::skip]
#[path="upstream/as_move_value.rs"]
mod as_move_value;
#[rustfmt::skip]
#[path="upstream/permissioned_signer.rs"]
mod permissioned_signer;
#[allow(dead_code, unused_imports)]
#[rustfmt::skip]
#[path="upstream/prod_configs.rs"]
mod prod_configs;
use aptos_native_interface::SafeNativeBuilder;
use as_move_value::AsMoveValue;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{ModuleId, StructTag},
    transaction_argument::TransactionArgument,
    value::{MoveStruct, MoveValue},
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
use move_vm_types::gas::UnmeteredGasMeter;
use ranvier_authenticated_module_read::StateReadWitness;
use ranvier_authenticated_signer_gas::check_legacy_preliminary_gas;
use ranvier_object_native::object;
use ranvier_signed_account_precheck::{
    apt_fee::check_apt_fee, precheck_script_context, PrecheckedScript,
};
use ranvier_signer_native_factory::{signer_natives, verified_config};
use ranvier_sp1_move_core_session::{
    authenticated_link::VerifiedCatalog,
    payment_state::{PaymentResolver, Witnesses},
};
use serde::{Deserialize, Serialize};

// BCS of byte records, so no amounts, claimed address, clock, feature flags or signer are separately supplied.
#[derive(Deserialize)]
struct Inputs<'a> {
    signed: &'a [u8],
    account: &'a [u8],
    chain: &'a [u8],
    clock: &'a [u8],
    factory: &'a [u8],
    approved: &'a [u8],
    fee_group: &'a [u8],
    modules: &'a [u8],
}

fn present(encoded: &[u8]) -> StateReadWitness {
    let (value, siblings) = bcs::from_bytes(encoded).expect("inclusion witness");
    StateReadWitness::Present(value, siblings)
}
fn resource(name: &str) -> StructTag {
    name.parse().unwrap()
}

// Same Move argument encodings and order as aptos_vm::transaction_validation::run_script_prologue.
// Only this private call receives the signer, after signature/account and preliminary gas checks.
fn prologue_args(tx: &PrecheckedScript) -> Vec<Vec<u8>> {
    let values = [
        MoveValue::Signer(tx.sender),
        Some(tx.authentication_key.to_vec()).as_move_value(),
        MoveValue::Struct(MoveStruct::RuntimeVariant(
            1,
            vec![MoveValue::U64(tx.sequence_number)],
        )),
        MoveValue::vector_address(vec![]),
        MoveValue::Vector(vec![]),
        MoveValue::U64(tx.gas_unit_price),
        MoveValue::U64(tx.max_gas_amount),
        MoveValue::U64(tx.expiration_timestamp_secs),
        MoveValue::U8(tx.chain_id),
        MoveValue::Bool(false),
    ];
    values
        .into_iter()
        .map(|v| v.simple_serialize().expect("prologue argument BCS"))
        .collect()
}

#[derive(Serialize)]
struct Report {
    domain: [u8; 8],
    parent_root: [u8; 32],
    signed_sha3: [u8; 32],
    sender: AccountAddress,
    sequence: u64,
    raw_transaction_bytes: u64,
    gas_feature_version: u64,
    max_gas_units: u64,
    gas_unit_price: u64,
    minimum_gas_units: u64,
    maximum_fee: u64,
    proven_balance: u64,
}

fn run(root: [u8; 32], encoded: &[u8]) -> Vec<u8> {
    let i: Inputs = bcs::from_bytes(encoded).expect("input BCS");
    let tx = precheck_script_context(&root, i.signed, i.account, i.chain, i.clock)
        .expect("signed account/chain/clock");
    assert_eq!(
        tx.script.code,
        include_bytes!("../../move-core-session/fixture/payment-loader/agent_pay.mv").as_slice(),
        "unsupported script"
    );
    assert!(
        tx.script.ty_args.is_empty()
            && matches!(
                tx.script.args.as_slice(),
                [
                    TransactionArgument::Address(_),
                    TransactionArgument::U64(_),
                    TransactionArgument::U64(_),
                    TransactionArgument::Address(_),
                    TransactionArgument::U64(_),
                    TransactionArgument::U8Vector(_)
                ]
            ),
        "unsupported payment arguments"
    );
    let (gas, features, _, _, _): (&[u8], &[u8], &[u8], &[u8], &[u8]) =
        bcs::from_bytes(i.factory).unwrap();
    let preliminary =
        check_legacy_preliminary_gas(&tx, gas, i.approved).expect("preliminary gas check");
    let features_w = present(features);
    let group: StateReadWitness = bcs::from_bytes(i.fee_group).expect("ObjectGroup witness");
    let fee = check_apt_fee(&tx, &features_w, &group).expect("fee coverage");
    let config = verified_config(root, i.factory);
    assert!(
        (config.features.is_account_abstraction_enabled()
            || config.features.is_derivable_account_abstraction_enabled())
            && config.features.is_transaction_payload_v2_enabled(),
        "unsupported prologue selection"
    );
    let vm_config = prod_configs::aptos_prod_vm_config(
        config.version,
        &config.features,
        &config.timed,
        prod_configs::aptos_prod_ty_builder(config.version, &config.params),
    );
    let delayed = config.features.is_aggregator_v2_delayed_fields_enabled();
    let mut native_builder = SafeNativeBuilder::new(
        config.version,
        config.params.natives,
        config.params.vm.misc,
        config.timed,
        config.features,
        None,
    );
    let mut natives = signer_natives(&mut native_builder);
    natives.extend(make_table_from_iter(
        AccountAddress::ONE,
        permissioned_signer::make_all(&native_builder)
            .map(|(n, f)| ("permissioned_signer".to_owned(), n, f))
            .chain(object::make_all(&native_builder).map(|(n, f)| ("object".to_owned(), n, f))),
    ));
    let mut env = RuntimeEnvironment::new_with_config(natives, vm_config);
    if delayed {
        env.enable_delayed_field_optimization();
    }
    let mut storage = InMemoryStorage::new_with_runtime_environment(env);
    let catalog =
        VerifiedCatalog::from_module_witnesses(root, i.modules).expect("authenticated modules");
    for (id, blob) in catalog.modules() {
        storage.add_module_bytes(id.address(), id.name(), blob.to_vec().into());
    }
    let mut rows = Witnesses::default();
    for (addr, name, w) in [
        (tx.sender, "0x1::account::Account", present(i.account)),
        (AccountAddress::ONE, "0x1::features::Features", features_w),
        (
            AccountAddress::ONE,
            "0x1::chain_id::ChainId",
            bcs::from_bytes(i.chain).unwrap(),
        ),
        (
            AccountAddress::ONE,
            "0x1::timestamp::CurrentTimeMicroseconds",
            bcs::from_bytes(i.clock).unwrap(),
        ),
    ] {
        rows.resources.insert((addr, resource(name)), w);
    }
    rows.resources.insert(
        (
            AccountAddress::ONE,
            resource("0x1::gas_schedule::GasScheduleV2"),
        ),
        present(gas),
    );
    rows.resources.insert(
        (fee.store.address(), resource("0x1::object::ObjectGroup")),
        group,
    );
    let resolver = PaymentResolver::new(&catalog, rows).expect("resource resolver");
    let modules = storage.as_unsync_module_storage();
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let mut cache = TransactionDataCache::empty();
    let mut extensions = NativeContextExtensions::default();
    extensions.add(object::NativeObjectContext::default());
    // Exactly the system prologue's upstream meter, not the user payload meter.
    let mut meter = UnmeteredGasMeter;
    let modid = ModuleId::new(
        AccountAddress::ONE,
        ident_str!("transaction_validation").to_owned(),
    );
    let result = dispatch_loader!(&modules, loader, {
        let func = loader
            .load_instantiated_function(
                &LegacyLoaderConfig::unmetered(),
                &mut meter,
                &mut context,
                &modid,
                ident_str!("unified_prologue_v2"),
                &[],
            )
            .expect("prologue load");
        MoveVM::execute_loaded_function(
            func,
            prologue_args(&tx),
            &mut MoveVmDataCacheAdapter::new(&mut cache, &resolver, &loader),
            &mut meter,
            &mut context,
            &mut extensions,
            &loader,
        )
    })
    .expect("Move unified_prologue_v2");
    assert!(result.return_values.is_empty() && result.mutable_reference_outputs.is_empty());
    assert!(
        cache
            .into_effects(&modules)
            .expect("prologue effects")
            .accounts()
            .is_empty(),
        "unexpected prologue writes"
    );
    bcs::to_bytes(&Report {
        domain: *b"RVPRLG01",
        parent_root: root,
        signed_sha3: tx.signed_bcs_sha3,
        sender: tx.sender,
        sequence: tx.sequence_number,
        raw_transaction_bytes: tx.raw_transaction_size,
        gas_feature_version: preliminary.gas_feature_version,
        max_gas_units: tx.max_gas_amount,
        gas_unit_price: tx.gas_unit_price,
        minimum_gas_units: preliminary.minimum_gas_units,
        maximum_fee: fee.maximum_fee,
        proven_balance: fee.balance,
    })
    .unwrap()
}
#[cfg(target_os = "zkvm")]
sp1_zkvm::entrypoint!(main);
#[cfg(target_os = "zkvm")]
pub fn main() {
    let root = sp1_zkvm::io::read_vec().try_into().expect("parent root");
    let input = sp1_zkvm::io::read_vec();
    sp1_zkvm::io::commit_slice(&run(root, &input));
}
#[cfg(not(target_os = "zkvm"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::{env, fs, io::Write};
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err("usage: signed-transaction-prologue ROOT INPUT NEW_REPORT".into());
    }
    let root = fs::read(&args[0])?.try_into().map_err(|_| "32-byte root")?;
    let report = run(root, &fs::read(&args[1])?);
    fs::File::create_new(&args[2])?.write_all(&report)?;
    Ok(())
}
