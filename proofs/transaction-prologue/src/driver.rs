//! Run only the pinned regular-sequence, single-payer Move prologue. No signer is returned.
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
use crate::abort_cleanup;
use aptos_gas_algebra::Gas;
use aptos_native_interface::SafeNativeBuilder;
use as_move_value::AsMoveValue;
use ranvier_aggregator_v1_native::{
    aggregator, AggregatorChangeV1, NativeAggregatorContext, SupplyResolver, TAggregatorV1View,
    UnsupportedDelayedFields,
};
use ranvier_legacy_production_meter::{fresh_meter, AptosGasMeter, GasAlgebra};
use ranvier_table_native::{
    sequence_script_session_hash, table_natives, NativeTableContext, SessionPhase,
};
#[derive(serde::Serialize)]
enum BodyOutcome {
    MoveAbort {
        id: ModuleId,
        code: u64,
    },
    Returned {
        resource_writes: u64,
        created_tables: u64,
        removed_tables: u64,
        table_writes: u64,
    },
}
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
    AsFunctionValueExtension, AsUnsyncCodeStorage, InstantiatedFunctionLoader, LegacyLoaderConfig,
    RuntimeEnvironment, ScriptLoader,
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

#[derive(Clone, Copy)]
pub enum Stage<'a> {
    Prologue,
    PaymentBody(&'a [u8], &'a [u8]),
    AbortFee(&'a [u8]),
    FailureEpilogue(&'a [u8]),
}

pub fn run(root: [u8; 32], encoded: &[u8], stage: Stage<'_>) -> Vec<u8> {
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
    // Initialize before system validation, as AptosVM does. Legacy signature auth is not a metered Move call.
    let payload_meter = match stage {
        Stage::Prologue => None,
        _ => Some(
            fresh_meter(&tx, gas, i.approved, features)
                .expect("production meter")
                .0,
        ),
    };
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
    let emit_fee = config.features.is_emit_fee_statement_enabled();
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
    if !matches!(stage, Stage::Prologue) {
        natives.extend(table_natives(AccountAddress::ONE, &mut native_builder));
        if matches!(stage, Stage::PaymentBody(_, _)) {
            natives.extend(make_table_from_iter(
                AccountAddress::ONE,
                aggregator::make_all(&native_builder)
                    .map(|(name, f)| ("aggregator".to_owned(), name, f)),
            ));
        }
        // chain_id_internal needs a full NativeTransactionContext; do not register it without that context.
        natives.extend(make_table_from_iter(
            AccountAddress::ONE,
            ranvier_type_info_native::type_info::make_all(&native_builder)
                .filter(|(name, _)| name == "type_of" || name == "type_name")
                .map(|(name, f)| ("type_info".to_owned(), name, f)),
        ));
    }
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
    // At gas version 43 Aptos flushes the user resource cache and releases group size accounting
    // after the prologue. Preserve the code storage & traversal, but rebuild the read-only resolver.
    let proven_system_rows = bcs::to_bytes(&rows).unwrap();
    let resolver = PaymentResolver::new(&catalog, rows).expect("resource resolver");
    let modules = storage.as_unsync_code_storage();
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
    let system_args = prologue_args(&tx);
    let serialized_sender = system_args[0].clone();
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
            system_args,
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
    if let Stage::PaymentBody(payload_rows, _)
    | Stage::AbortFee(payload_rows)
    | Stage::FailureEpilogue(payload_rows) = stage
    {
        let mut meter = payload_meter.expect("meter constructed before validation");
        // The validated fixture took the AA-enabled branch. Non-abstract validation spent 0 user gas.
        let cap = meter.vm_gas_params().txn.max_aa_gas;
        let max: Gas = tx.max_gas_amount.into();
        if cap < max {
            meter
                .inject_balance(max.checked_sub(cap).unwrap())
                .expect("post-validation gas injection");
        }
        assert_eq!(
            u64::from(meter.balance()),
            tx.max_gas_amount,
            "legacy authentication unexpectedly consumed user gas"
        );
        meter
            .charge_intrinsic_gas_for_transaction(tx.raw_transaction_size.into())
            .expect("intrinsic gas");
        let mut rows: Witnesses = bcs::from_bytes(&proven_system_rows).unwrap();
        let user: Witnesses = bcs::from_bytes(payload_rows).expect("user state witness directory");
        for (k, v) in user.resources {
            assert!(
                rows.resources.insert(k, v).is_none(),
                "duplicate resource witness"
            );
        }
        for (k, v) in user.tables {
            assert!(
                rows.tables.insert(k, v).is_none(),
                "duplicate table witness"
            );
        }
        let epilogue_rows =
            matches!(stage, Stage::FailureEpilogue(_)).then(|| bcs::to_bytes(&rows).unwrap());
        let resolver = PaymentResolver::new(&catalog, rows).expect("user state resolver");
        let mut cache = TransactionDataCache::empty();
        let v1 = match stage {
            Stage::PaymentBody(_, witness) => Some(SupplyResolver::new(
                root,
                (!witness.is_empty()).then_some(witness),
            )),
            _ => None,
        };
        let delayed_resolver = UnsupportedDelayedFields;
        let mut extensions = NativeContextExtensions::default();
        extensions.add(object::NativeObjectContext::default());
        let session_hash = sequence_script_session_hash(
            SessionPhase::Txn,
            tx.sender,
            tx.sequence_number,
            &tx.script.code,
        );
        extensions.add(NativeTableContext::new(session_hash, &resolver));
        if let Some(v1) = &v1 {
            extensions.add(NativeAggregatorContext::new(
                session_hash,
                v1,
                delayed,
                &delayed_resolver,
            ));
        }
        let result = dispatch_loader!(&modules, loader, {
            let func = loader
                .load_script(
                    &LegacyLoaderConfig {
                        charge_for_dependencies: true,
                        charge_for_ty_tag_dependencies: true,
                    },
                    &mut meter,
                    &mut context,
                    &tx.script.code,
                    &tx.script.ty_args,
                )
                .expect("metered script load");
            let args = crate::validate_payment_entry(
                &tx,
                &serialized_sender,
                &loader,
                &func,
                &mut meter,
                &mut context,
            )
            .expect("entry args");
            MoveVM::execute_loaded_function(
                func,
                args,
                &mut MoveVmDataCacheAdapter::new(&mut cache, &resolver, &loader),
                &mut meter,
                &mut context,
                &mut extensions,
                &loader,
            )
        });
        // On a failed body these are discarded intermediate observations, never applied to the parent.
        let pending_v1 = if let Some(v1) = &v1 {
            let agg_changes = extensions
                .remove::<NativeAggregatorContext>()
                .into_change_set()
                .expect("aggregator changes");
            assert!(
                agg_changes.delayed_field_changes.is_empty()
                    && agg_changes.reads_needing_exchange.is_empty()
                    && agg_changes.group_reads_needing_exchange.is_empty(),
                "unqualified delayed exchange"
            );
            for (key, change) in &agg_changes.aggregator_v1_changes {
                let AggregatorChangeV1::Merge(delta) = change else {
                    panic!("unexpected V1 operation for the signed APT fixture")
                };
                let op = v1
                    .try_convert_aggregator_v1_delta_into_write_op(key, delta)
                    .expect("V1 supply opening and delta materialization");
                eprintln!("intermediate V1 observation: key={} delta={delta:?} write_op_bcs={} (not committed)", hex::encode(key.encoded()), hex::encode(bcs::to_bytes(&op).unwrap()));
            }
            !agg_changes.aggregator_v1_changes.is_empty()
        } else {
            false
        };
        let outcome = match result {
            Err(e) if e.major_status() == move_core_types::vm_status::StatusCode::ABORTED => {
                let move_binary_format::errors::Location::Module(id) = e.location() else {
                    panic!("unsupported abort location: {e:?}");
                };
                BodyOutcome::MoveAbort {
                    id: id.clone(),
                    code: e.sub_status().expect("abort code"),
                }
            }
            Err(e) => panic!("payment body not qualified: {e:?}"),
            Ok(values) => {
                assert!(
                    !pending_v1,
                    "body returned pending V1 writes; settlement not qualified"
                );
                assert!(
                    values.return_values.is_empty() && values.mutable_reference_outputs.is_empty()
                );
                let changes = cache.into_effects(&modules).expect("body resource changes");
                let tables = extensions
                    .remove::<NativeTableContext>()
                    .into_change_set(&modules.as_function_value_extension())
                    .expect("body table changes");
                BodyOutcome::Returned {
                    resource_writes: changes
                        .accounts()
                        .values()
                        .map(|a| a.resources().len() as u64)
                        .sum(),
                    created_tables: tables.new_tables.len() as u64,
                    removed_tables: tables.removed_tables.len() as u64,
                    table_writes: tables
                        .changes
                        .values()
                        .map(|c| c.entries.len() as u64)
                        .sum(),
                }
            }
        };
        meter
            .algebra()
            .check_consistency()
            .expect("meter consistency");
        if matches!(stage, Stage::AbortFee(_) | Stage::FailureEpilogue(_)) {
            let BodyOutcome::MoveAbort { id, code } = &outcome else {
                panic!("requires MoveAbort");
            };
            assert_eq!(id, &"0xa11ce::payment_vault".parse::<ModuleId>().unwrap());
            assert_eq!(*code, 201, "unsupported abort");
            // At a nonzero signed sequence should_create_account_resource cannot run the abort hook.
            assert_ne!(tx.sequence_number, 0, "abort hook not supported");
            let remaining = meter.balance();
            let statement = abort_cleanup::FeeStatement::new(
                max.checked_sub(remaining)
                    .expect("balance exceeds max")
                    .into(),
                meter.execution_gas_used().into(),
                meter.io_gas_used().into(),
                meter.storage_fee_used().into(),
                0, // ZERO_STORAGE_REFUND in AptosVM::finish_aborted_transaction.
            );
            if matches!(stage, Stage::AbortFee(_)) {
                return bcs::to_bytes(&(
                    b"RVABFE01",
                    root,
                    tx.signed_bcs_sha3,
                    tx.sender,
                    id,
                    code,
                    u64::from(remaining),
                    statement,
                ))
                .unwrap();
            }
            let hash = abort_cleanup::run_epilogue(
                &tx,
                serialized_sender,
                remaining,
                &statement,
                emit_fee,
                &catalog,
                bcs::from_bytes(&epilogue_rows.unwrap()).unwrap(),
                &modules,
                &mut context,
            );
            // Even a returned epilogue here is not Aptos SessionExt::finish or a canonical output.
            return bcs::to_bytes(&(
                b"RVABEP01",
                root,
                tx.signed_bcs_sha3,
                tx.sender,
                id,
                code,
                hash,
                statement,
            ))
            .unwrap();
        }
        return bcs::to_bytes(&(
            b"RVMBOD01",
            root,
            tx.signed_bcs_sha3,
            tx.sender,
            session_hash,
            outcome,
            u64::from(meter.algebra().balance_internal()),
            u64::from(meter.algebra().execution_gas_used()),
            u64::from(meter.algebra().io_gas_used()),
        ))
        .unwrap();
    }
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
