//! System epilogue for a previously validated, regular-sequence, single-payer Move abort.
#[allow(dead_code)]
#[rustfmt::skip]
#[path="upstream/fee_statement.rs"]
mod fee_statement;
use aptos_gas_algebra::Gas;
pub(super) use fee_statement::FeeStatement;
use move_core_types::{ident_str, language_storage::ModuleId, value::MoveValue};
use move_vm_runtime::{
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    module_traversal::TraversalContext,
    move_vm::MoveVM,
    native_extensions::NativeContextExtensions,
    InstantiatedFunctionLoader, LegacyLoaderConfig, ModuleStorage,
};
use move_vm_types::gas::UnmeteredGasMeter;
use ranvier_object_native::object::NativeObjectContext;
use ranvier_signed_account_precheck::PrecheckedScript;
use ranvier_sp1_move_core_session::{
    authenticated_link::VerifiedCatalog,
    payment_state::{PaymentResolver, Witnesses},
};
use ranvier_table_native::{sequence_script_session_hash, NativeTableContext, SessionPhase};

pub(super) fn run_epilogue(
    tx: &PrecheckedScript,
    serialized_sender: Vec<u8>,
    remaining: Gas,
    statement: &FeeStatement,
    emit_fee: bool,
    catalog: &VerifiedCatalog,
    rows: Witnesses,
    modules: &impl ModuleStorage,
    context: &mut TraversalContext,
) -> [u8; 32] {
    // No user cache, table changes or native extensions cross the failed session boundary.
    let resolver = PaymentResolver::new(catalog, rows).expect("epilogue parent");
    let mut cache = TransactionDataCache::empty();
    let mut extensions = NativeContextExtensions::default();
    extensions.add(NativeObjectContext::default());
    let hash = sequence_script_session_hash(
        SessionPhase::Epilogue,
        tx.sender,
        tx.sequence_number,
        &tx.script.code,
    );
    extensions.add(NativeTableContext::new(hash, &resolver));
    let mut system = UnmeteredGasMeter;
    let mut call =
        |module: &ModuleId, name: &move_core_types::identifier::IdentStr, args: Vec<Vec<u8>>| {
            let r = dispatch_loader!(modules, loader, {
                let func = loader
                    .load_instantiated_function(
                        &LegacyLoaderConfig::unmetered(),
                        &mut system,
                        context,
                        module,
                        name,
                        &[],
                    )
                    .expect("failure epilogue load");
                MoveVM::execute_loaded_function(
                    func,
                    args,
                    &mut MoveVmDataCacheAdapter::new(&mut cache, &resolver, &loader),
                    &mut system,
                    context,
                    &mut extensions,
                    &loader,
                )
            })
            .unwrap_or_else(|e| panic!("{module}::{name} did not complete: {e:?}"));
            assert!(r.return_values.is_empty() && r.mutable_reference_outputs.is_empty());
        };
    let mut args = vec![serialized_sender.clone(), serialized_sender]; // No separate fee payer.
    args.extend(
        [
            MoveValue::U64(statement.storage_fee_refund()),
            MoveValue::U64(tx.gas_unit_price),
            MoveValue::U64(tx.max_gas_amount),
            MoveValue::U64(remaining.into()),
            MoveValue::Bool(false),
            MoveValue::Bool(false),
        ]
        .iter()
        .map(|v| v.simple_serialize().unwrap()),
    );
    call(
        &"0x1::transaction_validation".parse().unwrap(),
        ident_str!("unified_epilogue_v2"),
        args,
    );
    if emit_fee {
        call(
            &"0x1::transaction_fee".parse().unwrap(),
            ident_str!("emit_fee_statement"),
            vec![bcs::to_bytes(statement).unwrap()],
        );
    }

    hash
}
