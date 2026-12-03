//! Offline evidence for two reviewed bytecode branches. This never executes a transaction.
use move_binary_format::{
    access::ModuleAccess,
    file_format::{Bytecode::*, FunctionHandleIndex, SignatureToken, StructFieldInformation},
    CompiledModule,
};
use move_core_types::{account_address::AccountAddress, language_storage::ModuleId};
use ranvier_sp1_move_core_session::authenticated_link::VerifiedCatalog;
use sha3::{Digest, Sha3_256};
use std::{env, fs};

fn target(module: &CompiledModule, idx: FunctionHandleIndex) -> (ModuleId, &str) {
    let handle = module.function_handle_at(idx);
    (
        module.module_id_for_handle(module.module_handle_at(handle.module)),
        module.identifier_at(handle.name).as_str(),
    )
}
fn check(
    module: &CompiledModule,
    aggregator: &CompiledModule,
    name: &str,
    op: &str,
    abort: u64,
) -> Result<(), String> {
    let body = module
        .function_defs
        .iter()
        .find(|d| target(module, d.function).1 == name)
        .and_then(|d| d.code.as_ref())
        .ok_or("missing supply body")?;
    let [CopyLoc(1), LdU64(0), Eq, BrFalse(7), MoveLoc(0), Pop, Ret, MoveLoc(0), CallGeneric(address), StLoc(2), CopyLoc(2), Exists(exists), BrFalse(24), MoveLoc(2), MutBorrowGlobal(borrow), MutBorrowField(field), MoveLoc(1), CastU128, CallGeneric(call), BrFalse(21), Ret, LdU64(err), Call(error), Abort, ..] =
        body.code.as_slice()
    else {
        return Err(format!("unreviewed {name} instructions"));
    };
    let field = module.field_handle_at(*field);
    let definition = module.struct_def_at(*exists);
    let StructFieldInformation::Declared(fields) = &definition.field_information else {
        return Err("expected ordinary struct".into());
    };
    if exists != borrow
        || field.owner != *exists
        || fields.len() != 1
        || field.field != 0
        || module
            .identifier_at(module.struct_handle_at(definition.struct_handle).name)
            .as_str()
            != "ConcurrentSupply"
        || module.identifier_at(fields[0].name).as_str() != "current"
    {
        return Err("different carrier".into());
    }
    let address = module.function_instantiation_at(*address);
    let call = module.function_instantiation_at(*call);
    let (obj, addr_fn) = target(module, address.handle);
    let (called, native) = target(module, call.handle);
    let (err_mod, err_fn) = target(module, *error);
    if obj != "0x1::object".parse().unwrap()
        || addr_fn != "object_address"
        || module.signature_at(address.type_parameters).0 != [SignatureToken::TypeParameter(0)]
        || called != aggregator.self_id()
        || native != op
        || module.signature_at(call.type_parameters).0 != [SignatureToken::U128]
        || err_mod != "0x1::error".parse().unwrap()
        || err_fn != "out_of_range"
        || *err != abort
    {
        return Err("different call, instantiation or error".into());
    }
    let def = aggregator
        .function_defs
        .iter()
        .find(|d| target(aggregator, d.function).1 == op)
        .ok_or("native definition missing")?;
    if def.code.is_some()
        || aggregator
            .signature_at(aggregator.function_handle_at(def.function).return_)
            .0
            != [SignatureToken::Bool]
    {
        return Err("expected native returning bool".into());
    }
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() != 3 {
        return Err(
            "usage: check_supply_branches ROOT.bin MODULE_WITNESSES.bcs METADATA_GROUP.bcs".into(),
        );
    }
    let root = fs::read(&args[0])?
        .try_into()
        .map_err(|_| "32-byte root required")?;
    let bytes = fs::read(&args[1])?;
    let catalog = VerifiedCatalog::from_module_witnesses(root, &bytes)?;
    let read = |name: &str, expected: &str| -> Result<CompiledModule, Box<dyn std::error::Error>> {
        let id = ModuleId::new(AccountAddress::ONE, name.parse()?);
        let blob = catalog
            .modules()
            .get(&id)
            .ok_or("reviewed module missing")?;
        if format!("{:x}", Sha3_256::digest(blob)) != expected {
            return Err(format!("unreviewed {id} bytecode").into());
        }
        let module = CompiledModule::deserialize(blob).map_err(|e| format!("{e:?}"))?;
        if module.self_id() != id {
            return Err("module self-ID mismatch".into());
        }
        Ok(module)
    };
    let fa = read(
        "fungible_asset",
        "eb0e6126641a80e7d3a224e9331bc670210c81db286117ec846805efabafb9db",
    )?;
    let agg = read(
        "aggregator_v2",
        "efb978ec2fb26266f73820bab8dd9e090c94061726cf07d8f53e703d8c8bdcf0",
    )?;
    let state = bcs::from_bytes(&fs::read(&args[2])?)?;
    let group = ranvier_authenticated_module_read::VerifiedResourceGroup::read(
        &root,
        &AccountAddress::TEN,
        &"0x1::object::ObjectGroup".parse()?,
        Some(&state),
    )?;
    let supply = group
        .member(&"0x1::fungible_asset::ConcurrentSupply".parse()?)
        .ok_or("ConcurrentSupply missing")?;
    let (base, maximum): (u128, u128) = bcs::from_bytes(supply)?;
    if base > maximum
        || group
            .member(&"0x1::fungible_asset::Supply".parse()?)
            .is_some()
    {
        return Err("state outside reviewed supply branch".into());
    }
    check(&fa, &agg, "increase_supply", "try_add", 5)?;
    check(&fa, &agg, "decrease_supply", "try_sub", 20)?;
    println!("Reviewed present-ConcurrentSupply branches: borrowed current goes directly to try_add<u128> / try_sub<u128>; only the boolean result returns or selects a constant abort.");
    Ok(())
}
