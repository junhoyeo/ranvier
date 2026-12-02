// Copyright © Aptos Foundation
// SPDX-License-Identifier: Apache-2.0
// Argument validation specialized from Aptos e33e3c1, transaction_arg_validation.rs.
use move_binary_format::errors::Location;
use move_core_types::{
    account_address::AccountAddress,
    language_storage::TypeTag,
    transaction_argument::{convert_txn_args, TransactionArgument},
    value::MASTER_SIGNER_VARIANT,
    vm_status::{StatusCode, VMStatus},
};
use move_vm_runtime::{module_traversal::TraversalContext, LoadedFunction, Loader};
use move_vm_types::{gas::GasMeter, loaded_data::runtime_types::Type};
use std::io::Cursor;

#[rustfmt::skip]
#[path="upstream/entry_checks.rs"]
mod upstream;

fn invalid() -> VMStatus {
    VMStatus::error(StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE, None)
}

pub(super) fn validate(
    chain_id: u8,
    sender: AccountAddress,
    code: &[u8],
    ty_args: &[TypeTag],
    args: &[TransactionArgument],
    post_prologue_sender: &[u8],
    loader: &impl Loader,
    func: &LoadedFunction,
    _meter: &mut impl GasMeter,
    _traversal: &mut TraversalContext,
) -> Result<Vec<Vec<u8>>, VMStatus> {
    use TransactionArgument as A;
    // On this fixture chain reject_unstable_bytecode_for_script takes its non-mainnet branch.
    if chain_id != 4
        || code != include_bytes!("../../move-core-session/fixture/payment-loader/agent_pay.mv")
        || !ty_args.is_empty()
        || !func.ty_args().is_empty()
    {
        return Err(invalid());
    }
    let script = func.owner_as_script()?;
    let mut loaded_bytes = Vec::new();
    script
        .serialize_for_version(Some(script.version), &mut loaded_bytes)
        .map_err(|_| invalid())?;
    if loaded_bytes != code {
        return Err(invalid());
    }
    upstream::verify_no_event_emission_in_compiled_script(script)?;
    if !func.return_tys().is_empty() {
        return Err(invalid());
    }
    let parameters = func.param_tys();
    let signer_count = parameters
        .iter()
        .filter(|ty| ty.is_signer_or_signer_ref())
        .count();
    // Narrower than the upstream generic validator: reject all but this exact script signature.
    if !matches!(parameters, [Type::Reference(s), Type::Address, Type::U64, Type::U64, Type::Address, Type::U64, Type::Vector(v)] if matches!(s.as_ref(), Type::Signer) && matches!(v.as_ref(), Type::U8))
    {
        return Err(invalid());
    }
    let non_signers = &parameters[signer_count..];
    let builder = &loader.runtime_environment().vm_config().ty_builder;
    let subst = |ty: &Type| {
        builder
            .create_ty_with_subst(ty, func.ty_args())
            .map_err(|e| e.finish(Location::Undefined).into_vm_status())
    };
    for ty in non_signers {
        match subst(ty)? {
            Type::Address | Type::U64 => (),
            Type::Vector(inner) if matches!(inner.as_ref(), Type::U8) => (),
            _ => return Err(invalid()),
        }
    }
    if signer_count + args.len() != parameters.len() {
        return Err(VMStatus::error(
            StatusCode::NUMBER_OF_ARGUMENTS_MISMATCH,
            None,
        ));
    }
    if signer_count != 1
        || post_prologue_sender.split_first()
            != Some((&(MASTER_SIGNER_VARIANT as u8), sender.as_ref()))
    {
        return Err(VMStatus::error(StatusCode::INVALID_AUTH_KEY, None));
    }
    // Reject Serialized and every unsupported form before convert_txn_args.
    if !matches!(
        args,
        [
            A::Address(_),
            A::U64(_),
            A::U64(_),
            A::Address(_),
            A::U64(_),
            A::U8Vector(_)
        ]
    ) {
        return Err(invalid());
    }
    let mut combined = vec![post_prologue_sender.to_vec()];
    for (ty, arg) in non_signers.iter().zip(convert_txn_args(args)) {
        combined.push(match subst(ty)? {
            Type::Address | Type::U64 => arg,
            Type::Vector(inner) if matches!(inner.as_ref(), Type::U8) => {
                construct_byte_vector(&arg)?
            }
            _ => return Err(invalid()),
        });
    }
    Ok(combined)
}

// The pin reads, bounds, and reconstructs each vector<u8> element; it does not simply pass its bytes through.
fn construct_byte_vector(bytes: &[u8]) -> Result<Vec<u8>, VMStatus> {
    let mut cursor = Cursor::new(bytes);
    let mut result = vec![];
    let length = upstream::get_len(&mut cursor)?;
    upstream::serialize_uleb128(length, &mut result);
    for _ in 0..length {
        upstream::read_n_bytes(1, &mut cursor, &mut result)?;
    }
    if cursor.position() != bytes.len() as u64 {
        return Err(VMStatus::error(
            StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
            Some("The serialized arguments to constructor contained extra data".to_string()),
        ));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reconstructs_vectors_and_rejects_trailing_or_short_data() {
        let mut multibyte = vec![0x80, 1];
        multibyte.extend(0..128);
        assert_eq!(construct_byte_vector(&multibyte).unwrap(), multibyte);
        for bad in [&[1u8][..], &[0, 1], &[0x80]] {
            assert_eq!(
                construct_byte_vector(bad).unwrap_err().status_code(),
                StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT
            );
        }
    }
}
