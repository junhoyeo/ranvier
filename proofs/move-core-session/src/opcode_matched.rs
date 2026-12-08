// SPDX-License-Identifier: AGPL-3.0-or-later
//! Matched baseline and u64 operation loops, constructed and verified inside the guest.

use move_binary_format::{
    errors::Location,
    file_format::{Bytecode, CompiledScript, Signature, SignatureIndex, SignatureToken},
};
use move_vm_runtime::{
    data_cache::{MoveVmDataCacheAdapter, TransactionDataCache},
    dispatch_loader,
    module_traversal::{TraversalContext, TraversalStorage},
    move_vm::MoveVM,
    native_extensions::NativeContextExtensions,
    AsUnsyncCodeStorage, LegacyLoaderConfig, ScriptLoader,
};
use move_vm_test_utils::{
    gas_schedule::{Gas, GasStatus, INITIAL_COST_SCHEDULE},
    InMemoryStorage,
};

#[derive(Clone, Copy, Debug)]
pub enum Operation {
    Baseline,
    Add,
    Mul,
    Xor,
    MulBaseline,
}

/// Construct the exact script consumed by `run` for the selected operation.
pub fn script_bytes(operation: Operation) -> Result<Vec<u8>, String> {
    let mut script = CompiledScript::deserialize(include_bytes!("../fixture/check.mv"))
        .map_err(|_| "fixture deserialization failed")?;
    // Two u64 arguments (remaining count and independently expected result),
    // followed by one u64 accumulator local.
    let locals = script.parameters;
    if script.signatures.get(usize::from(locals.0)) != Some(&Signature(vec![SignatureToken::U64])) {
        return Err("fixture parameter signature changed".into());
    }
    let parameters = u16::try_from(script.signatures.len()).map_err(|_| "signature overflow")?;
    script
        .signatures
        .push(Signature(vec![SignatureToken::U64, SignatureToken::U64]));
    script.parameters = SignatureIndex(parameters);
    script.code.locals = locals;
    use Bytecode::*;
    let initial = match operation {
        Operation::Mul | Operation::MulBaseline => 1,
        _ => 0,
    };
    let body = match operation {
        Operation::Baseline | Operation::MulBaseline => Pop,
        Operation::Add => Add,
        Operation::Mul => Mul,
        Operation::Xor => Xor,
    };
    script.code.code = vec![
        LdU64(initial),
        StLoc(2), // accumulator = initial
        CopyLoc(0),
        LdU64(0),
        Eq,
        BrTrue(15), // remaining == 0
        CopyLoc(2),
        LdU64(1),
        body,
        StLoc(2),
        CopyLoc(0),
        LdU64(1),
        Sub,
        StLoc(0),
        Branch(2),
        CopyLoc(2),
        CopyLoc(1),
        Eq,
        BrTrue(21),
        LdU64(42),
        Abort,
        Ret,
    ];
    let mut bytes = Vec::new();
    script
        .serialize(&mut bytes)
        .map_err(|_| "script serialization failed")?;
    let decoded = CompiledScript::deserialize(&bytes).map_err(|_| "script roundtrip failed")?;
    if decoded != script {
        return Err("script roundtrip mismatch".into());
    }
    Ok(bytes)
}

/// One script is loaded and verified, then executes `iterations` loop bodies.
pub fn run(iterations: u32, operation: Operation) -> Result<(), String> {
    if iterations > super::MAX_REPETITIONS {
        return Err("diagnostic iteration limit exceeded".into());
    }
    let bytes = script_bytes(operation)?;
    let storage = InMemoryStorage::new();
    let code = storage.as_unsync_code_storage();
    let mut cache = TransactionDataCache::empty();
    // Diagnostic headroom, not a production gas schedule or protocol limit.
    let mut meter = GasStatus::new(INITIAL_COST_SCHEDULE.clone(), Gas::new(10_000_000));
    let traversal = TraversalStorage::new();
    let mut context = TraversalContext::new(&traversal);
    let config = LegacyLoaderConfig {
        charge_for_dependencies: true,
        charge_for_ty_tag_dependencies: true,
    };
    let expected = match operation {
        Operation::Baseline => 0,
        Operation::Add => u64::from(iterations),
        Operation::Mul | Operation::MulBaseline => 1,
        Operation::Xor => u64::from(iterations % 2),
    };
    let output = dispatch_loader!(&code, loader, {
        let function = loader
            .load_script(&config, &mut meter, &mut context, &bytes, &[])
            .map_err(|err| format!("script verification or load failed: {err:?}"))?;
        MoveVM::execute_loaded_function(
            function,
            vec![u64::from(iterations).to_le_bytes(), expected.to_le_bytes()],
            &mut MoveVmDataCacheAdapter::new(&mut cache, &storage, &loader),
            &mut meter,
            &mut context,
            &mut NativeContextExtensions::default(),
            &loader,
        )
        .map_err(|err| format!("script execution or result check failed: {err:?}"))
    })?;
    if !output.return_values.is_empty() || !output.mutable_reference_outputs.is_empty() {
        return Err("unexpected Move return values".into());
    }
    let effects = cache
        .into_effects(&code)
        .map_err(|e| e.finish(Location::Undefined))
        .map_err(|_| "effect construction failed")?;
    if !effects.accounts().is_empty() {
        return Err("unexpected Move effects".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{run, Operation};

    #[test]
    fn matched_scripts_execute_at_several_counts() {
        for count in [0, 1, 7, 1_000] {
            for operation in [
                Operation::Baseline,
                Operation::Add,
                Operation::Mul,
                Operation::Xor,
                Operation::MulBaseline,
            ] {
                assert_eq!(run(count, operation), Ok(()), "{operation:?} count={count}");
            }
        }
    }
}
