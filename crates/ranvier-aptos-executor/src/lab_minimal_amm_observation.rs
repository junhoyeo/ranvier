// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared test/RV64 observations for the two-transaction local CLMM fixture.
//! Not production admission or a proof of prior verification.
//! Feature 41 is on in the externally pinned fixture; the shared gate does not
//! make feature 41 a universal requirement.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{state_key::StateKey, TStateView},
    transaction::TransactionOutput,
    write_set::TransactionWrite,
};
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::StructTag};

/// Independently pinned fixture's pool byte hash and the canonical full
/// StateValue (including metadata) created under the caller.
pub fn observe<O, F>(
    state: &mut O,
    outputs: &[TransactionOutput],
    publisher: AccountAddress,
    caller: AccountAddress,
    expected_pool_sha3: HashValue,
    mut apply: F,
) -> Result<(Vec<u8>, Vec<u8>)>
where
    O: TStateView<Key = StateKey>,
    F: FnMut(&mut O, &TransactionOutput) -> Result<()>,
{
    ensure!(
        outputs.len() == 2 && publisher != caller,
        "wrong minimal corpus"
    );
    let pool = StateKey::module(&publisher, ident_str!("pool"));
    let tag: StructTag = format!("{}::pool::TickDiagnostic", publisher.to_hex_literal()).parse()?;
    let resource = StateKey::resource(&caller, &tag)?;
    ensure!(
        state.get_state_value(&pool)?.is_none() && state.get_state_value(&resource)?.is_none(),
        "minimal parent already contains pool or caller result"
    );
    ensure!(
        outputs[0]
            .write_set()
            .write_op_iter()
            .any(|(key, op)| key == &pool && op.is_creation()),
        "first output does not publish pool"
    );
    apply(state, &outputs[0])?;
    let module = state
        .get_state_value(&pool)?
        .context("published pool missing")?;
    let module_hash = HashValue::sha3_256_of(module.bytes());
    ensure!(
        module_hash == expected_pool_sha3,
        "pool bytecode pin mismatch"
    );
    ensure!(
        state.get_state_value(&resource)?.is_none(),
        "publication created caller result"
    );
    ensure!(
        outputs[1]
            .write_set()
            .write_op_iter()
            .any(|(key, op)| key == &resource && op.is_creation()),
        "caller output did not create result"
    );
    apply(state, &outputs[1])?;
    let result = state
        .get_state_value(&resource)?
        .context("caller result missing")?;
    let expected = bcs::to_bytes(&(1u128 << 64))?;
    ensure!(
        result.bytes().as_ref() == expected.as_slice(),
        "wrong tick math result"
    );
    ensure!(
        HashValue::sha3_256_of(
            state
                .get_state_value(&pool)?
                .context("pool removed")?
                .bytes()
        ) == module_hash,
        "caller changed pool bytecode"
    );
    Ok((module_hash.as_ref().to_vec(), bcs::to_bytes(&result)?))
}
