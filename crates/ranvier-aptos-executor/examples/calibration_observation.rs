// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reconstruct the observation from pinned full state and outputs, without VM execution.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{ExecutionStatus, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
};
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::StructTag};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire::decode_snapshot, StateSnapshot,
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
};

fn main() -> Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    ensure!(a.len() == 12, "usage: calibration_observation PARENT PARENT_SHA3 PARENT_ROOT PARENT_VERSION OUTPUTS OUTPUTS_SHA3 ROOT_AFTER_PUBLISH ROOT_AFTER_CALL PUBLISHER CALLER POOL_SHA3 NEW_OBSERVATION_BCS");
    let parent = fs::read(&a[0])?;
    ensure!(
        HashValue::sha3_256_of(&parent) == HashValue::from_hex(&a[1])?,
        "parent byte pin mismatch"
    );
    let snapshot = decode_snapshot(&parent)?;
    ensure!(
        snapshot.root == format!("{:x}", HashValue::from_hex(&a[2])?)
            && snapshot.version == a[3].parse::<u64>()?,
        "parent root/version mismatch"
    );
    let mut state = StateSnapshot::new();
    for (key, value) in snapshot.entries {
        ensure!(
            state
                .insert(
                    bcs::from_bytes::<StateKey>(&key)?,
                    bcs::from_bytes::<StateValue>(&value)?
                )
                .is_none(),
            "duplicate key"
        );
    }
    let encoded = fs::read(&a[4])?;
    ensure!(
        HashValue::sha3_256_of(&encoded) == HashValue::from_hex(&a[5])?,
        "output pin mismatch"
    );
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&encoded)?;
    ensure!(
        bcs::to_bytes(&outputs)? == encoded
            && outputs.len() == 2
            && outputs.iter().all(|o| matches!(
                o.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            )),
        "wrong output corpus"
    );
    let publisher: AccountAddress = a[8].parse()?;
    let caller: AccountAddress = a[9].parse()?;
    ensure!(publisher != caller, "publisher equals caller");
    let module = StateKey::module(&publisher, ident_str!("pool"));
    let tag: StructTag = format!("{}::pool::TickDiagnostic", publisher.to_hex_literal()).parse()?;
    let resource = StateKey::resource(&caller, &tag)?;
    ensure!(
        !state.contains_key(&module) && !state.contains_key(&resource),
        "unexpected parent values"
    );
    ensure!(
        outputs[0]
            .write_set()
            .write_op_iter()
            .any(|(k, op)| k == &module && op.is_creation()),
        "pool not created"
    );
    apply_outputs(&mut state, &outputs[..1]);
    ensure!(
        state_commitment(&state)? == HashValue::from_hex(&a[6])? && !state.contains_key(&resource),
        "first root or resource mismatch"
    );
    let pool_hash = HashValue::sha3_256_of(state.get(&module).context("pool missing")?.bytes());
    ensure!(
        pool_hash == HashValue::from_hex(&a[10])?,
        "pool pin mismatch"
    );
    ensure!(
        outputs[1]
            .write_set()
            .write_op_iter()
            .any(|(k, op)| k == &resource && op.is_creation()),
        "tick resource not created"
    );
    apply_outputs(&mut state, &outputs[1..]);
    ensure!(
        state_commitment(&state)? == HashValue::from_hex(&a[7])?,
        "final root mismatch"
    );
    ensure!(
        HashValue::sha3_256_of(state.get(&module).context("pool missing")?.bytes()) == pool_hash,
        "pool changed"
    );
    let tick = state.get(&resource).context("tick resource missing")?;
    ensure!(
        tick.bytes().as_ref() == bcs::to_bytes(&(1u128 << 64))?.as_slice(),
        "wrong tick value"
    );
    let observation = bcs::to_bytes(&(pool_hash.as_ref().to_vec(), bcs::to_bytes(tick)?))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&a[11])?;
    file.write_all(&observation)?;
    file.sync_all()?;
    println!(
        "observation_sha3={:x}",
        HashValue::sha3_256_of(&observation)
    );
    println!(
        "local reconstruction from pinned outputs; not an independent VM execution or chain anchor"
    );
    Ok(())
}
