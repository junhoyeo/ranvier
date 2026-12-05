//! SOURCE-ONLY generator for sparse witness negative controls. Not yet tested.
#[path = "support/sparse_openings.rs"]
mod openings;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::state_store::state_key::StateKey;
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    state_commitment, StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};
#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn save(dir: &Path, name: &str, rows: &[WitnessRow]) -> Result<()> {
    let bytes = bcs::to_bytes(rows)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.join(name))?
        .write_all(&bytes)?;
    println!(
        "{name} bytes={} sha3={:x}",
        bytes.len(),
        HashValue::sha3_256_of(&bytes)
    );
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [good_path, bad_path, witness_path, out_dir] = args.as_slice() else {
        anyhow::bail!(
            "usage: chain184_sparse_mutations PARENT WRONG_CANONICAL_PARENT WITNESS NEW_DIR"
        )
    };
    let good_bytes = fs::read(good_path)?;
    let bad_bytes = fs::read(bad_path)?;
    let good: Parent = bcs::from_bytes(&good_bytes)?;
    let bad: Parent = bcs::from_bytes(&bad_bytes)?;
    ensure!(
        good.tag == *b"RVAPAR01"
            && good.version == 7
            && bcs::to_bytes(&good)? == good_bytes
            && bad.tag == good.tag
            && bad.version == good.version
            && bcs::to_bytes(&bad)? == bad_bytes,
        "invalid parents"
    );
    let root = state_commitment(&good.values)?;
    let other = state_commitment(&bad.values)?;
    ensure!(
        format!("{root:x}") == "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917"
            && other != root,
        "wrong parent roots"
    );
    let raw = fs::read(witness_path)?;
    let rows: Vec<WitnessRow> = bcs::from_bytes(&raw)?;
    ensure!(
        bcs::to_bytes(&rows)? == raw && rows.len() > 1,
        "invalid witness"
    );
    WitnessState::new(root, 7, &raw)?;
    fs::create_dir(out_dir)?;
    let dir = Path::new(out_dir);
    let mut missing = rows.clone();
    missing.remove(0);
    save(dir, "missing.bcs", &missing)?;
    let mut altered = rows.clone();
    altered
        .iter_mut()
        .find(|r| r.value.is_some())
        .context("no present row")?
        .value = None;
    save(dir, "altered.bcs", &altered)?;
    let extra_key = StateKey::module(
        &AccountAddress::ONE,
        ident_str!("irrelevant_184_sparse_control"),
    );
    ensure!(
        !rows.iter().any(|r| r.key == extra_key),
        "extra key already used"
    );
    let leaves = openings::leaves(&good.values)?;
    let mut extra = rows.clone();
    extra.push(openings::opening(&good.values, &leaves, root, extra_key)?);
    save(dir, "extra.bcs", &extra)?;
    let bad_leaves = openings::leaves(&bad.values)?;
    let wrong_root = rows
        .iter()
        .map(|r| openings::opening(&bad.values, &bad_leaves, other, r.key.clone()))
        .collect::<Result<Vec<_>>>()?;
    let bytes = bcs::to_bytes(&wrong_root)?;
    WitnessState::new(other, 7, &bytes)?;
    ensure!(
        WitnessState::new(root, 7, &bytes).is_err(),
        "wrong-root proof accepted"
    );
    save(dir, "wrong-root.bcs", &wrong_root)?;
    Ok(())
}
