//! Construct one canonical, different local parent for an explicit negative control.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::CurrentTimeMicroseconds,
    state_store::{state_key::StateKey, state_value::StateValue},
};
use ranvier_aptos_executor::{state_commitment, StateSnapshot};
use serde::{Deserialize, Serialize};
use std::{env, fs, io::Write};
#[derive(Serialize, Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [source, destination] = args.as_slice() else {
        anyhow::bail!("usage: chain184_canonical_wrong_parent PARENT NEW_PARENT")
    };
    let original_bytes = fs::read(source)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&original_bytes))
            == "4b756a0f717425fc3c8b1b0ac52f4cf6d6a10830f06da4a73bea462d24ff9c4f",
        "wrong source"
    );
    let mut parent: Parent = bcs::from_bytes(&original_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 7
            && bcs::to_bytes(&parent)? == original_bytes,
        "source not canonical v7"
    );
    let before = state_commitment(&parent.values)?;
    let key = StateKey::on_chain_config::<CurrentTimeMicroseconds>()?;
    let old = parent.values.get(&key).context("missing clock")?;
    let mut clock: CurrentTimeMicroseconds = bcs::from_bytes(old.bytes())?;
    clock.microseconds = clock
        .microseconds
        .checked_add(1)
        .context("clock overflow")?;
    let new = StateValue::new_with_metadata(bcs::to_bytes(&clock)?.into(), old.metadata().clone());
    parent.values.insert(key, new);
    let changed = state_commitment(&parent.values)?;
    ensure!(changed != before, "root unchanged");
    let bytes = bcs::to_bytes(&parent)?;
    let round: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        round.tag == *b"RVAPAR01"
            && round.version == 7
            && bcs::to_bytes(&round)? == bytes
            && state_commitment(&round.values)? == changed,
        "noncanonical mutation"
    );
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?
        .write_all(&bytes)?;
    println!(
        "source_root={before:x} changed_root={changed:x} changed_sha3={:x}",
        HashValue::sha3_256_of(&bytes)
    );
    Ok(())
}
