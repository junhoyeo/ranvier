//! Inclusion-only wire adapter used by the original module and account exporters.
mod lookup;
use anyhow::{Context, Result};
use aptos_types::state_store::{state_key::StateKey, state_value::StateValue};
use lookup::{hashes, lookup};

pub fn make(parent: &str, expected_root: &str, wanted: StateKey) -> Result<(StateValue, Vec<u8>)> {
    let (value, proof) = lookup(parent, expected_root, wanted)?;
    let value = value.context("state value is absent")?;
    let witness = bcs::to_bytes(&(bcs::to_bytes(&value)?, hashes(&proof)))?;
    Ok((value, witness))
}
