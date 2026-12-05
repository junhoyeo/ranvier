//! SOURCE-ONLY local sparse witness capture; not yet compiled or qualified.
//! Discovers all accesses made by the complete sparse projection, not only VM.
#[path = "support/sparse_openings.rs"]
mod openings;
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::state_store::state_key::StateKey;
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessRow, WitnessState},
    state_commitment,
    wire::chain184_sparse_qualification,
    StateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, OpenOptions},
    io::Write,
};
#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [parent_path, signed_path, seed_path, expected_path, new_witness] = args.as_slice() else {
        bail!(
            "usage: chain184_sparse_capture PARENT SIGNED VM_ONLY_SEED EXPECTED_PUBLIC NEW_WITNESS"
        )
    };
    let parent_bytes = fs::read(parent_path)?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 7
            && bcs::to_bytes(&parent)? == parent_bytes,
        "bad parent"
    );
    let root = state_commitment(&parent.values)?;
    ensure!(
        format!("{root:x}") == "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917",
        "wrong root"
    );
    let signed = fs::read(signed_path)?;
    let expected = fs::read(expected_path)?;
    let seed: Vec<WitnessRow> = bcs::from_bytes(&fs::read(seed_path)?)?;
    let mut rows: BTreeMap<StateKey, WitnessRow> = BTreeMap::new();
    for row in seed {
        ensure!(
            rows.insert(row.key.clone(), row).is_none(),
            "duplicate seed key"
        );
    }
    let leaves = openings::leaves(&parent.values)?;
    let mut final_bytes = None;
    for _ in 0..4096 {
        let bytes = bcs::to_bytes(&rows.values().cloned().collect::<Vec<_>>())?;
        let view = WitnessState::new(root, 7, &bytes)?;
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            chain184_sparse_qualification::execute_on_witness(&view, &signed)
        }));
        let missing = view.missing_keys()?;
        if !missing.is_empty() {
            let mut added = 0usize;
            for key in missing {
                if !rows.contains_key(&key) {
                    rows.insert(
                        key.clone(),
                        openings::opening(&parent.values, &leaves, root, key)?,
                    );
                    added += 1;
                }
            }
            ensure!(added > 0, "missing access did not advance capture");
            continue;
        }
        match attempt {
            Ok(Ok(public)) => {
                ensure!(
                    public == expected,
                    "sparse public differs from independent native reference"
                );
                final_bytes = Some(bytes);
                break;
            }
            Ok(Err(err)) if format!("{err:#}").contains("unused witness row") => {
                let used = view.accessed_keys()?;
                let old = rows.len();
                rows.retain(|k, _| used.contains(k));
                ensure!(
                    rows.len() < old && !rows.is_empty(),
                    "cannot prune unused openings"
                );
            }
            Ok(Err(err)) => return Err(err.context("sparse capture failure without missing key")),
            Err(_) => bail!("sparse projection panicked without a recorded missing key"),
        }
    }
    let bytes = final_bytes.context("sparse capture did not converge")?;
    let rows: Vec<WitnessRow> = bcs::from_bytes(&bytes)?;
    // Root and sibling-type authentication rejects altered and wrong-root proofs.
    ensure!(
        WitnessState::new(HashValue::sha3_256_of(b"wrong root"), 7, &bytes).is_err(),
        "wrong root accepted"
    );
    let mut altered = rows.clone();
    let item = altered
        .iter_mut()
        .find(|r| r.value.is_some())
        .context("no present row")?;
    item.value = None;
    ensure!(
        WitnessState::new(root, 7, &bcs::to_bytes(&altered)?).is_err(),
        "altered opening accepted"
    );
    let mut missing = rows.clone();
    missing.remove(0);
    let v = WitnessState::new(root, 7, &bcs::to_bytes(&missing)?)?;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        chain184_sparse_qualification::execute_on_witness(&v, &signed)
    }));
    ensure!(
        !matches!(r, Ok(Ok(_))) && !v.missing_keys()?.is_empty(),
        "missing opening accepted or wrong failure"
    );
    let extra_key = StateKey::module(
        &AccountAddress::ONE,
        ident_str!("irrelevant_184_sparse_control"),
    );
    ensure!(!rows.iter().any(|r| r.key == extra_key), "extra key exists");
    let mut extra = rows.clone();
    extra.push(openings::opening(&parent.values, &leaves, root, extra_key)?);
    let v = WitnessState::new(root, 7, &bcs::to_bytes(&extra)?)?;
    let error = chain184_sparse_qualification::execute_on_witness(&v, &signed)
        .err()
        .context("extra opening accepted")?;
    ensure!(
        format!("{error:#}").contains("unused witness row"),
        "unexpected extra-opening error: {error:#}"
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(new_witness)?
        .write_all(&bytes)?;
    println!(
        "opened={} present={} absent={} bytes={} witness_sha3={:x}",
        rows.len(),
        rows.iter().filter(|r| r.value.is_some()).count(),
        rows.iter().filter(|r| r.value.is_none()).count(),
        bytes.len(),
        HashValue::sha3_256_of(&bytes)
    );
    Ok(())
}
