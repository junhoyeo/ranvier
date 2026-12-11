//! Scratch-only native sparse replay for clmm_signed_capture artifacts.
//! This does not implement a guest or establish a trusted state root.
#[path = "support/sparse_openings.rs"]
mod openings;
use anyhow::{bail, ensure, Context, Result};
use aptos_types::{state_store::state_key::StateKey, transaction::{SignedTransaction, TransactionOutput}};
use ranvier_aptos_executor::{authenticated_state::{WitnessRow, WitnessState}, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use std::{collections::BTreeMap, fs::{self, OpenOptions}, io::Write};

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, tx_path, expected_path, out_path] = args.as_slice() else {
        bail!("usage: clmm_sparse_capture PARENT TRANSACTION EXPECTED_OUTPUT NEW_WITNESS");
    };
    let parent_bytes = fs::read(parent_path)?;
    let parent: StateSnapshot = bcs::from_bytes(&parent_bytes)?;
    ensure!(bcs::to_bytes(&parent)? == parent_bytes, "noncanonical parent");
    let root = state_commitment(&parent)?;
    let tx_bytes = fs::read(tx_path)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&tx_bytes)?;
    ensure!(!txs.is_empty() && txs.len() <= 100 && bcs::to_bytes(&txs)? == tx_bytes, "noncanonical transactions");
    let expected_bytes = fs::read(expected_path)?;
    let expected: Vec<TransactionOutput> = bcs::from_bytes(&expected_bytes)?;
    ensure!(bcs::to_bytes(&expected)? == expected_bytes, "noncanonical output");
    let leaves = openings::leaves(&parent)?;
    let key = parent.keys().next().context("empty parent")?.clone();
    let mut rows: BTreeMap<StateKey, WitnessRow> = BTreeMap::new();
    rows.insert(key.clone(), openings::opening(&parent, &leaves, root, key)?);
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings::default())?;
    for _ in 0..4096 {
        let bytes = bcs::to_bytes(&rows.values().cloned().collect::<Vec<_>>())?;
        let witness = WitnessState::new(root, 0, &bytes)?;
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
            vm.execute(&witness, txs.clone(), Mode::SequentialOnly)));
        let missing = witness.missing_keys()?;
        if !missing.is_empty() {
            let mut added = 0;
            for key in missing {
                if !rows.contains_key(&key) {
                    rows.insert(key.clone(), openings::opening(&parent, &leaves, root, key)?);
                    added += 1;
                }
            }
            ensure!(added > 0, "missing keys did not advance capture");
            continue;
        }
        let outputs = attempt.map_err(|_| anyhow::anyhow!("VM panicked without missing opening"))??;
        ensure!(outputs.len() == txs.len() && bcs::to_bytes(&outputs)? == expected_bytes,
            "sparse VM output differs from complete-state native output");
        let used = witness.accessed_keys()?;
        if rows.keys().any(|key| !used.contains(key)) {
            rows.retain(|key, _| used.contains(key));
            ensure!(!rows.is_empty(), "VM accessed no state");
            continue;
        }
        OpenOptions::new().write(true).create_new(true).open(out_path)?.write_all(&bytes)?;
        println!("root={root} rows={} witness_bytes={} output_parity=exact", rows.len(), bytes.len());
        return Ok(());
    }
    bail!("sparse capture failed to converge")
}
