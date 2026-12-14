// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent native replay of setup transactions against a retained parent.
//! Compares the complete state, not a projection; no proof authority is implied.
use anyhow::{bail, ensure, Result};
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
};
use ranvier_aptos_executor::{state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use serde::{Deserialize, Serialize};
use std::{env, fs};

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [base_path, tx_path, output_path, candidate_path] = args.as_slice() else {
        bail!("usage: chain184_zero_setup_replay BASE SETUP_TXS SETUP_OUTPUTS CANDIDATE");
    };
    let base_bytes = fs::read(base_path)?;
    let candidate_bytes = fs::read(candidate_path)?;
    let tx_bytes = fs::read(tx_path)?;
    let output_bytes = fs::read(output_path)?;
    let base: Parent = bcs::from_bytes(&base_bytes)?;
    let candidate: Parent = bcs::from_bytes(&candidate_bytes)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&tx_bytes)?;
    let expected: Vec<TransactionOutput> = bcs::from_bytes(&output_bytes)?;
    ensure!(
        base.tag == *b"RVAPAR01"
            && candidate.tag == base.tag
            && (candidate.version == base.version.saturating_add(5)
                || (base.version == 0 && candidate.version == 0))
            && bcs::to_bytes(&base)? == base_bytes
            && bcs::to_bytes(&candidate)? == candidate_bytes
            && bcs::to_bytes(&txs)? == tx_bytes
            && bcs::to_bytes(&expected)? == output_bytes,
        "noncanonical input"
    );
    ensure!(
        txs.len() == 5 && txs.iter().all(|tx| tx.chain_id().id() == 184),
        "wrong setup vector"
    );
    for tx in &txs {
        tx.clone().verify_signature()?;
    }
    let state = InMemoryStateStore::new_with_state_values(base.values);
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let actual = vm.execute(&state, txs, Mode::SequentialOnly)?;
    ensure!(
        bcs::to_bytes(&actual)? == output_bytes
            && actual
                .iter()
                .all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success)),
        "setup output mismatch"
    );
    for output in &actual {
        state.apply_write_set(output.write_set())?;
    }
    let replayed = state.to_btree_map();
    ensure!(
        bcs::to_bytes(&replayed)? == bcs::to_bytes(&candidate.values)?,
        "full state mismatch"
    );
    ensure!(
        state_commitment(&replayed)? == state_commitment(&candidate.values)?,
        "root mismatch"
    );
    println!(
        "full_state_equal=true root={:x}",
        state_commitment(&replayed)?
    );
    Ok(())
}
