// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local measurement helper: which state keys does the transaction
//! execution itself read on the pinned witness (no view functions)?
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::{SignedTransaction, TransactionOutput},
};
use ranvier_aptos_executor::{authenticated_state::WitnessState, AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use serde::Deserialize;
use std::{collections::BTreeSet, fs};

#[derive(Deserialize)]
struct Batch {
    tag: [u8; 8],
    _build_identity: String,
    _chain_id: u8,
    _parent_version: u64,
    _parent_root: HashValue,
    transactions: Vec<Vec<u8>>,
}

fn main() -> Result<()> {
    let witness_path = std::env::args().nth(1).expect("witness path");
    let envelope_path = std::env::args().nth(2).expect("envelope path");
    let root =
        HashValue::from_hex("d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0")?;
    let bytes = fs::read(witness_path)?;
    let envelope = fs::read(envelope_path)?;
    let state = WitnessState::new(root, 7, &bytes)?;
    let frame: Batch = bcs::from_bytes(&envelope)?;
    ensure!(frame.tag == *b"RVLBAT01", "wrong tag");
    let txs: Vec<SignedTransaction> = frame
        .transactions
        .iter()
        .map(|tx| bcs::from_bytes::<SignedTransaction>(tx))
        .collect::<Result<Vec<_>, _>>()?;
    println!("txs = {}", txs.len());
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs: Vec<TransactionOutput> = executor.execute(&state, txs, Mode::SequentialOnly)?;
    for (i, output) in outputs.iter().enumerate() {
        println!("tx{i}: {:?}", output.status());
    }
    let accessed: BTreeSet<StateKey> = state.accessed_keys()?;
    let missing = state.missing_keys()?;
    println!(
        "--- tx execution: accessed={} missing={}",
        accessed.len(),
        missing.len()
    );
    for key in &accessed {
        println!("    {:?}", key);
    }
    Ok(())
}
