//! Replay externally supplied signed transactions without access to signing keys.
//! Each separately built overlay must be tested with its own binary.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::InMemoryStateStore;
use aptos_types::transaction::SignedTransaction;
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings,
    StateSnapshot,
};
use ranvier_core::Mode;
use std::{env, fs, path::Path};

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn checked(path: &Path, expected: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == expected,
        "SHA3-256 mismatch: {}",
        path.display()
    );
    Ok(bytes)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    ensure!((6..=7).contains(&args.len()), "usage: delayed-field-replay DIR PARENT_SHA3 TXS_SHA3 OUTPUTS_SHA3 POSTSTATE_SHA3 PARENT_ROOT [both|sequential|parallel]");
    let selection = args.get(6).map(String::as_str).unwrap_or("both");
    ensure!(
        ["both", "sequential", "parallel"].contains(&selection),
        "invalid execution mode"
    );
    let dir = Path::new(&args[0]);
    let parent_bytes = checked(&dir.join("parent.bcs"), &args[1])?;
    let tx_bytes = checked(&dir.join("transactions.bcs"), &args[2])?;
    let expected_outputs = checked(&dir.join("outputs.bcs"), &args[3])?;
    let expected_post = checked(&dir.join("poststate.bcs"), &args[4])?;
    let parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(parent.tag == *b"RVAPAR01", "invalid parent tag");
    ensure!(
        encode_parent(parent.version, parent.values.clone())? == parent_bytes,
        "noncanonical parent"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?) == args[5],
        "parent root mismatch"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&tx_bytes)?;
    ensure!(
        !txs.is_empty() && bcs::to_bytes(&txs)? == tx_bytes,
        "empty or noncanonical transactions"
    );
    for tx in &txs {
        tx.verify_signature()
            .map_err(|e| anyhow::anyhow!("invalid signature: {e:?}"))?;
    }
    let next = parent
        .version
        .checked_add(txs.len() as u64)
        .context("version overflow")?;
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })?;
    for (label, mode) in [
        ("sequential", Mode::SequentialOnly),
        ("parallel", Mode::ParallelOnly),
    ] {
        if selection != "both" && selection != label {
            continue;
        }
        eprintln!("CONTROL BEGIN {label}");
        let outputs = vm.execute(&state, txs.clone(), mode)?;
        ensure!(
            outputs.len() == txs.len() && bcs::to_bytes(&outputs)? == expected_outputs,
            "output mismatch"
        );
        let mut post = state.to_btree_map();
        apply_outputs(&mut post, &outputs);
        ensure!(
            encode_parent(next, post)? == expected_post,
            "poststate mismatch"
        );
        eprintln!("CONTROL END {label}");
    }
    println!("selected execution outputs and poststate match supplied bytes");
    Ok(())
}
