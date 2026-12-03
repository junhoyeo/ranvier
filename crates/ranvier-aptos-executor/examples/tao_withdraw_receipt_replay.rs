//! Replay the value-free, already-signed local diagnostic; no keys or network.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
};
use ranvier_aptos_executor::{state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn main() -> Result<()> {
    let fixture = PathBuf::from(std::env::args_os().nth(1).expect("fixture directory"));
    let bytes = fs::read(fixture.join("parent.bcs"))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "5bd0ca74603fc0a90875cad32febe4b873e66b63a9f63e45d861f44a77a3dabe",
        "wrong parent bytes"
    );
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 9,
        "wrong parent format/version"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?)
            == "4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9",
        "wrong parent root"
    );
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    for (txn_file, output_file, expected_success) in [
        ("transaction.bcs", "output.bcs", true),
        ("replay-transaction.bcs", "replay-output.bcs", false),
    ] {
        let tx: SignedTransaction = bcs::from_bytes(&fs::read(fixture.join(txn_file))?)?;
        let expected: TransactionOutput = bcs::from_bytes(&fs::read(fixture.join(output_file))?)?;
        let got = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
        ensure!(
            got.len() == 1 && got[0] == expected,
            "output mismatch: {txn_file}"
        );
        if expected_success {
            ensure!(
                got[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "withdrawal not successful"
            );
        } else {
            ensure!(
                matches!(
                    got[0].status(),
                    TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 4, .. })
                ),
                "replay not rejected"
            );
        }
        state.apply_write_set(got[0].write_set())?;
        if expected_success {
            ensure!(
                format!("{:x}", state_commitment(&state.to_btree_map())?)
                    == "36d7c54df8464b38a0e78a4a22466b89c2f2d74525be161d6be76dd53c613b1b",
                "wrong withdrawal postroot"
            );
        }
        println!("{txn_file}: expected output reproduced");
    }
    Ok(())
}
