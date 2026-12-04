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

fn total_supply(state: &InMemoryStateStore) -> Result<u128> {
    let result = aptos_vm::AptosVM::execute_view_function(
        state,
        "0x1::coin".parse()?,
        move_core_types::identifier::Identifier::new("supply")?,
        vec!["0x1::tao_coin::TaoCoin".parse()?],
        vec![],
        2_000_000,
    )
    .values
    .map_err(|e| anyhow::anyhow!("failed to read total TaoCoin supply: {e:?}"))?;
    let [value] = result.as_slice() else {
        anyhow::bail!("unexpected number of supply values")
    };
    bcs::from_bytes::<Option<u128>>(value)?.ok_or_else(|| anyhow::anyhow!("supply is untracked"))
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
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "unexpected withdrawal framework"
    );
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let instance: move_core_types::account_address::AccountAddress =
        "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb".parse()?;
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
        let before_supply = total_supply(&state)?;
        let got = vm.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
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
        ensure!(bcs::to_bytes(&got[0])? == fs::read(fixture.join(output_file))?, "canonical output byte mismatch: {txn_file}");
        state.apply_write_set(got[0].write_set())?;
        println!("postroot {txn_file}: {:x}", state_commitment(&state.to_btree_map())?);
        // Illustrative settlement context only: neither window has an accepted L1 head.
        let mut outbox = ranvier_aptos_executor::withdrawal_effects::WithdrawalOutbox::new(
            instance.into_bytes(),
            0,
            if expected_success { 1 } else { 2 },
        );
        outbox.observe(&tx, &got[0], before_supply, total_supply(&state)?)?;
        let root = ranvier_core::tao_statement::outbox_root(outbox.leaves()).expect("valid leaves");
        if expected_success {
            let [leaf] = outbox.leaves() else {
                anyhow::bail!("expected one withdrawal")
            };
            println!("obligation bytes: {}", ranvier_core::sha256::hex(&leaf.bytes().expect("valid leaf")));
            ensure!(
                leaf.amount == 40_000
                    && ranvier_core::sha256::hex(&leaf.intent)
                        == "7c226e9fd31b7818f7aec69e97123a3f3b25b1e9029488c9ac8424ed8138290c",
                "wrong withdrawal obligation"
            );
            ensure!(
                ranvier_core::sha256::hex(&root)
                    == "f78dec0ddde6eb07791310afbbd45c4a78b84a5415e22484ff33c3b5960dcdbd",
                "wrong qualification outbox root"
            );
        } else {
            ensure!(
                outbox.leaves().is_empty() && root == [0; 32],
                "replay issued an obligation"
            );
        }
        println!(
            "qualification only: obligations={} root={}",
            outbox.leaves().len(),
            ranvier_core::sha256::hex(&root)
        );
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
