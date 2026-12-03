//! Key-free re-execution of the local chain184 v9 withdrawal and nonce replay.
//! No proof, network submission, settlement authority or signer is involved.
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings,
    StateSnapshot,
};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};
#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl aptos_types::state_store::TStateView for Parent {
    type Key = aptos_types::state_store::state_key::StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(
        &self,
    ) -> aptos_types::state_store::StateViewResult<
        aptos_types::state_store::state_storage_usage::StateStorageUsage,
    > {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(
        &self,
        key: &Self::Key,
    ) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot>
    {
        Ok(
            aptos_types::state_store::state_slot::StateSlot::from_db_get(
                self.values
                    .get(key)
                    .cloned()
                    .map(|value| (self.version, value)),
            ),
        )
    }
}
fn main() -> Result<()> {
    let directory = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("usage: chain184_linear_receipt_replay CORPUS"))?,
    );
    let parent_bytes = fs::read(directory.join("v9-parent.bcs"))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&parent_bytes))
            == "8b24395a6053205cdcd22a3d4a9f23fcf9a1ddaa2856d99144542679292fd445",
        "wrong v9 parent"
    );
    let mut parent: Parent = bcs::from_bytes(&parent_bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01"
            && parent.version == 9
            && bcs::to_bytes(&parent)? == parent_bytes
            && format!("{:x}", state_commitment(&parent.values)?)
                == "a36f4934f8ab5cd6b7b6a95949bfef05fe5d65e0fa5be331d1b63f1730d5dab1",
        "untrusted v9 parent"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    for (step, tx_file, outputs_file, next_file, tx_digest, output_digest, next_root) in [
        (
            0,
            "withdraw-transaction.bcs",
            "withdraw-outputs.bcs",
            "v10-parent.bcs",
            "c177f128dff3a80269c9eecd87d3e5db4cc3d3ab2340efd8cf47bf9023197562",
            "09b2bc8949bcee0dabdf7e3b647ce5a4306f45226247815fb665fa1bf1fc8f2e",
            "6314e27a1a5c5e08450311ffe15c041c952021a9e60f311c29105f944bc9bba4",
        ),
        (
            1,
            "replay-transaction.bcs",
            "replay-outputs.bcs",
            "v11-parent.bcs",
            "026b507ef75fb62b1566025b6701a90899e8de292a39f33f8a05b26414ce6681",
            "81b7120a672f726996d9f4b26b0bd09b27fea413cdbd948881dead188fcd071d",
            "c14f754416a0e64927603cfe191227dff9d9444b3a646dd18811ace426ab6838",
        ),
    ] {
        let tx_bytes = fs::read(directory.join(tx_file))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&tx_bytes)) == tx_digest,
            "wrong signed input"
        );
        let tx: SignedTransaction = bcs::from_bytes(&tx_bytes)?;
        ensure!(
            bcs::to_bytes(&tx)? == tx_bytes && tx.chain_id().id() == 184,
            "invalid signed input"
        );
        tx.verify_signature()?;
        let expected_bytes = fs::read(directory.join(outputs_file))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&expected_bytes)) == output_digest,
            "wrong retained outputs"
        );
        let expected: Vec<TransactionOutput> = bcs::from_bytes(&expected_bytes)?;
        let got = vm.execute(&parent, vec![tx], Mode::SequentialOnly)?;
        ensure!(got == expected && got.len() == 1, "complete output differs");
        if step == 0 {
            ensure!(
                got[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "withdrawal failed"
            )
        } else {
            ensure!(
                matches!(got[0].status(),TransactionStatus::Keep(ExecutionStatus::MoveAbort {location,code:4,..}) if location == &move_core_types::vm_status::AbortLocation::Module("0x1::tao_withdraw".parse()?)),
                "replay not rejected"
            )
        }
        apply_outputs(&mut parent.values, &got);
        parent.version = parent
            .version
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("version exhausted"))?;
        ensure!(
            format!("{:x}", state_commitment(&parent.values)?) == next_root
                && encode_parent(parent.version, parent.values.clone())?
                    == fs::read(directory.join(next_file))?,
            "poststate mismatch"
        );
        println!(
            "step={step} version={} root={next_root} complete-output-and-state matched",
            parent.version
        );
    }
    Ok(())
}
