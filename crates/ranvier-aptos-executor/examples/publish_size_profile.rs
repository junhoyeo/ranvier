// SPDX-License-Identifier: AGPL-3.0-or-later
//! Measure one package publish against the default local executor policy.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{EntryFunction, ExecutionStatus, TransactionStatus};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let package = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .context("expected build package directory")?,
    );
    let metadata = fs::read(package.join("package-metadata.bcs"))?;
    let mut files = fs::read_dir(package.join("bytecode_modules"))?
        .map(|e| e.map(|x| x.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    files.retain(|path| path.extension().is_some_and(|ext| ext == "mv"));
    files.sort();
    let modules = files
        .iter()
        .map(fs::read)
        .collect::<std::io::Result<Vec<_>>>()?;
    let size: usize = modules.iter().map(Vec::len).sum();
    let state = InMemoryStateStore::from_head_genesis();
    let owner = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?);
    state.store_and_fund_account(owner.clone(), 1_000_000_000, 0)?;
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    let entry = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&modules)?],
    );
    let tx = owner
        .transaction()
        .sequence_number(0)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign();
    let signed_bytes = bcs::to_bytes(&tx)?.len();
    let output = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
    println!("modules={} bytecode_bytes={} metadata_bytes={} signed_tx_bytes={} max_gas=2000000 gas_used={} status={:?}", modules.len(), size, metadata.len(), signed_bytes, output[0].gas_used(), output[0].status());
    if let Some(staging_path) = std::env::args_os().nth(2) {
        let staging_path = PathBuf::from(staging_path);
        let staging_metadata = fs::read(staging_path.join("package-metadata.bcs"))?;
        let staging_module = fs::read(staging_path.join("bytecode_modules/large_packages.mv"))?;
        let deployer = Account::new_genesis_account(AccountAddress::from_hex_literal("0xcafe")?);
        state.store_and_fund_account(deployer.clone(), 1_000_000_000, 0)?;
        let entry = EntryFunction::new(
            "0x1::code".parse()?,
            Identifier::new("publish_package_txn")?,
            vec![],
            vec![
                bcs::to_bytes(&staging_metadata)?,
                bcs::to_bytes(&vec![staging_module])?,
            ],
        );
        let tx = deployer
            .transaction()
            .sequence_number(0)
            .gas_unit_price(100)
            .max_gas_amount(2_000_000)
            .entry_function(entry)
            .sign();
        let out = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
        println!(
            "staging publish gas={} status={:?}",
            out[0].gas_used(),
            out[0].status()
        );
        ensure!(
            out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "staging publish failed"
        );
        state.apply_write_set(out[0].write_set())?;
        let groups: Vec<_> = modules.chunks(8).collect();
        let mut total = 0;
        for (group_idx, group) in groups.iter().enumerate() {
            let indices: Vec<u16> = (group_idx * 8..group_idx * 8 + group.len())
                .map(|i| i as u16)
                .collect();
            let metadata_part = if group_idx == 0 {
                metadata.clone()
            } else {
                vec![]
            };
            let function = if group_idx + 1 == groups.len() {
                "stage_code_chunk_and_publish_to_account"
            } else {
                "stage_code_chunk"
            };
            let entry = EntryFunction::new(
                "0xcafe::large_packages".parse()?,
                Identifier::new(function)?,
                vec![],
                vec![
                    bcs::to_bytes(&metadata_part)?,
                    bcs::to_bytes(&indices)?,
                    bcs::to_bytes(group)?,
                ],
            );
            let tx = owner
                .transaction()
                .sequence_number(group_idx as u64)
                .gas_unit_price(100)
                .max_gas_amount(2_000_000)
                .entry_function(entry)
                .sign();
            let bytes = bcs::to_bytes(&tx)?.len();
            let out = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
            println!(
                "chunk={} signed_bytes={} gas={} status={:?}",
                group_idx + 1,
                bytes,
                out[0].gas_used(),
                out[0].status()
            );
            ensure!(
                out[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
                "chunk failed"
            );
            total += out[0].gas_used();
            state.apply_write_set(out[0].write_set())?;
        }
        println!("chunk_count={} total_gas={}", groups.len(), total);
    }
    Ok(())
}
