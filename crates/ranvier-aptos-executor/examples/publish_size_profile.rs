// SPDX-License-Identifier: AGPL-3.0-or-later
//! Measure one package publish against the default local executor policy.
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{EntryFunction, ExecutionStatus, TransactionStatus};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{AptosExecutor, ExecutionSettings};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};
/// One staged chunk: bytes payload, its module indices, and the module bytecode.
type StageChunk = (Vec<u8>, Vec<u16>, Vec<Vec<u8>>);

/// Publish the Aave dependency graph in one local state using the pinned staging module.
fn profile_aave() -> Result<()> {
    let root = PathBuf::from(
        std::env::args_os()
            .nth(2)
            .context("expected repository root")?,
    );
    let staging = root.join("target/aave-profile-staging/build/Staging");
    let state = InMemoryStateStore::from_head_genesis();
    let vm = AptosExecutor::new(ExecutionSettings::default())?;
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    let deployer = Account::new_genesis_account(AccountAddress::from_hex_literal("0xcafe")?);
    state.store_and_fund_account(deployer.clone(), 1_000_000_000, 0)?;
    let metadata = fs::read(staging.join("package-metadata.bcs"))?;
    let module = fs::read(staging.join("bytecode_modules/large_packages.mv"))?;
    let entry = EntryFunction::new(
        "0x1::code".parse()?,
        Identifier::new("publish_package_txn")?,
        vec![],
        vec![bcs::to_bytes(&metadata)?, bcs::to_bytes(&vec![module])?],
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
        "staging gas={} status={:?}",
        out[0].gas_used(),
        out[0].status()
    );
    ensure!(out[0].status() == &success, "staging deployment failed");
    state.apply_write_set(out[0].write_set())?;
    let packages = [
        ("aave-config/build/AaveConfig", "0x42"),
        ("aave-math/build/AaveMath", "0x43"),
        ("aave-acl/build/AaveAcl", "0x44"),
        ("local-feeds/build/LocalFeeds", "0x46"),
        ("aave-oracle/build/AaveOracle", "0x45"),
        ("aave-pool/build/AavePool", "0x48"),
    ];
    let mut total = 0u64;
    let mut max = 0u64;
    let mut count = 0u64;
    for (path, address) in packages {
        let package = root.join("move-vendor/aave").join(path);
        let metadata = fs::read(package.join("package-metadata.bcs"))?;
        let mut files = fs::read_dir(package.join("bytecode_modules"))?
            .map(|e| e.map(|x| x.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        files.retain(|p| p.extension().is_some_and(|ext| ext == "mv"));
        files.sort();
        let modules = files
            .iter()
            .map(fs::read)
            .collect::<std::io::Result<Vec<_>>>()?;
        let owner = Account::new_genesis_account(AccountAddress::from_hex_literal(address)?);
        state.store_and_fund_account(owner.clone(), 1_000_000_000, 0)?;
        // A stage call appends both metadata and indexed module bytecode.
        // Keep payloads below the ordinary transaction size limit, including framing.
        let mut chunks: Vec<StageChunk> = metadata
            .chunks(30_000)
            .map(|part| (part.to_vec(), vec![], vec![]))
            .collect();
        let mut group: Vec<Vec<u8>> = vec![];
        let mut indices: Vec<u16> = vec![];
        let mut size = 0usize;
        for (i, module) in modules.iter().enumerate() {
            ensure!(
                module.len() <= 30_000,
                "individual module exceeds chunk budget"
            );
            if size + module.len() > 30_000 && !group.is_empty() {
                chunks.push((
                    vec![],
                    std::mem::take(&mut indices),
                    std::mem::take(&mut group),
                ));
                size = 0;
            }
            size += module.len();
            indices.push(i as u16);
            group.push(module.clone());
        }
        if !group.is_empty() {
            chunks.push((vec![], indices, group));
        }
        println!(
            "package={} address={} modules={} bytecode={} metadata={} chunks={}",
            path,
            address,
            modules.len(),
            modules.iter().map(Vec::len).sum::<usize>(),
            metadata.len(),
            chunks.len()
        );
        for (i, (metadata_part, indices, group)) in chunks.iter().enumerate() {
            let function = if i + 1 == chunks.len() {
                "stage_code_chunk_and_publish_to_account"
            } else {
                "stage_code_chunk"
            };
            let entry = EntryFunction::new(
                "0xcafe::large_packages".parse()?,
                Identifier::new(function)?,
                vec![],
                vec![
                    bcs::to_bytes(metadata_part)?,
                    bcs::to_bytes(indices)?,
                    bcs::to_bytes(group)?,
                ],
            );
            let tx = owner
                .transaction()
                .sequence_number(i as u64)
                .gas_unit_price(100)
                .max_gas_amount(2_000_000)
                .entry_function(entry)
                .sign();
            let bytes = bcs::to_bytes(&tx)?.len();
            let out = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
            let gas = out[0].gas_used();
            println!(
                "chunk={} bytes={} gas={} status={:?}",
                i + 1,
                bytes,
                gas,
                out[0].status()
            );
            ensure!(
                out[0].status() == &success,
                "package {path} chunk {} failed",
                i + 1
            );
            count += 1;
            total += gas;
            max = max.max(gas);
            state.apply_write_set(out[0].write_set())?;
        }
    }
    println!("total_chunks={count} total_gas={total} max_gas={max}");
    Ok(())
}

fn main() -> Result<()> {
    if std::env::args_os().nth(1).is_some_and(|x| x == "--aave") {
        return profile_aave();
    }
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
