//! Publish and exercise the compiled Ranvier package on in-memory test genesis.
#[path = "support/default_package.rs"]
mod default_package;
use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::{primary_apt_store, AccountResource, CoinInfoResource, ObjectGroupResource},
    state_store::state_key::StateKey,
    transaction::{EntryFunction, ExecutionStatus, Script, TransactionStatus},
    AptosCoinType, CoinType,
};
use default_package::read_package;
use move_core_types::move_resource::MoveStructType;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
    transaction_argument::TransactionArgument as Arg,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment,
    wire::{encode_batch, encode_parent},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::collections::BTreeSet;
use std::{fs, io::Write, path::PathBuf};

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let package = PathBuf::from(
        args.next()
            .context("usage: vault_smoke <build/Ranvier> [--export DIR]")?,
    );
    let export = if let Some(flag) = args.next() {
        ensure!(flag == "--export", "expected --export DIR");
        Some(PathBuf::from(args.next().context("missing --export DIR")?))
    } else {
        None
    };
    ensure!(args.next().is_none(), "unexpected extra arguments");
    let bundle = read_package(&package)?;
    let code = fs::read(package.join("bytecode_scripts/agent_pay.mv"))?;
    let state = InMemoryStateStore::from_head_genesis();
    let owner = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?);
    let mut keys = aptos_keygen::KeyGen::from_seed([17; 32]);
    let other = Account::new_from_seed(&mut keys);
    let agents = [
        Account::new_from_seed(&mut keys),
        Account::new_from_seed(&mut keys),
    ];
    let recipients = [
        Account::new_from_seed(&mut keys),
        Account::new_from_seed(&mut keys),
    ];
    for account in [
        &owner,
        &other,
        &agents[0],
        &agents[1],
        &recipients[0],
        &recipients[1],
    ] {
        state.store_and_fund_account(account.clone(), 1_000_000_000, 0)?;
    }
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })?;
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    // Treat test genesis and the directly seeded accounts as local version zero.
    // Only signed, successfully applied setup transactions advance this fixture
    // counter; it is not an Aptos ledger version or a checkpoint proof.
    let mut parent_version = 0u64;
    let mut exec_entry = |signer: &Account, seq, module, name, types, args| -> Result<()> {
        let entry = EntryFunction::new(module, Identifier::new(name)?, types, args);
        let tx = signer
            .transaction()
            .sequence_number(seq)
            .gas_unit_price(100)
            .entry_function(entry)
            .sign();
        let outputs = vm.execute(&state, vec![tx], Mode::SequentialOnly)?;
        let out = &outputs[0];
        ensure!(out.status() == &success, "{name}: {:?}", out.status());
        state.apply_write_set(out.write_set())?;
        parent_version += 1;
        Ok(())
    };
    exec_entry(
        &owner,
        0,
        "0x1::code".parse::<ModuleId>()?,
        "publish_package_txn",
        vec![],
        vec![
            bcs::to_bytes(&bundle.metadata)?,
            bcs::to_bytes(&bundle.modules)?,
        ],
    )?;
    let vault = "0xa11ce::payment_vault".parse::<ModuleId>()?;
    let coin = vec!["0x1::aptos_coin::AptosCoin".parse::<TypeTag>()?];
    let owners = [&owner, &other];
    for (i, &signer) in owners.iter().enumerate() {
        let seq = if i == 0 { 1 } else { 0 };
        exec_entry(
            signer,
            seq,
            vault.clone(),
            "create_vault",
            coin.clone(),
            vec![],
        )?;
        exec_entry(
            signer,
            seq + 1,
            vault.clone(),
            "fund_vault",
            coin.clone(),
            vec![bcs::to_bytes(signer.address())?, bcs::to_bytes(&100u64)?],
        )?;
        exec_entry(
            signer,
            seq + 2,
            vault.clone(),
            "issue_capability",
            coin.clone(),
            vec![
                bcs::to_bytes(agents[i].address())?,
                bcs::to_bytes(&100u64)?,
                bcs::to_bytes(&u64::MAX)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&2u64)?,
                bcs::to_bytes(&vec![recipients[i].address()])?,
            ],
        )?;
        println!(
            "vault {i}: owner={} agent={} recipient={} custody=100 budget=100 nonce_window=[0,2)",
            signer.address(),
            agents[i].address(),
            recipients[i].address()
        );
    }
    let payment = |i: usize, seq, nonce| {
        agents[i]
            .transaction()
            .sequence_number(seq)
            .gas_unit_price(100)
            .script(Script::new(
                code.clone(),
                vec![],
                vec![
                    Arg::Address(*owners[i].address()),
                    Arg::U64(1),
                    Arg::U64(nonce),
                    Arg::Address(*recipients[i].address()),
                    Arg::U64(17),
                    Arg::U8Vector(vec![42]),
                ],
            ))
            .sign()
    };
    let batch = vec![payment(0, 0, 0), payment(1, 0, 0), payment(0, 1, 0)];
    let script_hash = aptos_crypto::HashValue::sha3_256_of(&code);
    for tx in &batch {
        tx.verify_signature().context("invalid smoke signature")?;
        println!(
            "signed sender={} sequence={} script_sha3={:x}",
            tx.sender(),
            tx.sequence_number(),
            script_hash
        );
    }
    let parent = state.to_btree_map();
    let parent_root = state_commitment(&parent)?;
    // Both files start at the same immutable parent. The independent fixture
    // omits the final replay; the mixed fixture retains its kept Move abort.
    let export_files = if let Some(dir) = export {
        let chain_id = state.get_chain_id()?.id();
        let a_txns = batch[..2].to_vec();
        let a_output = vm.execute(&state, a_txns.clone(), Mode::SequentialOnly)?;
        let follow_state = state.clone();
        for out in &a_output {
            ensure!(out.status() == &success, "A failed");
            follow_state.apply_write_set(out.write_set())?;
        }
        let a_root = state_commitment(&follow_state.to_btree_map())?;
        let a_version = parent_version + 2;
        let b_txns = vec![payment(0, 1, 1), payment(1, 1, 1), payment(0, 2, 0)];
        let b_output = vm.execute(&follow_state, b_txns.clone(), Mode::SequentialOnly)?;
        ensure!(
            b_output[0].status() == &success
                && b_output[1].status() == &success
                && matches!(
                    b_output[2].status(),
                    TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 205, .. })
                ),
            "unexpected B statuses"
        );
        for out in &b_output {
            follow_state.apply_write_set(out.write_set())?;
        }
        for recipient in &recipients {
            ensure!(
                follow_state.get_apt_balance(*recipient.address())? == 1_000_000_034,
                "A+B balance mismatch"
            );
        }
        let b_state = follow_state.to_btree_map();
        let b_root = state_commitment(&b_state)?;
        let a_file = encode_batch(parent_version, parent_root, chain_id, &a_txns)?;
        let meta = serde_json::json!({"domain":"ranvier-local-ledger-v1","epoch":0,"chain_id":chain_id,"genesis_version":parent_version,"genesis_root":format!("{parent_root:x}")});
        let head = |sequence, version, root: aptos_crypto::HashValue| serde_json::json!({"epoch":0,"sequence":sequence,"version":version,"state_root":format!("{root:x}")});
        Some((
            dir,
            vec![
                ("parent.bcs", encode_parent(parent_version, parent.clone())?),
                (
                    "mixed.bcs",
                    encode_batch(parent_version, parent_root, chain_id, &batch)?,
                ),
                ("independent.bcs", a_file.clone()),
                ("a.bcs", a_file),
                ("b.bcs", encode_batch(a_version, a_root, chain_id, &b_txns)?),
                (
                    "b-alt.bcs",
                    encode_batch(a_version, a_root, chain_id, &b_txns[..1])?,
                ),
                ("a.out.bcs", bcs::to_bytes(&a_output)?),
                ("b.out.bcs", bcs::to_bytes(&b_output)?),
                // Already-consumed signed sequences are discarded without
                // advancing the native version or changing a state value.
                (
                    "discard.bcs",
                    encode_batch(a_version + 3, b_root, chain_id, &a_txns)?,
                ),
                ("final.bcs", encode_parent(a_version + 3, b_state)?),
                ("anchor.json", serde_json::to_vec(&meta)?),
                (
                    "genesis-head.json",
                    serde_json::to_vec(&head(0, parent_version, parent_root))?,
                ),
                (
                    "a-head.json",
                    serde_json::to_vec(&head(1, a_version, a_root))?,
                ),
                (
                    "b-head.json",
                    serde_json::to_vec(&head(2, a_version + 3, b_root))?,
                ),
            ],
        ))
    } else {
        None
    };
    let serial = vm.execute(&state, batch.clone(), Mode::SequentialOnly)?;
    let outputs = vm.execute(&state, batch.clone(), Mode::ParallelOnly)?;
    ensure!(
        outputs == vm.execute(&state, batch, Mode::BothComparison)?,
        "comparison mode diverged"
    );
    ensure!(serial == outputs, "VM outputs diverged");
    let mut serial_state = parent.clone();
    let mut parallel_state = parent;
    apply_outputs(&mut serial_state, &serial);
    apply_outputs(&mut parallel_state, &outputs);
    let serial_root = state_commitment(&serial_state)?;
    let parallel_root = state_commitment(&parallel_state)?;
    ensure!(
        serial_root == parallel_root && serial_root != parent_root,
        "state roots mismatch or unchanged"
    );
    println!(
        "backend={} parent={:x} sequential={:x} block_stm={:x}",
        AptosExecutor::BACKEND,
        parent_root,
        serial_root,
        parallel_root
    );
    ensure!(
        outputs[0].status() == &success && outputs[1].status() == &success,
        "expected two settlements"
    );
    ensure!(
        matches!(
            outputs[2].status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 205, .. })
        ),
        "nonce replay: {:?}",
        outputs[2].status()
    );
    let key_sets: Vec<BTreeSet<_>> = outputs
        .iter()
        .map(|o| o.write_set().write_op_iter().map(|(key, _)| key).collect())
        .collect();
    for (i, out) in outputs.iter().enumerate() {
        println!(
            "tx {i}: {:?} gas={} events={} writes={} keys={:?}",
            out.status(),
            out.gas_used(),
            out.events().len(),
            key_sets[i].len(),
            key_sets[i]
        );
        state.apply_write_set(out.write_set())?;
    }
    let object_group =
        |address| StateKey::resource_group(&address, &ObjectGroupResource::struct_tag());
    let apt_metadata = object_group(AccountAddress::TEN);
    let coin_info = state
        .get_resource::<CoinInfoResource<AptosCoinType>>(AptosCoinType::coin_info_address())?
        .context("missing CoinInfo")?;
    let supply = coin_info.supply_aggregator_state_key();
    let shared: BTreeSet<_> = key_sets[0].intersection(&key_sets[1]).copied().collect();
    println!("shared write keys for distinct vaults: {shared:?}");
    ensure!(
        shared.is_subset(&BTreeSet::from([&apt_metadata, &supply])),
        "unexpected shared keys"
    );
    let account_key = StateKey::resource_typed::<AccountResource>(agents[0].address())?;
    let gas_store = object_group(primary_apt_store(*agents[0].address()));
    ensure!(
        key_sets[2] == BTreeSet::from([&apt_metadata, &gas_store, &account_key]),
        "kept abort wrote unexpected state"
    );
    for (i, agent) in agents.iter().enumerate() {
        let sequence = state
            .get_resource::<AccountResource>(*agent.address())?
            .context("missing account")?
            .sequence_number();
        let expected_sequence = if i == 0 { 2 } else { 1 };
        ensure!(
            sequence == expected_sequence,
            "unexpected sender sequence {sequence}"
        );
    }
    for recipient in recipients {
        let balance = state.get_apt_balance(*recipient.address())?;
        ensure!(
            balance == 1_000_000_017,
            "unexpected recipient balance {balance}"
        );
    }
    println!("Both recipients gained exactly 17; replay did not transfer assets.");
    if let Some((dir, files)) = export_files {
        fs::create_dir(&dir)
            .with_context(|| format!("create new export directory {}", dir.display()))?;
        for (name, bytes) in files {
            let path = dir.join(name);
            fs::File::create_new(&path)
                .and_then(|mut file| file.write_all(&bytes))
                .with_context(|| format!("write new fixture {}", path.display()))?;
        }
        println!(
            "Exported parent and both batches to {} (synthetic local version {parent_version})",
            dir.display()
        );
    }
    Ok(())
}
