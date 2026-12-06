// SPDX-License-Identifier: AGPL-3.0-or-later
//! Unbuilt local diagnostic. Synthetic issuance is not authenticated L1 funding.
#[path = "support/v3_plain_supply.rs"]
mod v3_plain_supply;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_transaction_simulation::Account;
use aptos_types::{
    chain_id::ChainId,
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{EntryFunction, ExecutionStatus, SignedTransaction, TransactionStatus},
};
use aptos_vm::AptosVM;
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_aptos_executor::{
    profile::framework_digest,
    tao_system_dispatch::{dispatch, Deposit},
    wire::deposit_transition::move_prefix,
};
use ranvier_core::{tao_deposit_witness::DepositWitness, tao_deposits::DepositPrefix, Mode};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
impl TStateView for Parent {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.values.get(key).cloned().map(|v| (self.version, v)),
        ))
    }
}
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(dir.join(name))?
        .write_all(bytes)?;
    Ok(())
}
// Input is exactly the 32-byte seed from a locally generated diagnostic key.
// Keys must be stored outside the checkout and never appear in evidence output.
fn account(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)?;
    ensure!(bytes.len() == 32, "expected a raw 32-byte local test seed");
    let private = Ed25519PrivateKey::try_from(bytes.as_slice())?;
    let public = Ed25519PublicKey::from(&private);
    Ok(Account::with_keypair(private, public))
}
fn modules(path: &Path) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let metadata = fs::read(path.join("package-metadata.bcs"))?;
    let mut paths = fs::read_dir(path.join("bytecode_modules"))?
        .map(|x| x.map(|e| e.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.retain(|p| p.extension().is_some_and(|ext| ext == "mv"));
    paths.sort();
    ensure!(!paths.is_empty(), "empty package");
    Ok((
        metadata,
        paths
            .iter()
            .map(fs::read)
            .collect::<std::io::Result<Vec<_>>>()?,
    ))
}
fn tx(
    who: &Account,
    seq: u64,
    module: ModuleId,
    fun: &str,
    args: Vec<Vec<u8>>,
) -> Result<SignedTransaction> {
    let entry = EntryFunction::new(module, Identifier::new(fun)?, vec![], args);
    Ok(who
        .transaction()
        .sequence_number(seq)
        .chain_id(ChainId::new(184))
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(entry)
        .sign())
}
fn execute(
    vm: &AptosExecutor,
    parent: &mut Parent,
    txn: SignedTransaction,
    dir: &Path,
    label: &str,
    success: bool,
) -> Result<()> {
    let root = state_commitment(&parent.values)?;
    write_new(dir, &format!("{label}.parent.bcs"), &bcs::to_bytes(parent)?)?;
    write_new(dir, &format!("{label}.parent-root.bin"), root.as_ref())?;
    write_new(
        dir,
        &format!("{label}.signed.bcs"),
        &bcs::to_bytes(&vec![txn.clone()])?,
    )?;
    let outputs = vm.execute(parent, vec![txn], Mode::SequentialOnly)?;
    ensure!(outputs.len() == 1, "wrong output count");
    write_new(
        dir,
        &format!("{label}.native-output.bcs"),
        &bcs::to_bytes(&outputs)?,
    )?;
    if success {
        ensure!(
            outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "{label} failed: {:?}",
            outputs[0].status()
        );
    } else {
        let expected: ModuleId = "0x1::fungible_asset".parse()?;
        ensure!(
            matches!(outputs[0].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort {
            location: move_core_types::vm_status::AbortLocation::Module(m), code: 0x50003, ..
        }) if *m == expected),
            "unexpected {label} status: {:?}",
            outputs[0].status()
        );
    }
    apply_outputs(&mut parent.values, &outputs);
    parent.version = parent.version.checked_add(1).context("version overflow")?;
    let post = state_commitment(&parent.values)?;
    write_new(
        dir,
        &format!("{label}.post-parent.bcs"),
        &bcs::to_bytes(parent)?,
    )?;
    write_new(dir, &format!("{label}.native-post-root.bin"), post.as_ref())?;
    println!(
        "{label} pre={root} post={post} gas={} status={:?}",
        outputs[0].gas_used(),
        outputs[0].status()
    );
    Ok(())
}
fn module(address: AccountAddress, name: &str) -> Result<ModuleId> {
    Ok(ModuleId::new(address, Identifier::new(name)?))
}
fn view(parent: &Parent, id: ModuleId, name: &str, args: Vec<Vec<u8>>) -> Result<Vec<Vec<u8>>> {
    AptosVM::execute_view_function(parent, id, Identifier::new(name)?, vec![], args, 2_000_000)
        .values
        .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))
}
fn main() -> Result<()> {
    let a: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_path, witness_path, publisher_seed, user_seed, assets_build, clmm_build, fixture_build, staging_build, output_dir] =
        a.as_slice()
    else {
        anyhow::bail!("usage: v3_clmm_capture GENESIS DEPOSIT_WITNESS PUBLISHER_SEED USER_SEED ASSETS_BUILD CLMM_BUILD FIXTURE_BUILD STAGING_BUILD EMPTY_DIR");
    };
    let bytes = fs::read(parent_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "35bf4f9d2c83579c79d3504942bcbd14a0621c084cab55d0b7f018ecc969e94e",
        "genesis bytes mismatch"
    );
    let mut parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 0 && bcs::to_bytes(&parent)? == bytes,
        "invalid genesis"
    );
    let root = state_commitment(&parent.values)?;
    ensure!(
        format!("{root:x}") == "a57b8a045e9c920e0c44d060f37c90b5e3673df4959e0067d667744383be15f5"
            && framework_digest(&parent.values)?
                == "558cf90cd194839b787f1cbc31c27b76783f76eaa8673a86c9c2fa4b23101000",
        "genesis identity mismatch"
    );
    let publisher = account(Path::new(publisher_seed))?;
    let user = account(Path::new(user_seed))?;
    ensure!(
        publisher.address() != user.address(),
        "accounts must differ"
    );
    let dir = Path::new(output_dir);
    ensure!(
        dir.is_dir() && fs::read_dir(dir)?.next().is_none(),
        "output directory must be empty"
    );
    let witness_bytes = fs::read(witness_path)?;
    let witness = DepositWitness::decode(&witness_bytes)
        .map_err(|e| anyhow::anyhow!("invalid synthetic witness: {e:?}"))?;
    ensure!(
        witness.encode() == witness_bytes
            && witness.pre_version == 0
            && witness.pre_state_root == *root.as_ref()
            && witness.old == DepositPrefix::default()
            && witness.records.len() == 2
            && witness.verifies_fold(),
        "invalid synthetic ancestry"
    );
    let expected_instance: AccountAddress =
        "0x888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb".parse()?;
    ensure!(
        witness.instance == expected_instance.into_bytes(),
        "wrong synthetic instance"
    );
    for (i, (account, amount)) in [(&publisher, 10_000_000_000u64), (&user, 1_000_000_000u64)]
        .iter()
        .enumerate()
    {
        let record = &witness.records[i];
        ensure!(
            record.move_receiver == account.address().into_bytes()
                && record.native_refund_account == record.move_receiver
                && record.amount_rao == *amount,
            "synthetic deposit differs from local accounts or approved test amounts"
        );
    }
    ensure!(
        v3_plain_supply::supply(&parent)? == 0
            && move_prefix(&parent, &witness.instance)? == witness.old,
        "genesis must be strict zero"
    );
    write_new(dir, "synthetic-deposit-witness.bin", &witness_bytes)?;
    let mut prefix = witness.old;
    for (i, record) in witness.records.iter().enumerate() {
        let receiver = AccountAddress::new(record.move_receiver);
        let before = v3_plain_supply::balance(&parent, receiver)?;
        ensure!(
            before == 0 && move_prefix(&parent, &witness.instance)? == prefix,
            "unexpected synthetic receiver or prefix"
        );
        let label = format!("deposit-{i}");
        write_new(
            dir,
            &format!("{label}.parent.bcs"),
            &bcs::to_bytes(&parent)?,
        )?;
        let pre_root = state_commitment(&parent.values)?;
        write_new(dir, &format!("{label}.parent-root.bin"), pre_root.as_ref())?;
        let output = dispatch(
            &parent,
            &Deposit {
                instance: witness.instance,
                receiver,
                refund: AccountAddress::new(record.native_refund_account),
                index: prefix.count,
                rao: record.amount_rao,
            },
        )?;
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "synthetic system dispatch failed"
        );
        write_new(
            dir,
            &format!("{label}.native-output.bcs"),
            &bcs::to_bytes(&vec![output.clone()])?,
        )?;
        apply_outputs(&mut parent.values, &[output]);
        parent.version += 1;
        prefix = prefix
            .append(&witness.instance, record)
            .context("invalid prefix step")?;
        ensure!(
            move_prefix(&parent, &witness.instance)? == prefix
                && v3_plain_supply::supply(&parent)? == prefix.cumulative_rao
                && v3_plain_supply::balance(&parent, receiver)? == before + record.amount_rao,
            "synthetic deposit post-state mismatch"
        );
        let post = state_commitment(&parent.values)?;
        write_new(
            dir,
            &format!("{label}.post-parent.bcs"),
            &bcs::to_bytes(&parent)?,
        )?;
        write_new(dir, &format!("{label}.native-post-root.bin"), post.as_ref())?;
    }
    ensure!(
        parent.version == 2 && prefix == witness.end,
        "synthetic replay boundary mismatch"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let address = *publisher.address();
    let mut seq = 0;
    for (label, path) in [
        ("publish-assets", assets_build),
        ("publish-staging", staging_build),
    ] {
        let (meta, mods) = modules(Path::new(path))?;
        let call = tx(
            &publisher,
            seq,
            "0x1::code".parse()?,
            "publish_package_txn",
            vec![bcs::to_bytes(&meta)?, bcs::to_bytes(&mods)?],
        )?;
        execute(&vm, &mut parent, call, dir, label, true)?;
        seq += 1;
    }
    let (meta, mods) = modules(Path::new(clmm_build))?;
    let chunks: Vec<_> = mods.chunks(4).collect();
    let stage = module(address, "large_packages")?;
    for (n, chunk) in chunks.iter().enumerate() {
        let indices: Vec<u16> = (n * 4..n * 4 + chunk.len()).map(|i| i as u16).collect();
        let function = if n + 1 == chunks.len() {
            "stage_code_chunk_and_publish_to_account"
        } else {
            "stage_code_chunk"
        };
        let piece = if n == 0 { meta.clone() } else { vec![] };
        let call = tx(
            &publisher,
            seq,
            stage.clone(),
            function,
            vec![
                bcs::to_bytes(&piece)?,
                bcs::to_bytes(&indices)?,
                bcs::to_bytes(chunk)?,
            ],
        )?;
        execute(
            &vm,
            &mut parent,
            call,
            dir,
            &format!("publish-clmm-{n:03}"),
            true,
        )?;
        seq += 1;
    }
    let (meta, mods) = modules(Path::new(fixture_build))?;
    let call = tx(
        &publisher,
        seq,
        "0x1::code".parse()?,
        "publish_package_txn",
        vec![bcs::to_bytes(&meta)?, bcs::to_bytes(&mods)?],
    )?;
    execute(&vm, &mut parent, call, dir, "publish-fixture", true)?;
    seq += 1;
    let fixture = module(address, "fixture")?;
    let assets = module(address, "assets")?;
    let call = tx(&publisher, seq, fixture.clone(), "approve", vec![])?;
    execute(&vm, &mut parent, call, dir, "approve-assets", true)?;
    seq += 1;
    let x = view(&parent, fixture.clone(), "x", vec![])?;
    ensure!(x.len() == 1, "bad asset view arity");
    let asset: AccountAddress = bcs::from_bytes(&x[0])?;
    let call = tx(
        &publisher,
        seq,
        assets,
        "mint",
        vec![
            bcs::to_bytes(&asset)?,
            bcs::to_bytes(user.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
    )?;
    execute(&vm, &mut parent, call, dir, "mint-x", true)?;
    seq += 1;
    let call = tx(
        &publisher,
        seq,
        fixture.clone(),
        "mint_y",
        vec![
            bcs::to_bytes(user.address())?,
            bcs::to_bytes(&1_000_000u64)?,
        ],
    )?;
    execute(&vm, &mut parent, call, dir, "mint-y", true)?;
    seq += 1;
    let call = tx(&user, 0, fixture.clone(), "setup", vec![])?;
    execute(&vm, &mut parent, call, dir, "pool-setup", true)?;
    let before = view(
        &parent,
        fixture.clone(),
        "snapshot",
        vec![bcs::to_bytes(user.address())?],
    )?;
    ensure!(before.len() == 5, "bad snapshot arity");
    let call = tx(&user, 1, fixture.clone(), "swap", vec![])?;
    execute(&vm, &mut parent, call, dir, "swap", true)?;
    let after = view(
        &parent,
        fixture.clone(),
        "snapshot",
        vec![bcs::to_bytes(user.address())?],
    )?;
    ensure!(
        after.len() == 5 && before[1..].iter().zip(&after[1..]).all(|(a, b)| a != b),
        "swap did not change pool reserves and both user asset balances"
    );
    let call = tx(
        &publisher,
        seq,
        fixture.clone(),
        "set_frozen",
        vec![bcs::to_bytes(user.address())?, bcs::to_bytes(&true)?],
    )?;
    execute(&vm, &mut parent, call, dir, "freeze", true)?;
    let frozen = view(
        &parent,
        fixture.clone(),
        "snapshot",
        vec![bcs::to_bytes(user.address())?],
    )?;
    let call = tx(&user, 2, fixture.clone(), "swap", vec![])?;
    execute(&vm, &mut parent, call, dir, "frozen-swap", false)?;
    ensure!(
        view(
            &parent,
            fixture,
            "snapshot",
            vec![bcs::to_bytes(user.address())?]
        )? == frozen,
        "failed swap changed observed reserves or balances"
    );
    Ok(())
}
