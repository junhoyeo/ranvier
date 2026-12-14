//! Export two signed payment batches against one immutable, in-memory test parent.
#[path = "support/default_package.rs"]
mod default_package;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::transaction::{
    EntryFunction, ExecutionStatus, Script, SignedTransaction, TransactionStatus,
};
use default_package::read_package;
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
    transaction_argument::TransactionArgument as Arg,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{encode_batch, encode_parent},
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{fs, io::Write, path::PathBuf};

const BALANCE: u64 = 1_000_000_000;
const PAYMENT: u64 = 17;
// Absolute expiry in seconds on the synthetic genesis clock, not the host clock.
const EXPIRY: u64 = 4_000_000;

struct Lane {
    owner: Account,
    agent: Account,
    recipient: Account,
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let usage = "usage: vault_bench_fixture <build/Ranvier> <new-output-dir> [transaction-count]";
    let package = PathBuf::from(args.next().context(usage)?);
    let dir = PathBuf::from(args.next().context(usage)?);
    let count: u32 = args
        .next()
        .map(|s| s.to_string_lossy().parse())
        .transpose()?
        .unwrap_or(32);
    ensure!(args.next().is_none() && count > 0, "{usage}");
    let bundle = read_package(&package)?;
    let script = fs::read(package.join("bytecode_scripts/agent_pay.mv"))?;
    let state = InMemoryStateStore::from_head_genesis();
    let chain = state.get_chain_id()?;
    let shared = Account::new_genesis_account(AccountAddress::from_hex_literal("0xa11ce")?);
    let mut keys = aptos_keygen::KeyGen::from_seed([17; 32]);
    let lanes: Vec<_> = (0..count)
        .map(|_| Lane {
            owner: Account::new_from_seed(&mut keys),
            agent: Account::new_from_seed(&mut keys),
            recipient: Account::new_from_seed(&mut keys),
        })
        .collect();
    state.store_and_fund_account(shared.clone(), BALANCE, 0)?;
    for lane in &lanes {
        for a in [&lane.owner, &lane.agent, &lane.recipient] {
            state.store_and_fund_account(a.clone(), BALANCE, 0)?;
        }
    }
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let success = TransactionStatus::Keep(ExecutionStatus::Success);
    let tx = |a: &Account, seq| {
        a.transaction()
            .sequence_number(seq)
            .gas_unit_price(100)
            .ttl(EXPIRY)
            .chain_id(chain)
    };
    // Synthetic local version zero contains genesis and the seeded accounts.
    let mut version = 0;
    let mut apply = |signer: &Account,
                     seq,
                     module: &ModuleId,
                     name: &str,
                     types: &[TypeTag],
                     args|
     -> Result<()> {
        let entry =
            EntryFunction::new(module.clone(), Identifier::new(name)?, types.to_vec(), args);
        let signed = tx(signer, seq).entry_function(entry).sign();
        let outs = vm.execute(&state, vec![signed], Mode::SequentialOnly)?;
        let out = outs.first().context("missing setup output")?;
        ensure!(
            out.status() == &success,
            "setup {name} sender={} sequence={seq}: {:?}",
            signer.address(),
            out.status()
        );
        state.apply_write_set(out.write_set())?;
        version += 1;
        Ok(())
    };
    apply(
        &shared,
        0,
        &"0x1::code".parse()?,
        "publish_package_txn",
        &[],
        vec![
            bcs::to_bytes(&bundle.metadata)?,
            bcs::to_bytes(&bundle.modules)?,
        ],
    )?;
    let vault = "0xa11ce::payment_vault".parse::<ModuleId>()?;
    let coin = ["0x1::aptos_coin::AptosCoin".parse::<TypeTag>()?];
    // The publisher owns the shared vault. Each lane has its own vault too.
    for (owner, seq, amount) in std::iter::once((&shared, 1, u64::from(count) * PAYMENT))
        .chain(lanes.iter().map(|l| (&l.owner, 0, PAYMENT)))
    {
        apply(owner, seq, &vault, "create_vault", &coin, vec![])?;
        apply(
            owner,
            seq + 1,
            &vault,
            "fund_vault",
            &coin,
            vec![bcs::to_bytes(owner.address())?, bcs::to_bytes(&amount)?],
        )?;
    }
    let mut distinct = Vec::new();
    let mut contended = Vec::new();
    for (i, lane) in (0..u64::from(count)).zip(&lanes) {
        for (owner, seq, cap_id, batch) in [
            (&lane.owner, 2, 1, &mut distinct),
            (&shared, i + 3, i + 1, &mut contended),
        ] {
            apply(
                owner,
                seq,
                &vault,
                "issue_capability",
                &coin,
                vec![
                    bcs::to_bytes(lane.agent.address())?,
                    bcs::to_bytes(&PAYMENT)?,
                    bcs::to_bytes(&EXPIRY)?,
                    bcs::to_bytes(&0u64)?,
                    bcs::to_bytes(&1u64)?,
                    bcs::to_bytes(&vec![lane.recipient.address()])?,
                ],
            )?;
            let payment = Script::new(
                script.clone(),
                vec![],
                vec![
                    Arg::Address(*owner.address()),
                    Arg::U64(cap_id),
                    Arg::U64(0),
                    Arg::Address(*lane.recipient.address()),
                    Arg::U64(PAYMENT),
                    Arg::U8Vector(i.to_le_bytes().to_vec()),
                ],
            );
            batch.push(tx(&lane.agent, 0).script(payment).sign());
        }
    }
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    let validate = |name: &str, batch: &[SignedTransaction]| -> Result<()> {
        let outputs = vm.execute(&state, batch.to_vec(), Mode::SequentialOnly)?;
        ensure!(outputs.len() == lanes.len(), "{name}: missing VM outputs");
        let after = InMemoryStateStore::new_with_state_values(snapshot.clone());
        for (i, out) in outputs.iter().enumerate() {
            ensure!(
                out.status() == &success,
                "{name} transaction {i}: {:?}",
                out.status()
            );
            after.apply_write_set(out.write_set())?;
        }
        for lane in &lanes {
            ensure!(
                after.get_apt_balance(*lane.recipient.address())? == BALANCE + PAYMENT,
                "{name}: incorrect recipient balance"
            );
        }
        Ok(())
    };
    validate("distinct", &distinct)?;
    validate("shared", &contended)?;
    let files = [
        ("parent.bcs", encode_parent(version, snapshot)?),
        (
            "distinct.bcs",
            encode_batch(version, root, chain.id(), &distinct)?,
        ),
        (
            "shared.bcs",
            encode_batch(version, root, chain.id(), &contended)?,
        ),
    ];
    fs::create_dir(&dir)
        .with_context(|| format!("create new export directory {}", dir.display()))?;
    for (name, bytes) in files {
        let path = dir.join(name);
        fs::File::create_new(&path)?.write_all(&bytes)?;
    }
    println!("exported {count} successes per batch; synthetic_parent_version={version} parent_root={root:x} agent_pay_sha3={:x}", HashValue::sha3_256_of(&script));
    Ok(())
}
