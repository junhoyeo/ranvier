// SPDX-License-Identifier: AGPL-3.0-or-later
//! Zero-gas setup-genesis feasibility probe. Not an accepted head or proof.
//! Attempts the same five setup transaction kinds before any TAO deposits.
use anyhow::{bail, ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_resource_address,
    account_config::AccountResource,
    chain_id::ChainId,
    transaction::{EntryFunction, ExecutionStatus, SignedTransaction, TransactionStatus},
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use ranvier_aptos_executor::{
    state_commitment,
    tao_system_dispatch::{dispatch, Deposit},
    wire::encode_parent,
    AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

const GENESIS_SHA3: &str = "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923";
const FRAMEWORK_DIGEST: &str = "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf";
const INSTANCE: &str = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";
const PAYMENT_AMOUNT: u64 = 17;

#[derive(Deserialize, Serialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}

fn account(path: &Path) -> Result<Account> {
    let bytes = fs::read(path)?;
    let private = Ed25519PrivateKey::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid local fixture key"))?;
    let public = Ed25519PublicKey::from(&private);
    Ok(Account::with_keypair(private, public))
}

fn sequence(state: &InMemoryStateStore, who: &Account) -> Result<u64> {
    if let Some(resource) = state.get_resource::<AccountResource>(*who.address())? {
        return Ok(resource.sequence_number());
    }
    ensure!(
        state
            .get_features()?
            .is_enabled(aptos_types::on_chain_config::FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
            && who.auth_key() == who.address().to_vec(),
        "missing explicit account"
    );
    Ok(0)
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [genesis_path, framework_root, package_dir, sender_key, sponsor_key, out_dir, count, abort_index, withdraw_arg] =
        args.as_slice()
    else {
        bail!(
            "usage: chain184_batch_fixture GENESIS FRAMEWORK_ROOT PACKAGE_DIR SENDER_KEY SPONSOR_KEY OUT_DIR COUNT ABORT_INDEX(-1 for none) WITHDRAW(0 to disable)"
        );
    };
    let count: usize = count.parse().context("bad COUNT")?;
    let abort_index: i64 = abort_index.parse().context("bad ABORT_INDEX")?;
    let withdraw: u64 = withdraw_arg.parse().context("bad WITHDRAW")?;
    ensure!(
        count >= 1 && count <= ranvier_aptos_executor::wire::chain184_batch::MAX_BATCH_TXNS,
        "COUNT out of prototype bounds"
    );
    ensure!(
        abort_index < 0 || (abort_index as usize) < count,
        "ABORT_INDEX out of range"
    );
    // One optional direct fee-payer withdrawal appended after the payments:
    // the same 0x1::tao_withdraw::withdraw shape as the retained lineage.
    let withdraw_amount = 40_000u64;
    let withdraw_beneficiary = vec![1u8; 32];
    let genesis_bytes = fs::read(genesis_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&genesis_bytes)) == GENESIS_SHA3,
        "unexpected genesis bytes"
    );
    let genesis: Parent = bcs::from_bytes(&genesis_bytes)?;
    ensure!(
        genesis.tag == *b"RVAPAR01"
            && genesis.version == 0
            && bcs::to_bytes(&genesis)? == genesis_bytes,
        "invalid genesis"
    );
    let state = InMemoryStateStore::new_with_state_values(genesis.values);
    ensure!(
        state.get_chain_id()?.id() == 184
            && !state
                .get_features()?
                .is_enabled(aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "wrong local chain or features"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&state.to_btree_map())? == FRAMEWORK_DIGEST,
        "wrong local framework identity"
    );
    let sender = account(Path::new(sender_key))?;
    let sponsor = account(Path::new(sponsor_key))?;
    ensure!(
        sender.address().to_hex_literal()
            == "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
            && sponsor.address().to_hex_literal()
                == "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6",
        "wrong local signers"
    );
    // Agent and provider use the deterministic tao_genesis fixture keys, as in
    // the retained chain184 lineage.
    let (_, _, agent, provider) = tao_genesis::actors();
    let instance: AccountAddress = INSTANCE.parse()?;
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let mut trace = Vec::new();
    // Zero-price setup is a candidate only: the native VM must accept it.
    // The batch package: payment_vault verbatim plus the large-mint Alpha fixture.
    let package = Path::new(package_dir);
    fs::create_dir_all(package.join("sources"))?;
    ensure!(
        package.join("../aptos-framework").canonicalize()?
            == Path::new(framework_root).join("aptos-framework").canonicalize()?,
        "package must be adjacent to the materialized aptos-framework directory"
    );
    fs::write(
        package.join("sources/payment_vault.move"),
        include_bytes!("../../../move/sources/payment_vault.move"),
    )?;
    fs::write(
        package.join("sources/fixture_alpha.move"),
        include_bytes!("../../../fixtures/chain184-batch/fixture_alpha.move"),
    )?;
    fs::write(
        package.join("Move.toml"),
        include_bytes!("../../../fixtures/chain184-batch/Move.toml"),
    )?;
    let built = aptos_framework::BuiltPackage::build(
        package.to_path_buf(),
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let alpha: move_core_types::language_storage::TypeTag =
        format!("{}::fixture_alpha::Alpha", sender.address().to_hex_literal()).parse()?;
    let budget = PAYMENT_AMOUNT * (count as u64 + 2);
    let entry = |m: ModuleId,
                 name: &str,
                 types: Vec<move_core_types::language_storage::TypeTag>,
                 args|
     -> Result<EntryFunction> {
        Ok(EntryFunction::new(m, Identifier::new(name)?, types, args))
    };
    let sign = |sender: &Account, seq, payload, sponsor: &Account| {
        let builder = sender
            .transaction()
            .sequence_number(seq)
            .chain_id(ChainId::new(184))
            .gas_unit_price(0)
            .entry_function(payload);
        if sender.address() == sponsor.address() {
            builder.sign()
        } else {
            builder.fee_payer(sponsor.clone()).sign_fee_payer()
        }
    };
    let vault = ModuleId::new(*sender.address(), Identifier::new("payment_vault")?);
    let mut setup = Vec::new();
    setup.push(sign(
        &sender,
        0,
        entry(
            "0x1::code".parse()?,
            "publish_package_txn",
            vec![],
            vec![
                bcs::to_bytes(&bcs::to_bytes(&built.extract_metadata()?)?)?,
                bcs::to_bytes(&built.extract_code())?,
            ],
        )?,
        &sponsor,
    ));
    setup.push(sign(
        &provider,
        0,
        entry(
            "0x1::managed_coin".parse()?,
            "register",
            vec![alpha.clone()],
            vec![],
        )?,
        &sponsor,
    ));
    setup.push(sign(
        &sender,
        1,
        entry(vault.clone(), "create_vault", vec![alpha.clone()], vec![])?,
        &sponsor,
    ));
    setup.push(sign(
        &sender,
        2,
        entry(
            vault.clone(),
            "fund_vault",
            vec![alpha.clone()],
            vec![
                bcs::to_bytes(sender.address())?,
                bcs::to_bytes(&budget)?,
            ],
        )?,
        &sponsor,
    ));
    setup.push(sign(
        &sender,
        3,
        entry(
            vault.clone(),
            "issue_capability",
            vec![alpha.clone()],
            vec![
                bcs::to_bytes(agent.address())?,
                bcs::to_bytes(&budget)?,
                bcs::to_bytes(&u64::MAX)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&(count as u64 + 2))?,
                bcs::to_bytes(&vec![*provider.address()])?,
            ],
        )?,
        &sponsor,
    ));
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let setup_outputs = vm.execute(&state, setup.clone(), Mode::SequentialOnly)?;
    ensure!(
        setup_outputs.len() == 5
            && setup_outputs
                .iter()
                .all(|o| o.status() == &TransactionStatus::Keep(ExecutionStatus::Success)),
        "setup did not succeed: {:?}", setup_outputs.iter().map(|o| o.status()).collect::<Vec<_>>()
    );
    for (index, output) in setup_outputs.iter().enumerate() {
        state.apply_write_set(output.write_set())?;
        trace.push(serde_json::json!({"kind":"setup","index":index,"version":1+index,"state_root":format!("{:x}", state_commitment(&state.to_btree_map())?)}));
    }
    let final_values = state.to_btree_map();
    let final_root = state_commitment(&final_values)?;
    ensure!(ranvier_aptos_executor::wire::deposit_transition::supply(&state)? == 0,
        "setup changed TAO supply");
    ensure!(ranvier_aptos_executor::wire::deposit_transition::move_prefix(&state, &instance.into_bytes())?
        == ranvier_core::tao_deposits::DepositPrefix::default(), "setup changed deposit cursor");
    let out = Path::new(out_dir);
    fs::create_dir(out)?;
    fs::write(out.join("setup-transactions.bcs"), bcs::to_bytes(&setup)?)?;
    fs::write(out.join("setup-outputs.bcs"), bcs::to_bytes(&setup_outputs)?)?;
    fs::write(out.join("setup-poststate-v5.bcs"), encode_parent(5, final_values.clone())?)?;
    fs::write(out.join("parent.bcs"), encode_parent(0, final_values)?)?;
    println!("{}", serde_json::json!({"root":format!("{final_root:x}"),
        "setup_transactions":setup.len(), "setup_status":"all_keep_success",
        "supply":0, "deposit_count":0, "gas_unit_price":0, "trace":trace}));
    Ok(())
}
