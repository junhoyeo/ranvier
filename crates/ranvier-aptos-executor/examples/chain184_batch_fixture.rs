// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE-ONLY local batch fixture generator. Not an accepted head, a proof
//! or L1 authority. Reconstructs the strict-zero chain184 lineage (two system
//! deposits, five setup transactions) with a large-budget capability, then
//! signs an N-payment batch with one deliberate mid-batch kept abort and
//! executes it natively to retain the full-state reference.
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
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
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

/// Local test-lineage mode, see `chain184_strict_zero_genesis`.
fn testlineage() -> bool {
    std::env::var("RANVIER_CHAIN184_TESTLINEAGE").as_deref() == Ok("1")
}

/// A dedicated, strictly local fixture identity. `auto` creates a random key
/// and writes it with mode 0600 into the artifact directory; the key is never
/// written into the repository and the derived address is recorded. Set
/// `RANVIER_TESTLINEAGE_SEED` to a 64-character hex string to make the
/// identities reproducible instead of random.
fn signer(spec: &Path, out: &Path, name: &str) -> Result<Account> {
    if spec != Path::new("auto") {
        return account(spec);
    }
    ensure!(
        testlineage(),
        "auto fixture keys require RANVIER_CHAIN184_TESTLINEAGE=1"
    );
    use std::io::Read;
    let mut seed = [0u8; 32];
    match std::env::var("RANVIER_TESTLINEAGE_SEED") {
        Ok(hex) => {
            ensure!(hex.len() == 64, "RANVIER_TESTLINEAGE_SEED must be 32 bytes");
            let mut base = [0u8; 32];
            for (index, byte) in base.iter_mut().enumerate() {
                *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
                    .context("bad RANVIER_TESTLINEAGE_SEED")?;
            }
            // One seed, distinct identities per role.
            let mut material = base.to_vec();
            material.extend_from_slice(name.as_bytes());
            seed = *HashValue::sha3_256_of(&material).as_ref();
        }
        Err(_) => fs::File::open("/dev/urandom")?.read_exact(&mut seed)?,
    }
    let private = Ed25519PrivateKey::try_from(&seed[..])
        .map_err(|_| anyhow::anyhow!("invalid local fixture seed"))?;
    let public = Ed25519PublicKey::from(&private);
    let path = out.join(format!("{name}.key"));
    fs::write(&path, private.to_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(&path)?.permissions();
        permissions.set_mode(0o600);
        fs::set_permissions(&path, permissions)?;
    }
    eprintln!("generated local fixture key {name} at {}", path.display());
    Ok(Account::with_keypair(private, public))
}

fn lineage(genesis_path: &Path) -> Result<serde_json::Value> {
    let path = genesis_path
        .parent()
        .context("genesis path without directory")?
        .join("lineage.json");
    Ok(serde_json::from_slice(&fs::read(&path).with_context(
        || {
            format!(
                "RANVIER_CHAIN184_TESTLINEAGE=1 needs {} from the genesis builder",
                path.display()
            )
        },
    )?)?)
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
        (1..=ranvier_aptos_executor::wire::chain184_batch::MAX_BATCH_TXNS).contains(&count),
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
    let local_test = testlineage();
    // Created before any generated fixture key is written into it.
    let out = Path::new(out_dir);
    fs::create_dir_all(out)?;
    let genesis_bytes = fs::read(genesis_path)?;
    let genesis_sha3 = format!("{:x}", HashValue::sha3_256_of(&genesis_bytes));
    if local_test {
        // The fresh lineage records its own digests; this mode still fails
        // closed against them instead of accepting any genesis.
        let recorded = lineage(Path::new(genesis_path))?;
        ensure!(
            recorded["genesis_parent_sha3"] == serde_json::json!(genesis_sha3),
            "genesis does not match the recorded test lineage"
        );
    } else {
        ensure!(genesis_sha3 == GENESIS_SHA3, "unexpected genesis bytes");
    }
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
            && !state.get_features()?.is_enabled(
                aptos_types::on_chain_config::FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS
            ),
        "wrong local chain or features"
    );
    let framework_digest =
        ranvier_aptos_executor::profile::framework_digest(&state.to_btree_map())?;
    if local_test {
        let recorded = lineage(Path::new(genesis_path))?;
        ensure!(
            recorded["framework_digest"] == serde_json::json!(framework_digest),
            "framework identity of the test lineage does not match the genesis"
        );
    } else {
        ensure!(
            framework_digest == FRAMEWORK_DIGEST,
            "wrong local framework identity"
        );
    }
    let sender = signer(Path::new(sender_key), Path::new(out_dir), "owner")?;
    let sponsor = signer(Path::new(sponsor_key), Path::new(out_dir), "payer")?;
    if !local_test {
        ensure!(
            sender.address().to_hex_literal()
                == "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                && sponsor.address().to_hex_literal()
                    == "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6",
            "wrong local signers"
        );
    }
    // Agent and provider use the deterministic tao_genesis fixture keys, as in
    // the retained chain184 lineage.
    let (_, _, agent, provider) = tao_genesis::actors();
    let instance: AccountAddress = INSTANCE.parse()?;
    let holder = create_resource_address(AccountAddress::ONE, b"ranvier fee holding");
    let mut trace = Vec::new();
    // Two system deposits give the sponsor gas and the owner a settled balance.
    for (index, who, rao) in [(0, &sender, 100_000u64), (1, &sponsor, 1_000_000_000u64)] {
        let output = dispatch(
            &state,
            &Deposit {
                instance: instance.into_bytes(),
                receiver: *who.address(),
                refund: *who.address(),
                index,
                rao,
            },
        )?;
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "local issuance failed"
        );
        state.apply_write_set(output.write_set())?;
        trace.push(serde_json::json!({"kind":"provisional-system-issuance","version":index+1,"state_root":format!("{:x}", state_commitment(&state.to_btree_map())?)}));
    }
    // Retain the exact authenticated setup parent and signed/output vectors so
    // a separate process can replay the five transactions before comparing state.
    let setup_parent = encode_parent(2, state.to_btree_map())?;
    // The batch package: payment_vault verbatim plus the large-mint Alpha fixture.
    let package = Path::new(package_dir);
    fs::create_dir_all(package.join("sources"))?;
    ensure!(
        package.join("../aptos-framework").canonicalize()?
            == Path::new(framework_root)
                .join("aptos-framework")
                .canonicalize()?,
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
    // The commit-time package pins the retained owner address. A test lineage
    // publishes the same sources under its own generated owner instead, so the
    // named address in the package manifest follows that identity.
    let move_toml = if local_test {
        format!(
            "[package]\nname = \"RanvierBatchFixture\"\nversion = \"0.0.0\"\nlicense = \"AGPL-3.0-or-later\"\n\n[addresses]\nranvier = \"{}\"\n\n[dependencies]\nRanvierFramework = {{ local = \"../aptos-framework\" }}\n",
            sender.address().to_hex_literal()
        )
    } else {
        String::from_utf8(include_bytes!("../../../fixtures/chain184-batch/Move.toml").to_vec())?
    };
    fs::write(package.join("Move.toml"), move_toml)?;
    let built = aptos_framework::BuiltPackage::build(
        package.to_path_buf(),
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let alpha: move_core_types::language_storage::TypeTag = format!(
        "{}::fixture_alpha::Alpha",
        sender.address().to_hex_literal()
    )
    .parse()?;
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
            .gas_unit_price(100)
            .entry_function(payload);
        if sender.address() == sponsor.address() {
            builder.sign()
        } else {
            builder.fee_payer(sponsor.clone()).sign_fee_payer()
        }
    };
    let vault = ModuleId::new(*sender.address(), Identifier::new("payment_vault")?);
    let mut setup = vec![sign(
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
    )];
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
            vec![bcs::to_bytes(sender.address())?, bcs::to_bytes(&budget)?],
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
        setup_outputs.len() == 5,
        "setup produced {} outputs",
        setup_outputs.len()
    );
    if let Some((index, failed)) = setup_outputs
        .iter()
        .enumerate()
        .find(|(_, o)| o.status() != &TransactionStatus::Keep(ExecutionStatus::Success))
    {
        bail!("setup {index} failed: {:?}", failed.status());
    }
    for (index, output) in setup_outputs.iter().enumerate() {
        state.apply_write_set(output.write_set())?;
        trace.push(serde_json::json!({"kind":"setup","index":index,"version":3+index,"state_root":format!("{:x}", state_commitment(&state.to_btree_map())?)}));
    }
    let parent = state.to_btree_map();
    let root = state_commitment(&parent)?;
    let version = 7u64;
    // Sign the batch: every position pays a fresh nonce; the designated index
    // requests the whole budget so it aborts with E_BUDGET_EXCEEDED (204),
    // is kept, pays its fee, and the batch continues.
    let fixture = ModuleId::new(*sender.address(), Identifier::new("fixture_alpha")?);
    let agent_seq = sequence(&state, &agent)?;
    let mut txns = Vec::with_capacity(count);
    for index in 0..count {
        let amount = if abort_index >= 0 && index as i64 == abort_index {
            budget
        } else {
            PAYMENT_AMOUNT
        };
        let tx = sign(
            &agent,
            agent_seq + index as u64,
            entry(
                fixture.clone(),
                "pay",
                vec![],
                vec![
                    bcs::to_bytes(sender.address())?,
                    bcs::to_bytes(&(index as u64))?,
                    bcs::to_bytes(provider.address())?,
                    bcs::to_bytes(&amount)?,
                ],
            )?,
            &sponsor,
        );
        tx.verify_signature()?;
        txns.push(tx);
    }
    if withdraw > 0 {
        let owner_seq = sequence(&state, &sender)?;
        let entry = EntryFunction::new(
            "0x1::tao_withdraw".parse()?,
            Identifier::new("withdraw")?,
            vec![],
            vec![
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&withdraw_amount)?,
                bcs::to_bytes(&withdraw_beneficiary)?,
            ],
        );
        let tx = sign(&sender, owner_seq, entry, &sponsor);
        tx.verify_signature()?;
        txns.push(tx);
    }
    let outputs = vm.execute(&state, txns.clone(), Mode::SequentialOnly)?;
    ensure!(outputs.len() == txns.len(), "VM output count");
    let withdrawal_event_type: move_core_types::language_storage::TypeTag =
        "0x1::tao_withdraw::WithdrawalRequested".parse()?;
    let mut statuses = Vec::with_capacity(outputs.len());
    for (index, output) in outputs.iter().enumerate() {
        let expected_abort = abort_index >= 0 && index as i64 == abort_index;
        let is_withdrawal = withdraw > 0 && index == txns.len() - 1;
        match output.status() {
            TransactionStatus::Keep(ExecutionStatus::Success) => {
                ensure!(!expected_abort, "abort position unexpectedly succeeded");
                if is_withdrawal {
                    let events: Vec<_> = output
                        .events()
                        .iter()
                        .filter(|event| event.type_tag() == &withdrawal_event_type)
                        .collect();
                    ensure!(events.len() == 1, "unexpected withdrawal request count");
                    // Local diagnostic: the exact event allowlist for the
                    // withdrawal output, for the batch module's checks.
                    let tags: Vec<String> = output
                        .events()
                        .iter()
                        .map(|event| format!("{:?}", event.type_tag()))
                        .collect();
                    statuses.push(
                        serde_json::json!({"index":index,"status":"withdrawal","events":tags}),
                    );
                } else {
                    statuses.push(serde_json::json!({"index":index,"status":"success"}));
                }
            }
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 204, .. }) => {
                ensure!(expected_abort, "unexpected abort at {index}");
                statuses.push(
                    serde_json::json!({"index":index,"status":"kept_abort","abort_code":204}),
                );
            }
            other => bail!("unexpected status at {index}: {other:?}"),
        }
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        state.apply_write_set(output.write_set())?;
        trace.push(serde_json::json!({"kind":"payment","index":index,"version":version+1+index as u64,"gas_used":output.gas_used(),"storage_fee":fee.storage_fee_used(),"state_root":format!("{:x}", state_commitment(&state.to_btree_map())?)}));
    }
    // A failing transaction is recorded with its fee; the batch still reaches
    // its post state with every later payment applied.
    let final_state = state.to_btree_map();
    let final_root = state_commitment(&final_state)?;
    ensure!(final_root != root, "batch changed nothing");
    fs::write(out.join("setup-parent.bcs"), setup_parent)?;
    fs::write(out.join("setup-transactions.bcs"), bcs::to_bytes(&setup)?)?;
    fs::write(
        out.join("setup-outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    fs::write(out.join("parent.bcs"), encode_parent(version, parent)?)?;
    fs::write(out.join("transactions.bcs"), bcs::to_bytes(&txns)?)?;
    fs::write(out.join("outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    fs::write(
        out.join("poststate.bcs"),
        encode_parent(version + txns.len() as u64, final_state)?,
    )?;
    let pins = serde_json::json!({
        "diagnostic_only": true,
        "testlineage": local_test,
        "genesis_sha3": genesis_sha3,
        "framework_digest": framework_digest,
        "chain_id": 184,
        "count": count,
        "abort_index": abort_index,
        "withdraw": if withdraw > 0 { withdraw_amount } else { 0 },
        "payment_amount": PAYMENT_AMOUNT,
        "budget": budget,
        "parent_version": version,
        "parent_root": format!("{root:x}"),
        "post_root": format!("{final_root:x}"),
        "final_version": version + txns.len() as u64,
        "owner": sender.address().to_hex_literal(),
        "agent": agent.address().to_hex_literal(),
        "payer": sponsor.address().to_hex_literal(),
        "provider": provider.address().to_hex_literal(),
        "fee_holding": holder.to_hex_literal(),
        "transactions_sha3": format!("{:x}", HashValue::sha3_256_of(&bcs::to_bytes(&txns)?)),
        "statuses": statuses,
        "trace": trace,
    });
    fs::write(out.join("readback.json"), serde_json::to_vec_pretty(&pins)?)?;
    println!("{}", serde_json::to_string_pretty(&pins)?);
    Ok(())
}
