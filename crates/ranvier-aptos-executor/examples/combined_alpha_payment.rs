//! Local-only signed Alpha qualification on the pinned provisional chain83 parent.
//! The Alpha fixture is not backed TAO. This is not a proof or a funded release.
//! Never broadcast these transactions or use fixture keys outside this experiment.
#[allow(dead_code)]
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    HashValue,
};
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_config::{AccountResource, CoinStoreResource},
    transaction::{EntryFunction, ExecutionStatus, SignedTransaction, TransactionStatus},
    AptosCoinType,
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use ranvier_aptos_executor::StateSnapshot;
use ranvier_aptos_executor::{
    apply_outputs, state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{
    fs,
    path::{Path, PathBuf},
};
#[derive(serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
fn account(path: &Path) -> Result<Account> {
    let key = Ed25519PrivateKey::try_from(fs::read(path)?.as_slice())
        .map_err(|_| anyhow::anyhow!("invalid private fixture key"))?;
    let public = Ed25519PublicKey::from(&key);
    Ok(Account::with_keypair(key, public))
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

fn tao(state: &InMemoryStateStore, who: &Account) -> Result<u64> {
    ensure!(
        state
            .get_resource::<CoinStoreResource<AptosCoinType>>(*who.address())?
            .is_none(),
        "legacy AptosCoin store"
    );
    tao_genesis::balance(state, *who.address())
}

fn main() -> Result<()> {
    let paths = std::env::args_os()
        .skip(1)
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    let [bundle, package, export, parent_path, owner_key, sponsor_key] = paths.as_slice() else {
        anyhow::bail!("expected bundle package export issued-parent owner-key sponsor-key");
    };
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&fs::read(bundle)?))
            == "6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384",
        "wrong bundle"
    );
    let bytes = fs::read(parent_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "7676edaa245a01c7fad05aa3f0d551ab4a23a4b8d3ae790b26797057b0aa9306",
        "issued parent mismatch"
    );
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 2,
        "unexpected parent version"
    );
    ensure!(
        format!("{:x}", state_commitment(&parent.values)?)
            == "e81a3a60a45e125b31b5956a446e3b2931bb3b1d8a578b2d46d3c300821fd5d4",
        "wrong root"
    );
    ensure!(
        ranvier_aptos_executor::profile::framework_digest(&parent.values)?
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
        "wrong framework"
    );
    let base_version = parent.version;
    let state = InMemoryStateStore::new_with_state_values(parent.values);
    let owner = account(owner_key)?;
    let sponsor = account(sponsor_key)?;
    let (_, _, agent, provider) = tao_genesis::actors();
    let chain_id = state.get_chain_id()?;
    ensure!(chain_id.id() == 83, "unexpected chain");
    ensure!(
        sequence(&state, &owner)? == 0
            && sequence(&state, &sponsor)? == 0
            && sequence(&state, &agent)? == 0
            && sequence(&state, &provider)? == 0,
        "unexpected starting account sequence"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 2,
        ..Default::default()
    })?;
    let module = |name: &str| ModuleId::new(*owner.address(), Identifier::new(name).unwrap());
    let fixture = module("fixture_alpha");
    let vault = module("payment_vault");
    let alpha: TypeTag =
        format!("{}::fixture_alpha::Alpha", owner.address().to_hex_literal()).parse()?;
    let entry = |m: ModuleId, name: &str, types, args| -> Result<_> {
        Ok(EntryFunction::new(m, Identifier::new(name)?, types, args))
    };
    let sign = |sender: &Account, seq, payload| {
        let builder = sender
            .transaction()
            .sequence_number(seq)
            .chain_id(chain_id)
            .gas_unit_price(100)
            .entry_function(payload);
        if sender.address() == sponsor.address() {
            builder.sign()
        } else {
            builder.fee_payer(sponsor.clone()).sign_fee_payer()
        }
    };
    let success = TransactionStatus::Keep(ExecutionStatus::Success);

    let mut setup = Vec::new();
    // Compile the production vault verbatim, plus only the local Alpha fixture.
    fs::create_dir(package)?;
    fs::create_dir(package.join("sources"))?;
    fs::write(
        package.join("sources/payment_vault.move"),
        include_bytes!("../../../move/sources/payment_vault.move"),
    )?;
    fs::write(
        package.join("sources/fixture_alpha.move"),
        include_bytes!("../../../fixtures/tao-sponsored/fixture_alpha.move"),
    )?;
    // Keep host paths out of on-chain PackageMetadata. The caller places this
    // temporary package next to the materialized framework, not inside it.
    ensure!(
        package.join("../aptos-framework").canonicalize()?
            == bundle
                .canonicalize()?
                .parent()
                .context("missing bundle directory")?
                .join("aptos-move/framework/aptos-framework")
                .canonicalize()?,
        "package must be adjacent to the materialized aptos-framework directory"
    );
    fs::write(
        package.join("Move.toml"),
        format!("[package]\nname = \"RanvierSponsorTest\"\nversion = \"0.0.0\"\n[addresses]\nranvier = \"{}\"\n[dependencies]\nRanvierFramework = {{ local = \"../aptos-framework\" }}\n", owner.address().to_hex_literal()),
    )?;
    let built = aptos_framework::BuiltPackage::build(
        package.clone(),
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let modules = built.extract_code();
    setup.push(sign(
        &owner,
        0,
        entry(
            "0x1::code".parse()?,
            "publish_package_txn",
            vec![],
            vec![
                bcs::to_bytes(&bcs::to_bytes(&built.extract_metadata()?)?)?,
                bcs::to_bytes(&modules)?,
            ],
        )?,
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
    ));
    setup.push(sign(
        &owner,
        1,
        entry(vault.clone(), "create_vault", vec![alpha.clone()], vec![])?,
    ));
    setup.push(sign(
        &owner,
        2,
        entry(
            vault.clone(),
            "fund_vault",
            vec![alpha.clone()],
            vec![bcs::to_bytes(owner.address())?, bcs::to_bytes(&100u64)?],
        )?,
    ));
    setup.push(sign(
        &owner,
        3,
        entry(
            vault.clone(),
            "issue_capability",
            vec![alpha],
            vec![
                bcs::to_bytes(agent.address())?,
                bcs::to_bytes(&100u64)?,
                bcs::to_bytes(&u64::MAX)?,
                bcs::to_bytes(&0u64)?,
                bcs::to_bytes(&2u64)?,
                bcs::to_bytes(&vec![provider.address()])?,
            ],
        )?,
    ));
    let setup_outputs = vm.execute(&state, setup.clone(), Mode::SequentialOnly)?;
    let parallel_setup = vm.execute(&state, setup.clone(), Mode::ParallelOnly)?;
    ensure!(
        bcs::to_bytes(&setup_outputs)? == bcs::to_bytes(&parallel_setup)?,
        "setup serial/Block-STM outputs differ"
    );
    for (i, out) in setup_outputs.iter().enumerate() {
        ensure!(
            out.status() == &success,
            "setup transaction {i}: {:?}",
            out.status()
        );
        state.apply_write_set(out.write_set())?;
    }
    let version = base_version + u64::try_from(setup.len())?;
    fs::create_dir(export)?;
    fs::write(
        export.join("setup-transactions.bcs"),
        bcs::to_bytes(&setup)?,
    )?;
    fs::write(
        export.join("setup-outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    fs::write(
        export.join("setup-parent.bcs"),
        encode_parent(version, state.to_btree_map())?,
    )?;
    println!(
        "setup version={} root={:x}",
        version,
        state_commitment(&state.to_btree_map())?
    );
    let view = |name: &str, args: Vec<Vec<u8>>| -> Result<Vec<Vec<u8>>> {
        aptos_vm::AptosVM::execute_view_function(
            &state,
            fixture.clone(),
            Identifier::new(name)?,
            vec![],
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("{name}: {e:?}"))
    };
    ensure!(
        view("gas_identity", vec![])?
            == vec![
                bcs::to_bytes(&AccountAddress::TEN)?,
                bcs::to_bytes(&9u8)?,
                bcs::to_bytes(&9u8)?
            ],
        "TaoCoin is not the nine-decimal 0xa asset"
    );
    let payment_state = || {
        view(
            "payment_state",
            vec![
                bcs::to_bytes(owner.address())?,
                bcs::to_bytes(agent.address())?,
                bcs::to_bytes(provider.address())?,
            ],
        )
    };
    let observed = |balance: u64, receipts: u64, used: bool, paid: u64| -> Result<_> {
        Ok(vec![
            bcs::to_bytes(&balance)?,
            bcs::to_bytes(&balance)?,
            bcs::to_bytes(&receipts)?,
            bcs::to_bytes(&used)?,
            bcs::to_bytes(&false)?,
            bcs::to_bytes(&paid)?,
        ])
    };
    ensure!(
        payment_state()? == observed(100, 0, false, 0)?,
        "bad starting grant/custody/provider state"
    );
    let sponsor_seq = sequence(&state, &sponsor)?;
    let agent_seq = sequence(&state, &agent)?;
    let pay = |seq, nonce: u64, amount: u64| -> Result<SignedTransaction> {
        Ok(sign(
            &agent,
            seq,
            entry(
                fixture.clone(),
                "pay",
                vec![],
                vec![
                    bcs::to_bytes(owner.address())?,
                    bcs::to_bytes(&nonce)?,
                    bcs::to_bytes(provider.address())?,
                    bcs::to_bytes(&amount)?,
                ],
            )?,
        ))
    };
    let batch = vec![pay(agent_seq, 0, 17)?, pay(agent_seq + 1, 1, 84)?];
    for tx in &batch {
        tx.verify_signature()?;
        ensure!(
            tx.sender() == *agent.address()
                && tx.authenticator_ref().fee_payer_address() == Some(*sponsor.address()),
            "not a sponsored agent payment"
        );
    }
    let parent = state.to_btree_map();
    let root = state_commitment(&parent)?;
    let serial = vm.execute(&state, batch.clone(), Mode::SequentialOnly)?;
    let stm = vm.execute(&state, batch.clone(), Mode::ParallelOnly)?;
    ensure!(
        bcs::to_bytes(&serial)? == bcs::to_bytes(&stm)?,
        "complete native outputs diverge"
    );
    let mut stm_state = parent.clone();
    apply_outputs(&mut stm_state, &stm);
    let stm_root = state_commitment(&stm_state)?;

    let mut transactions = Vec::new();
    let payment_event: TypeTag = format!(
        "{}::payment_vault::PaymentExecuted",
        owner.address().to_hex_literal()
    )
    .parse()?;
    for (i, (tx, out)) in batch.iter().zip(&serial).enumerate() {
        let before = tao(&state, &sponsor)?;
        let provider_before: u64 = bcs::from_bytes(&payment_state()?[5])?;

        if i == 0 {
            ensure!(
                out.status() == &success,
                "payment failed: {:?}",
                out.status()
            );
        } else {
            ensure!(
                matches!(
                    out.status(),
                    TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 204, .. })
                ),
                "expected kept budget abort: {:?}",
                out.status()
            );
        }
        let receipts = out
            .events()
            .iter()
            .filter(|e| e.type_tag() == &payment_event)
            .count();
        ensure!(receipts == usize::from(i == 0), "unexpected payment events");
        state.apply_write_set(out.write_set())?;
        let fee = out
            .try_extract_fee_statement()?
            .context("missing actual FeeStatement")?;
        ensure!(fee.gas_used() == out.gas_used());
        let net = i128::from(fee.gas_used()) * i128::from(tx.gas_unit_price())
            - i128::from(fee.storage_fee_refund());
        let after = tao(&state, &sponsor)?;
        ensure!(
            net > 0 && i128::from(before) - i128::from(after) == net,
            "sponsor debit differs from fee statement"
        );
        let app = payment_state()?;
        ensure!(
            app == observed(83, 1, true, 17)?,
            "payment/grant/nonce/receipt mismatch after transaction {i}"
        );
        ensure!(
            sequence(&state, &agent)? == agent_seq + i as u64 + 1
                && sequence(&state, &sponsor)? == sponsor_seq
        );

        let record = serde_json::json!({"status":if i==0 {"success"} else {"kept_abort"}, "abort_code":if i==0 {None} else {Some(204)},
            "agent_sequence":sequence(&state,&agent)?, "sponsor_sequence":sequence(&state,&sponsor)?,
            "vault_alpha_raw":bcs::from_bytes::<u64>(&app[0])?, "grant_remaining_raw":bcs::from_bytes::<u64>(&app[1])?,
            "receipts":bcs::from_bytes::<u64>(&app[2])?,"nonce0_used":bcs::from_bytes::<bool>(&app[3])?, "nonce1_used":bcs::from_bytes::<bool>(&app[4])?, "provider_alpha_before_raw":provider_before,"provider_alpha_raw":bcs::from_bytes::<u64>(&app[5])?,
            "gas_used":out.gas_used(), "gas_unit_price_rao":tx.gas_unit_price(), "storage_refund_rao":fee.storage_fee_refund(), "sponsor_before_rao":before,"sponsor_after_rao":after,"net_fee_rao":u64::try_from(net)?});
        println!("{record}");
        transactions.push(record);
    }
    let final_state = state.to_btree_map();
    let final_root = state_commitment(&final_state)?;
    ensure!(stm_state == final_state && stm_root == final_root && final_root != root);
    fs::write(export.join("input.bcs"), bytes)?;
    fs::write(
        export.join("setup-transactions.bcs"),
        bcs::to_bytes(&setup)?,
    )?;
    fs::write(
        export.join("setup-outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    fs::write(
        export.join("payment-parent.bcs"),
        encode_parent(version, parent)?,
    )?;
    fs::write(
        export.join("payment-transactions.bcs"),
        bcs::to_bytes(&batch)?,
    )?;
    fs::write(export.join("payment-outputs.bcs"), bcs::to_bytes(&serial)?)?;
    fs::write(
        export.join("parent.bcs"),
        encode_parent(version + 2, final_state)?,
    )?;
    fs::write(
        export.join("readback.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"chain_id":chain_id.id(),"owner":owner.address().to_hex_literal(),"sponsor":sponsor.address().to_hex_literal(),"agent":agent.address().to_hex_literal(),"provider":provider.address().to_hex_literal(),"transactions":transactions,"root":format!("{final_root:x}"),"version":version+2}),
        )?,
    )?;
    println!("parent={root:x} serial={final_root:x} block_stm={stm_root:x}");
    Ok(())
}
