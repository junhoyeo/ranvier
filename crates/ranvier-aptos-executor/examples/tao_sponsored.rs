//! Local qualification of separate payment and gas assets. Never broadcasts transactions.
#[path = "support/tao_admission.rs"]
mod tao_admission;
#[path = "support/tao_genesis.rs"]
mod tao_genesis;
#[path = "support/tao_refund.rs"]
mod tao_refund;
use anyhow::{ensure, Context, Result};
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
use ranvier_aptos_executor::{
    apply_outputs,
    profile::{encode_test_tao_batch, test_tao_spec},
    state_commitment,
    wire::encode_parent,
    AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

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
    let [bundle, package, export, options @ ..] = paths.as_slice() else {
        anyhow::bail!("expected: TEST_FRAMEWORK.mrb EMPTY_PACKAGE_DIRECTORY NEW_EXPORT_DIRECTORY [--refund] [--split] [--admission]");
    };
    for option in options {
        ensure!(
            ["--refund", "--split", "--admission"]
                .iter()
                .any(|flag| option.as_os_str() == *flag),
            "unknown qualification option: {option:?}"
        );
    }
    let refund = options.iter().any(|p| p.as_os_str() == "--refund");
    let split = options.iter().any(|p| p.as_os_str() == "--split");
    let state = tao_genesis::build(bundle)?;
    let (owner, sponsor, agent, provider) = tao_genesis::actors();
    let chain_id = state.get_chain_id()?;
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
    let genesis = state.to_btree_map();
    let genesis_root = state_commitment(&genesis)?;
    let spec = test_tao_spec(&genesis)?;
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
        include_bytes!("../../../fixtures/tao-sponsored/Move.toml"),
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
    for (i, out) in setup_outputs.iter().enumerate() {
        ensure!(
            out.status() == &success,
            "setup transaction {i}: {:?}",
            out.status()
        );
        state.apply_write_set(out.write_set())?;
    }
    let version = u64::try_from(setup.len())?;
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
    ensure!(
        spec == test_tao_spec(&stm_state)?,
        "execution profile changed"
    );
    let mut transactions = Vec::new();
    let payment_event: TypeTag = format!(
        "{}::payment_vault::PaymentExecuted",
        owner.address().to_hex_literal()
    )
    .parse()?;
    for (i, (tx, out)) in batch.iter().zip(&serial).enumerate() {
        let before = tao(&state, &sponsor)?;
        let provider_before: u64 = bcs::from_bytes(&payment_state()?[5])?;
        for actor in [&owner, &agent, &provider] {
            ensure!(tao(&state, actor)? == 0, "non-sponsor holds gas");
        }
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
        if i == 1 {
            // A kept abort may change protocol bookkeeping, never the vault, its
            // grant/nonce tables, the recipient's store, or any other app state.
            use aptos_types::{
                account_address::create_derived_object_address,
                account_config::ObjectGroupResource, state_store::state_key::StateKey,
            };
            use move_core_types::move_resource::MoveStructType;
            let gas_store = create_derived_object_address(*sponsor.address(), AccountAddress::TEN);
            let protocol_keys = [
                StateKey::resource_typed::<AccountResource>(agent.address())?,
                StateKey::resource_group(&gas_store, &ObjectGroupResource::struct_tag()),
                StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag()),
            ];
            for (key, _) in out.write_set().write_op_iter() {
                ensure!(
                    protocol_keys.contains(key),
                    "unexpected kept-abort write: {key:?}"
                );
            }
        }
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
        for actor in [&owner, &agent, &provider] {
            ensure!(tao(&state, actor)? == 0);
        }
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
    fs::create_dir(export)?;
    let address = |actor: &Account| actor.address().to_hex_literal();
    fs::write(
        export.join("readback.json"),
        serde_json::to_vec_pretty(
            &serde_json::json!({"version":1,"execution_spec_id":spec.execution_spec_id,"fee_policy_id":spec.fee_policy_id,"chain_id":chain_id.id(),"gas_type":"0x1::tao_coin::TaoCoin","gas_metadata":"0xa","gas_decimals":9,"alpha_decimals":9,"alpha_type":format!("{}::fixture_alpha::Alpha",address(&owner)),"owner":address(&owner),"agent":address(&agent),"sponsor":address(&sponsor),"provider":address(&provider),"transactions":transactions}),
        )?,
    )?;
    fs::write(export.join("genesis.bcs"), encode_parent(0, genesis)?)?;
    fs::write(
        export.join("setup.bcs"),
        encode_test_tao_batch(&spec, 0, genesis_root, &setup)?,
    )?;
    fs::write(
        export.join("setup.outputs.bcs"),
        bcs::to_bytes(&setup_outputs)?,
    )?;
    if split {
        let dir = export.join("split");
        fs::create_dir(&dir)?;
        let independent = InMemoryStateStore::new_with_state_values(parent.clone());
        let mut receipts = vec![];
        for (index, (name, tx)) in ["success", "abort"]
            .into_iter()
            .zip(batch.iter())
            .enumerate()
        {
            let before = state_commitment(&independent.to_btree_map())?;
            let v = version + index as u64;
            let bytes = encode_test_tao_batch(&spec, v, before, std::slice::from_ref(tx))?;
            // Each single-txn block starts at native auxiliary index zero.
            // Re-execute rather than slicing the old two-output vector.
            let output = vm.execute(&independent, vec![tx.clone()], Mode::SequentialOnly)?;
            ensure!(
                output.len() == 1 && output[0].status() == serial[index].status(),
                "unexpected split status"
            );
            independent.apply_write_set(output[0].write_set())?;
            let after = independent.to_btree_map();
            let after_root = state_commitment(&after)?;
            fs::write(dir.join(format!("{name}.bcs")), bytes)?;
            fs::write(
                dir.join(format!("{name}.outputs.bcs")),
                bcs::to_bytes(&output)?,
            )?;
            fs::write(
                dir.join(format!("{name}.post.bcs")),
                encode_parent(v + 1, after)?,
            )?;
            receipts.push(serde_json::json!({"window":name,"parent_version":v,"parent_root":format!("{before:x}"),"version":v+1,"root":format!("{after_root:x}"),"gas_used":output[0].gas_used()}));
        }
        fs::write(
            dir.join("windows.json"),
            serde_json::to_vec_pretty(&receipts)?,
        )?;
    }
    fs::write(export.join("parent.bcs"), encode_parent(version, parent)?)?;
    fs::write(
        export.join("batch.bcs"),
        encode_test_tao_batch(&spec, version, root, &batch)?,
    )?;
    fs::write(export.join("outputs.bcs"), bcs::to_bytes(&serial)?)?;
    fs::write(
        export.join("final.bcs"),
        encode_parent(version + 2, final_state)?,
    )?;
    fs::write(
        export.join("anchor.json"),
        serde_json::to_vec(
            &serde_json::json!({"domain":spec.ledger_domain(),"epoch":0,"chain_id":chain_id.id(),"genesis_version":0,"genesis_root":format!("{genesis_root:x}")}),
        )?,
    )?;
    println!("parent={root:x} serial={final_root:x} block_stm={stm_root:x}");
    if options.iter().any(|p| p.as_os_str() == "--admission") {
        tao_admission::qualify(&state, &vm, export, version + 2)?;
    }
    if refund {
        tao_refund::qualify(&state, &vm, package, export, version + 2, payment_state)?;
    }
    Ok(())
}
