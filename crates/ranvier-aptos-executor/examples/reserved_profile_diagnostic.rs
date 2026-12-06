// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only local diagnostic. This test genesis is not a production genesis.
//! No output or root is a qualification until independently pinned and checked.
#[allow(dead_code)]
#[path = "support/tao_genesis.rs"]
mod tao_genesis;

use anyhow::{ensure, Context, Result};
use aptos_transaction_simulation::SimulationStateStore;
use aptos_types::{
    access_path::Path,
    account_config::AccountResource,
    on_chain_config::{FeatureFlag, Features},
    state_store::state_key::inner::StateKeyInner,
    transaction::{EntryFunction, ExecutionStatus, TransactionStatus},
};
use move_core_types::{identifier::Identifier, language_storage::ModuleId};
use ranvier_aptos_executor::{
    state_commitment, wire::encode_parent, AptosExecutor, ExecutionSettings,
};
use ranvier_core::Mode;
use std::{fs, path::PathBuf};

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    let [bundle, package, output] = args.as_slice() else {
        anyhow::bail!(
            "usage: reserved_profile_diagnostic TEST_BUNDLE NEW_PACKAGE_DIR NEW_OUTPUT_DIR"
        );
    };
    generate(bundle, package, output)
}

/// Generate a separate local test profile; output paths must not exist.
pub(crate) fn generate(bundle: &PathBuf, package: &PathBuf, output: &PathBuf) -> Result<()> {
    let mut features = Features::default();
    features.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    let state = tao_genesis::build_with_features(bundle, Some(features.clone()))?;
    ensure!(
        state.get_features()? == features,
        "unexpected genesis features"
    );
    ensure!(!state
        .get_features()?
        .is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS));
    let (publisher, sponsor, _, _) = tao_genesis::actors();
    let account = state
        .get_resource::<AccountResource>(*publisher.address())?
        .context("missing explicit publisher")?;
    ensure!(account.authentication_key() == publisher.auth_key() && account.sequence_number() == 0);
    let genesis = state.to_btree_map();
    let genesis_root = state_commitment(&genesis)?;
    let framework = ranvier_aptos_executor::profile::framework_digest(&genesis)?;
    ensure!(
        format!("{genesis_root:x}")
            == "78aa63cc4f8d593c311daf8b2751058aa3ce0909dd0d9fe2631d210d8659b6eb",
        "unexpected diagnostic genesis root"
    );
    ensure!(
        framework == "b8bc21d865e6fd93e90323e03a7e2136cf91c7353393dcb6d37dce8072ce413d",
        "unexpected diagnostic framework"
    );
    let vm = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let funding = sponsor
        .transaction()
        .sequence_number(0)
        .chain_id(state.get_chain_id()?)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse()?,
            Identifier::new("transfer_coins")?,
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![
                bcs::to_bytes(publisher.address())?,
                bcs::to_bytes(&500_000_000u64)?,
            ],
        ))
        .sign();
    funding.verify_signature()?;
    let funded = vm.execute(&state, vec![funding.clone()], Mode::SequentialOnly)?;
    ensure!(
        funded.len() == 1
            && funded[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "funding transaction failed: {:?}",
        funded.first().map(|o| o.status())
    );
    state.apply_write_set(funded[0].write_set())?;
    ensure!(
        tao_genesis::balance(&state, *publisher.address())? == 500_000_000,
        "funding did not reach publisher"
    );
    let parent = state.to_btree_map();
    let parent_root = state_commitment(&parent)?;
    ensure!(
        format!("{parent_root:x}")
            == "6b95c95fcdb75e0ec8e11b4d95992d4f4981ec32d5075dde098775a45a5c0994",
        "unexpected funded diagnostic parent"
    );
    // A separate signed control checks the test account and gas policy on the
    // same parent. Its output is deliberately not applied before publication.
    let control = publisher
        .transaction()
        .sequence_number(0)
        .chain_id(state.get_chain_id()?)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::aptos_account".parse()?,
            Identifier::new("transfer_coins")?,
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(publisher.address())?, bcs::to_bytes(&1u64)?],
        ))
        .sign();
    control.verify_signature()?;
    let control_outputs = vm.execute(&state, vec![control.clone()], Mode::SequentialOnly)?;
    ensure!(
        control_outputs.len() == 1
            && control_outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "signed account control failed: {:?}",
        control_outputs.first().map(|o| o.status())
    );
    // Never compile caller-supplied package contents. The empty destination is
    // populated from the source-controlled, dependency-free diagnostic fixture.
    let manifest: serde_json::Value =
        serde_json::from_str(include_str!("../../../fixtures/reserved-profile/sha3.json"))?;
    let files: [(&str, &[u8]); 2] = [
        (
            "Move.toml",
            include_bytes!("../../../fixtures/reserved-profile/Move.toml"),
        ),
        (
            "sources/reserved_probe.move",
            include_bytes!("../../../fixtures/reserved-profile/sources/reserved_probe.move"),
        ),
    ];
    for (name, bytes) in files {
        ensure!(
            manifest["files"][name].as_str()
                == Some(format!("{:x}", aptos_crypto::HashValue::sha3_256_of(bytes)).as_str()),
            "fixture checksum mismatch: {name}"
        );
    }
    fs::create_dir(package)?;
    fs::create_dir(package.join("sources"))?;
    for (name, bytes) in files {
        fs::write(package.join(name), bytes)?;
    }
    let built = aptos_framework::BuiltPackage::build(
        package.clone(),
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let code = built.extract_code();
    ensure!(!code.is_empty(), "empty package");
    let mut ids = Vec::<ModuleId>::new();
    for bytes in &code {
        let module = move_binary_format::CompiledModule::deserialize(bytes)?;
        let id = module.self_id();
        ensure!(
            id.address() == publisher.address(),
            "module address differs from publisher: {id}"
        );
        ids.push(id);
    }
    let tx = publisher
        .transaction()
        .sequence_number(0)
        .chain_id(state.get_chain_id()?)
        .gas_unit_price(100)
        .max_gas_amount(2_000_000)
        .entry_function(EntryFunction::new(
            "0x1::code".parse()?,
            Identifier::new("publish_package_txn")?,
            vec![],
            vec![
                bcs::to_bytes(&bcs::to_bytes(&built.extract_metadata()?)?)?,
                bcs::to_bytes(&code)?,
            ],
        ))
        .sign();
    tx.verify_signature()?;
    let outputs = vm.execute(&state, vec![tx.clone()], Mode::SequentialOnly)?;
    ensure!(outputs.len() == 1, "unexpected output count");
    let mut written_modules = Vec::new();
    for (key, _) in outputs[0].write_set().write_op_iter() {
        if let StateKeyInner::AccessPath(access) = key.inner() {
            if let Path::Code(id) = bcs::from_bytes(&access.path)? {
                ensure!(
                    access.address == *id.address(),
                    "inconsistent module write key"
                );
                written_modules.push(id);
            }
        }
    }
    // These are raw VM results, not the #236 gated acceptance decision.
    ensure!(
        outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "unexpected publish status: {:?}",
        outputs[0].status()
    );
    ensure!(outputs[0].gas_used() == 1028, "unexpected raw gas used");
    let expected_id: ModuleId = "0xa11ce::reserved_probe".parse()?;
    ensure!(
        ids == [expected_id.clone()] && written_modules == [expected_id],
        "unexpected submitted or written module IDs"
    );
    println!(
        "RAW VM status={:?} gas={} submitted={ids:?} written={written_modules:?}",
        outputs[0].status(),
        outputs[0].gas_used()
    );
    println!("genesis_root={genesis_root:x} parent_root={parent_root:x} framework={framework}");
    fs::create_dir(output)?;
    fs::write(output.join("genesis.bcs"), encode_parent(0, genesis)?)?;
    fs::write(output.join("parent.bcs"), encode_parent(1, parent)?)?;
    fs::write(output.join("funding.bcs"), bcs::to_bytes(&funding)?)?;
    fs::write(output.join("control.bcs"), bcs::to_bytes(&control)?)?;
    fs::write(
        output.join("control-outputs.bcs"),
        bcs::to_bytes(&control_outputs)?,
    )?;
    fs::write(output.join("publish.bcs"), bcs::to_bytes(&tx)?)?;
    fs::write(output.join("raw-outputs.bcs"), bcs::to_bytes(&outputs)?)?;
    Ok(())
}
