// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local Ethereum-wallet experiment genesis on the combined chain-184 TaoCoin
//! recipe. Built and run with Rust 1.97.1; the values it printed are recorded
//! in `move-profiles/taocoin-ethereum-wallet-experiment/README.md` and its
//! output is `fixtures/chain184-ethereum-wallet/genesis.bcs`. This file pins
//! no root, bundle or framework digest itself.
//! Not an audited genesis, an accepted head, or a funded profile.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::Ed25519PublicKey, HashValue};
use aptos_framework::ReleaseBundle;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    function_info::FunctionInfo,
    on_chain_config::{FeatureFlag, Features, OnChainConsensusConfig, OnChainExecutionConfig},
    state_store::state_key::StateKey,
};
use aptos_vm_genesis::{default_gas_schedule, encode_genesis_change_set, GenesisConfiguration};
use move_core_types::{account_address::AccountAddress, identifier::Identifier};
use ranvier_aptos_executor::{profile::framework_digest, state_commitment, wire::encode_parent};
use std::{fs, path::PathBuf};

const CHAIN_ID: u8 = 184;
const INSTANCE: &str = "888aae7782d1d362495064d9e347b67ec10d21cffe8b5defa896286ab85b9bdb";

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        args.len() == 2,
        "usage: ethereum_wallet_genesis <bundle> <new output directory>"
    );
    let bytes = fs::read(&args[0])?;
    let bundle_sha3 = HashValue::sha3_256_of(&bytes);
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    // Same feature policy as the chain-184 strict-zero recipe: defaults with
    // V2 delayed fields (36) disabled.
    let mut features = Features::default();
    features.disable(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS);
    let changes = encode_genesis_change_set(
        &key,
        &[],
        &framework,
        ChainId::new(CHAIN_ID),
        &GenesisConfiguration {
            allow_new_validators: false,
            epoch_duration_secs: 3600,
            is_test: false,
            min_stake: 0,
            min_voting_threshold: 0,
            max_stake: 1_000_000_000,
            recurring_lockup_duration_secs: 7200,
            required_proposer_stake: 0,
            rewards_apy_percentage: 10,
            voting_duration_secs: 3600,
            voting_power_increase_limit: 50,
            employee_vesting_start: 1663456089,
            employee_vesting_period_duration: 300,
            initial_features_override: Some(features),
            randomness_config_override: None,
            jwk_consensus_config_override: None,
            initial_jwks: vec![],
            keyless_groth16_vk: None,
        },
        &OnChainConsensusConfig::default_for_genesis(),
        &OnChainExecutionConfig::default_for_genesis(),
        &default_gas_schedule(),
    );
    let state = InMemoryStateStore::new();
    state.apply_write_set(changes.write_set())?;
    ensure!(state.get_chain_id()?.id() == CHAIN_ID, "wrong chain id");
    let on_chain = state.get_features()?;
    for (flag, expected) in [
        (FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS, false),
        (FeatureFlag::ACCOUNT_ABSTRACTION, true),
        (FeatureFlag::DERIVABLE_ACCOUNT_ABSTRACTION, true),
    ] {
        ensure!(
            on_chain.is_enabled(flag) == expected,
            "unexpected feature state: {flag:?}"
        );
    }
    let view = |module: &str, function: &str, args: Vec<Vec<u8>>| -> Result<Vec<Vec<u8>>> {
        aptos_vm::AptosVM::execute_view_function(
            &state,
            module.parse()?,
            Identifier::new(function)?,
            vec![],
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))
    };
    // The authenticator reads this value; the settlement guest pins the same
    // field of the same resource.
    let instance = AccountAddress::from_hex(INSTANCE)?;
    ensure!(
        view("0x1::tao_deposit", "instance", vec![])? == vec![bcs::to_bytes(&instance.to_vec())?],
        "unexpected settlement instance"
    );
    let snapshot = state.to_btree_map();
    ensure!(
        snapshot.contains_key(&StateKey::module(
            &AccountAddress::ONE,
            &Identifier::new("eip712_account")?
        )),
        "authenticator module absent"
    );
    // Registration by framework authority at genesis. The registry root is a
    // BigOrderedMap whose single inline leaf holds all five entries; a larger
    // registry would move entries into table items and need a different check.
    let function = bcs::to_bytes(&FunctionInfo::new(
        AccountAddress::ONE,
        "eip712_account".into(),
        "authenticate".into(),
    ))?;
    let registry = snapshot
        .get(&StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::account_abstraction::DerivableDispatchableAuthenticator".parse()?,
        )?)
        .context("derivable registry absent")?;
    ensure!(
        registry
            .bytes()
            .windows(function.len())
            .any(|w| w == function.as_slice()),
        "authenticator not registered"
    );
    // Gas denomination is re-derived by the authenticator from 0xa metadata.
    for (function, expected) in [
        ("symbol", bcs::to_bytes("TAO")?),
        ("decimals", bcs::to_bytes(&9u8)?),
    ] {
        let values = aptos_vm::AptosVM::execute_view_function(
            &state,
            "0x1::fungible_asset".parse()?,
            Identifier::new(function)?,
            vec!["0x1::fungible_asset::Metadata".parse()?],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("gas metadata {function}: {e:?}"))?;
        ensure!(
            values == vec![expected],
            "unexpected gas metadata {function}"
        );
    }
    ensure!(
        state.get_module(&"0x1::aptos_coin".parse()?)?.is_none(),
        "legacy gas module present"
    );
    let root = state_commitment(&snapshot)?;
    let digest = framework_digest(&snapshot)?;
    let parent = encode_parent(0, snapshot)?;
    fs::create_dir(&args[1]).context("create a new output directory")?;
    fs::write(args[1].join("parent.bcs"), &parent)?;
    println!("bundle_sha3={bundle_sha3:x}");
    println!("framework_digest={digest}");
    println!("root={root:x}");
    println!("parent_sha3={:x}", HashValue::sha3_256_of(&parent));
    println!("UNPINNED LOCAL EXPERIMENT: record these values before relying on them");
    Ok(())
}
