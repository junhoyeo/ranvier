//! Experimental isolated zero-genesis boot probe; not a funded profile.
use anyhow::Result;
use aptos_crypto::{ed25519::Ed25519PublicKey, HashValue};
use aptos_framework::ReleaseBundle;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{OnChainConsensusConfig, OnChainExecutionConfig},
};
use aptos_vm_genesis::{default_gas_schedule, encode_genesis_change_set, GenesisConfiguration};
use ranvier_aptos_executor::{state_commitment, wire::encode_parent};
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    anyhow::ensure!(
        args.len() == 2,
        "usage: zero_tao_boot <bundle> <new output directory>"
    );
    let bytes = fs::read(&args[0])?;
    // Both profiles are local experiments. Neither bundle is accepted as a backed instance.
    let digest = format!("{:x}", HashValue::sha3_256_of(&bytes));
    let (chain_id, expected_root, expected_framework) = match digest.as_str() {
        "602e04831dfc1ffad8f06a95815672bc6156109b6b0b2f5c3a9395554d24b633" => (
            80,
            "9858a14fa10e89806b01bf5bf4e93a6b3e2d998a4f3e97b7fc1ee3251c6266a4",
            "6620f16cd80e00d7eee0d2b2141aea54ddf20dbde389eb4feb0cfb9711265d72",
        ),
        "57744b4818a7d9f9c5c71b0cade8654f48d9bc198a9397aef3e2b010707acdab" => (
            81,
            "de4258cccb64ded61e3fed458a80c1371e653046468eabd499b45e3b45be3c54",
            "d17e61ec20e448df6ba1a51702a4d7060a01ac0a6f445a85e7dc2af02591fbe6",
        ),
        _ => anyhow::bail!("unexpected candidate framework bundle"),
    };
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    let changes = encode_genesis_change_set(
        &key,
        &[],
        &framework,
        ChainId::new(chain_id),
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
            initial_features_override: None,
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
    use move_core_types::{
        account_address::AccountAddress,
        identifier::Identifier,
        language_storage::{ModuleId, TypeTag},
    };
    let tao: TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    for (module, function, types, args) in [
        ("coin", "supply", vec![tao.clone()], vec![]),
        ("coin", "coin_supply", vec![tao], vec![]),
        (
            "fungible_asset",
            "supply",
            vec![metadata],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        ),
    ] {
        let result = aptos_vm::AptosVM::execute_view_function(
            &state,
            ModuleId::new(AccountAddress::ONE, Identifier::new(module)?),
            Identifier::new(function)?,
            types,
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("{module}::{function}: {e:?}"))?;
        anyhow::ensure!(
            result == vec![bcs::to_bytes(&Some(0u128))?],
            "{module}::{function} not Some(0): {result:?}"
        );
        println!("{module}::{function} = Some(0)");
    }
    if chain_id == 81 {
        // This is the provisional chain-81 fixture, not the inert zero profile or a funded release.
        let issuer: ModuleId = "0x1::tao_deposit".parse()?;
        for (fun, expected) in [
            ("mint_installed", bcs::to_bytes(&true)?),
            ("next_index", bcs::to_bytes(&0u64)?),
            ("cumulative_rao", bcs::to_bytes(&0u128)?),
            ("prefix_digest", bcs::to_bytes(&vec![0u8; 32])?),
        ] {
            let v = aptos_vm::AptosVM::execute_view_function(
                &state,
                issuer.clone(),
                Identifier::new(fun)?,
                vec![],
                vec![],
                2_000_000,
            )
            .values
            .map_err(|e| anyhow::anyhow!("tao_deposit::{fun}: {e:?}"))?;
            anyhow::ensure!(
                v == vec![expected],
                "unexpected deposit initializer value: {fun}"
            );
            println!("tao_deposit::{fun} = verified at genesis");
        }
    }
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    anyhow::ensure!(
        format!("{root:x}") == expected_root,
        "unexpected candidate genesis root"
    );
    for key in snapshot.keys() {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(tag) = path.get_struct_tag() {
                anyhow::ensure!(
                    !(tag.address == AccountAddress::ONE
                        && ((tag.module.as_str() == "tao_coin"
                            && matches!(tag.name.as_str(), "MintCapStore" | "Delegations"))
                            || (tag.module.as_str() == "stake"
                                && tag.name.as_str() == "AptosCoinCapabilities")
                            || (tag.module.as_str() == "transaction_fee"
                                && tag.name.as_str() == "AptosCoinMintCapability"))),
                    "unexpected mint authority: {tag:?}"
                );
            }
        }
    }
    anyhow::ensure!(
        state.get_module(&"0x1::aptos_coin".parse()?)?.is_none(),
        "legacy gas module present"
    );
    for address in [
        AccountAddress::ONE,
        "0xa550c18".parse()?,
        "0xa11ce".parse()?,
    ] {
        let account =
            state.get_resource::<aptos_types::account_config::AccountResource>(address)?;
        println!(
            "account {address}: {}",
            if account.is_some() {
                "explicit resource"
            } else {
                "no explicit resource"
            }
        );
    }
    let framework_digest = ranvier_aptos_executor::profile::framework_digest(&snapshot)?;
    anyhow::ensure!(
        framework_digest == expected_framework,
        "unexpected framework digest"
    );
    println!("framework_digest={framework_digest}");
    let parent = encode_parent(0, snapshot)?;
    fs::create_dir(&args[1])?;
    fs::write(args[1].join("parent.bcs"), &parent)?;
    println!(
        "LOCAL NON-REDEEMABLE boot probe: root={root:x} bundle={:x} parent={:x}",
        HashValue::sha3_256_of(&bytes),
        HashValue::sha3_256_of(&parent)
    );
    Ok(())
}
