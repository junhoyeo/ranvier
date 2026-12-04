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
        "usage: fee_holding_boot <bundle> <new output directory>"
    );
    let bytes = fs::read(&args[0])?;
    anyhow::ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "b9d075b685b0aee4ebe900215ed81f303673420811c5d7a3487a5419fb9dd673",
        "unexpected experimental fee bundle"
    );
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    const CHAIN_ID: u8 = 80;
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
    let holding: AccountAddress =
        "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?;
    let holding_account = state
        .get_resource::<aptos_types::account_config::AccountResource>(holding)?
        .ok_or_else(|| anyhow::anyhow!("missing holding account"))?;
    anyhow::ensure!(
        holding_account.authentication_key() == &[0u8; 32],
        "holding auth key not zero"
    );
    anyhow::ensure!(
        holding_account.signer_capability_offer() == Some(holding),
        "unexpected signer offer"
    );
    anyhow::ensure!(
        holding_account.rotation_capability_offer().is_none(),
        "unexpected rotation offer"
    );
    println!("holding={holding} auth=zero signer_offer=self rotation_offer=none");
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    anyhow::ensure!(
        format!("{root:x}") == "bb98fab970a9087b204071a5e96b9076b8c5fc422070c270b5600cb9b6274ebe",
        "unexpected experimental fee genesis root"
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
        framework_digest == "f9b9db81d52495ca6bd4d8ff758511c3f278118726f4ebf9235a9c96d8ee9d9f",
        "unexpected experimental framework digest"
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
