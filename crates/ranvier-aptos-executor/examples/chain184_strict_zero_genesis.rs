// SPDX-License-Identifier: AGPL-3.0-or-later
//! Candidate chain184 strict-zero genesis builder; not an audited or funded profile.
use anyhow::Result;
use aptos_crypto::{ed25519::Ed25519PublicKey, HashValue};
use aptos_framework::ReleaseBundle;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{
        FeatureFlag, Features, GasScheduleV2, OnChainConsensusConfig, OnChainExecutionConfig,
    },
    state_store::state_key::StateKey,
};
use aptos_vm_genesis::{default_gas_schedule, encode_genesis_change_set, GenesisConfiguration};
use ranvier_aptos_executor::{state_commitment, wire::encode_parent};
use std::{fs, path::PathBuf};

/// Local test-lineage mode. When `RANVIER_CHAIN184_TESTLINEAGE=1` the builder
/// records the measured digests in `<out>/lineage.json` instead of pinning the
/// retained lineage, so a fresh lineage can be produced from a locally built
/// bundle without weakening the default fail-closed pins. Nothing built this
/// way is a qualified genesis.
fn testlineage() -> bool {
    std::env::var("RANVIER_CHAIN184_TESTLINEAGE").as_deref() == Ok("1")
}

fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    anyhow::ensure!(
        args.len() == 2,
        "usage: chain184_strict_zero_genesis <bundle> <new output directory>"
    );
    let local_test = testlineage();
    let bytes = fs::read(&args[0])?;
    let bundle_sha3 = format!("{:x}", HashValue::sha3_256_of(&bytes));
    if local_test {
        eprintln!("RANVIER_CHAIN184_TESTLINEAGE=1: recording a local test lineage");
    } else {
        anyhow::ensure!(
            bundle_sha3 == "6d3af271ca05f3b04ac7d0ce924d5e55b85fbc8d10e3db8abce377c75ebf8384",
            "unexpected experimental framework bundle"
        );
    }
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    const CHAIN_ID: u8 = 184;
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
    let account = state
        .get_resource::<aptos_types::account_config::AccountResource>(holding)?
        .ok_or_else(|| anyhow::anyhow!("missing holding account"))?;
    anyhow::ensure!(
        account.authentication_key() == [0u8; 32]
            && account.signer_capability_offer() == Some(holding)
            && account.rotation_capability_offer().is_none(),
        "unexpected holding account authority"
    );
    let metadata: TypeTag = "0x1::fungible_asset::Metadata".parse()?;
    for (fun, expected) in [
        ("primary_store_exists", bcs::to_bytes(&true)?),
        ("balance", bcs::to_bytes(&0u64)?),
    ] {
        let values = aptos_vm::AptosVM::execute_view_function(
            &state,
            "0x1::primary_fungible_store".parse()?,
            Identifier::new(fun)?,
            vec![metadata.clone()],
            vec![
                bcs::to_bytes(&holding)?,
                bcs::to_bytes(&AccountAddress::TEN)?,
            ],
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("holding {fun}: {e:?}"))?;
        anyhow::ensure!(values == vec![expected], "unexpected holding {fun}");
        println!("holding {fun} verified");
    }
    {
        use aptos_types::{
            account_address::create_derived_object_address,
            account_config::{FungibleStoreResource, ObjectGroupResource},
        };
        use move_core_types::move_resource::MoveStructType;
        let store_address = create_derived_object_address(holding, AccountAddress::TEN);
        let group = state
            .get_resource_group::<ObjectGroupResource>(store_address)?
            .ok_or_else(|| anyhow::anyhow!("missing holding object group"))?;
        let data = group
            .get(&FungibleStoreResource::struct_tag())
            .ok_or_else(|| anyhow::anyhow!("missing holding fungible store"))?;
        let store: FungibleStoreResource = bcs::from_bytes(data)?;
        anyhow::ensure!(
            store.metadata == AccountAddress::TEN && store.balance == 0,
            "incorrect holding store metadata or balance"
        );
        println!("holding FungibleStore metadata=0xa, stored balance=0");
    }
    // This is a provisional local fixture, not a funded release.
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
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    if !local_test {
        anyhow::ensure!(
            format!("{root:x}")
                == "6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26",
            "unexpected chain184 genesis root"
        );
    }
    let features_key = StateKey::on_chain_config::<Features>()?;
    let features_bytes = snapshot
        .get(&features_key)
        .ok_or_else(|| anyhow::anyhow!("missing on-chain features"))?
        .bytes();
    let actual_features: Features = bcs::from_bytes(features_bytes)?;
    anyhow::ensure!(
        !actual_features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "feature 36 enabled in genesis"
    );
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let gas_bytes = snapshot
        .get(&gas_key)
        .ok_or_else(|| anyhow::anyhow!("missing on-chain gas schedule"))?
        .bytes();
    let features_sha3 = HashValue::sha3_256_of(features_bytes);
    let gas_sha3 = HashValue::sha3_256_of(gas_bytes);
    if !local_test {
        anyhow::ensure!(
            format!("{features_sha3:x}")
                == "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316",
            "unexpected genesis features digest"
        );
        anyhow::ensure!(
            format!("{gas_sha3:x}")
                == "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc",
            "unexpected genesis gas digest"
        );
    }
    println!("features_sha3={features_sha3:x}");
    println!("gas_sha3={gas_sha3:x}");
    let mut withdrawal_authority = false;
    for key in snapshot.keys() {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(tag) = path.get_struct_tag() {
                if path.address == AccountAddress::ONE
                    && tag.address == AccountAddress::ONE
                    && tag.module.as_str() == "tao_withdraw"
                    && tag.name.as_str() == "Authority"
                {
                    withdrawal_authority = true;
                }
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
    anyhow::ensure!(withdrawal_authority, "missing withdrawal burn authority");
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
    let slots = snapshot.len();
    if !local_test {
        anyhow::ensure!(
            framework_digest == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf",
            "unexpected framework digest"
        );
    }
    println!("framework_digest={framework_digest}");
    let parent = encode_parent(0, snapshot)?;
    let parent_sha3 = format!("{:x}", HashValue::sha3_256_of(&parent));
    if !local_test {
        anyhow::ensure!(
            parent_sha3 == "927b5d84b9a0022c0f1a0cfb1c3f5b95f5e77a649b046e1fbfb2b73c7102b923",
            "unexpected chain184 genesis parent digest"
        );
    }
    fs::create_dir(&args[1])?;
    fs::write(args[1].join("parent.bcs"), &parent)?;
    if local_test {
        // The recorded values are what the batch generators check against in
        // the same mode, so a fresh lineage stays internally consistent.
        let lineage = serde_json::json!({
            "diagnostic_only": true,
            "scope": "local test lineage; not a qualified genesis or accepted head",
            "bundle_sha3": bundle_sha3,
            "genesis_parent_sha3": parent_sha3,
            "genesis_root": format!("{root:x}"),
            "framework_digest": framework_digest,
            "features_sha3": format!("{features_sha3:x}"),
            "gas_sha3": format!("{gas_sha3:x}"),
            "chain_id": 184,
            "version": 0,
            "slots": slots,
        });
        fs::write(
            args[1].join("lineage.json"),
            serde_json::to_vec_pretty(&lineage)?,
        )?;
        println!("LINEAGE {}", serde_json::to_string(&lineage)?);
    }
    println!(
        "CHAIN 184 STRICT-ZERO CANDIDATE (NOT AUDITED OR REDEEMABLE): root={root:x} bundle={:x} parent={:x}",
        HashValue::sha3_256_of(&bytes),
        HashValue::sha3_256_of(&parent)
    );
    Ok(())
}
