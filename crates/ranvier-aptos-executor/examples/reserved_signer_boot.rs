//! Experimental isolated reserved-signer-removal boot probe; not a funded profile.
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
    anyhow::ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes))
            == "6d38e68b2a8bc5dedeefe1ed2024ab495c43a3da56c8e65d48133d8bef8ee349",
        "unexpected candidate framework bundle"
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
    let snapshot = state.to_btree_map();
    let root = state_commitment(&snapshot)?;
    anyhow::ensure!(
        format!("{root:x}") == "cfae1afd681ee008b184c57c546d8a5baae4d51b3f46cff8017604af0e786986",
        "unexpected experiment genesis root"
    );
    // Invoke the shared governance signer reconstruction path directly in the VM.
    // This is stronger than a proposal precondition check but is not a transaction test.
    {
        use aptos_vm::{data_cache::AsMoveResolver, move_vm_ext::SessionId, AptosVM};
        use aptos_vm_environment::environment::AptosEnvironment;
        use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
        use move_core_types::{ident_str, value::MoveValue, vm_status::StatusCode};
        use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
        use move_vm_types::gas::UnmeteredGasMeter;
        let parent = Parent {
            values: snapshot.clone(),
        };
        let env = AptosEnvironment::new(&parent);
        let vm = AptosVM::new(&env, &parent);
        let modules = parent.as_aptos_code_storage(&env);
        let resolver = parent.as_move_resolver();
        for n in 1u8..=10 {
            let mut addr = [0u8; 32];
            addr[31] = n;
            let mut session = vm.new_session(&resolver, SessionId::Void, None);
            let result = session.execute_function_bypass_visibility(
                &"0x1::aptos_governance".parse()?,
                ident_str!("get_signer"),
                vec![],
                vec![MoveValue::Address(AccountAddress::new(addr))
                    .simple_serialize()
                    .unwrap()],
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&TraversalStorage::new()),
                &modules,
            );
            let error = result.expect_err("governance reconstructed a reserved signer");
            anyhow::ensure!(
                error.major_status() == StatusCode::MISSING_DATA,
                "unexpected VM error: {error:?}"
            );
        }
        println!("governance::get_signer: all ten reserved addresses rejected (MISSING_DATA)");
        for n in 0u8..=10 {
            let mut addr = [0u8; 32];
            addr[31] = n;
            let mut session = vm.new_session(&resolver, SessionId::Void, None);
            let result = session.execute_function_bypass_visibility(
                &"0x1::code".parse()?,
                ident_str!("check_code_publishing_permission"),
                vec![],
                vec![MoveValue::Signer(AccountAddress::new(addr))
                    .simple_serialize()
                    .unwrap()],
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&TraversalStorage::new()),
                &modules,
            );
            let error = result.expect_err("reserved signer passed code publication guard");
            anyhow::ensure!(
                error.major_status() == StatusCode::ABORTED,
                "unexpected guard error: {error:?}"
            );
        }
        let mut session = vm.new_session(&resolver, SessionId::Void, None);
        session
            .execute_function_bypass_visibility(
                &"0x1::code".parse()?,
                ident_str!("check_code_publishing_permission"),
                vec![],
                vec![MoveValue::Signer("0xa11ce".parse()?)
                    .simple_serialize()
                    .unwrap()],
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&TraversalStorage::new()),
                &modules,
            )
            .map_err(|e| anyhow::anyhow!("ordinary signer guard failed: {e:?}"))?;
        println!("publication authorization: 0x0..0xa denied, ordinary signer allowed");
    }

    for key in snapshot.keys() {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(tag) = path.get_struct_tag() {
                anyhow::ensure!(
                    !(tag.address == AccountAddress::ONE
                        && tag.module.as_str() == "aptos_governance"
                        && tag.name.as_str() == "GovernanceResponsbility"),
                    "governance signer capability store present"
                );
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
        framework_digest == "7258454aea2ccab1f09ac16a3858bd560ef07282dbb5a7dcdf8847d216bd5d98",
        "unexpected experiment framework digest"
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

struct Parent {
    values: ranvier_aptos_executor::StateSnapshot,
}
impl aptos_types::state_store::TStateView for Parent {
    type Key = aptos_types::state_store::state_key::StateKey;
    fn next_version(&self) -> u64 {
        1
    }
    fn get_usage(
        &self,
    ) -> aptos_types::state_store::StateViewResult<
        aptos_types::state_store::state_storage_usage::StateStorageUsage,
    > {
        Ok(aptos_types::state_store::state_storage_usage::StateStorageUsage::Untracked)
    }
    fn get_state_slot(
        &self,
        key: &Self::Key,
    ) -> aptos_types::state_store::StateViewResult<aptos_types::state_store::state_slot::StateSlot>
    {
        Ok(
            aptos_types::state_store::state_slot::StateSlot::from_db_get(
                self.values.get(key).cloned().map(|v| (0, v)),
            ),
        )
    }
}
