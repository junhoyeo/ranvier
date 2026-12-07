// SPDX-License-Identifier: AGPL-3.0-or-later
//! Experimental chain184 v3 measurement only; never an admission or deployment check.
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
use ranvier_v3_vm_genesis::{default_gas_schedule, encode_genesis_change_set, GenesisConfiguration};
use ranvier_aptos_executor::{state_commitment, wire::encode_parent};
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    anyhow::ensure!(
        args.len() == 2,
        "usage: chain184_v3_escrow_diagnostic <bundle> <new output directory>"
    );
    let bytes = fs::read(&args[0])?;
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let publisher: aptos_types::account_address::AccountAddress = "0xa11ce".parse()?;
    let packs: Vec<_> = framework.packages.iter().filter(|p| {
        p.sorted_code_and_modules().iter().any(|(_, m)| *m.self_id().address() == publisher)
    }).collect();
    anyhow::ensure!(packs.len() == 1 && packs[0].metadata.upgrade_policy.policy == 2,
        "expected one immutable publisher package");
    let modules = packs[0].sorted_code_and_modules();
    anyhow::ensure!(modules.len() == 1 && modules[0].1.self_id() == "0xa11ce::exit_recipient".parse()?,
        "unexpected publisher module set");
    let key = Ed25519PublicKey::try_from(&[0u8; 32][..])?;
    const CHAIN_ID: u8 = 184;
    let mut features = Features::default();
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        features.disable(flag);
    }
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
    // Inspect the raw named secondary store and its distinct primary-store address.
    {
        use aptos_types::account_config::{FungibleStoreResource, ObjectCoreResource, ObjectGroupResource};
        use aptos_types::account_address::{create_derived_object_address, create_object_address};
        use move_core_types::move_resource::MoveStructType;
        let holder: AccountAddress = "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
        let primary: AccountAddress = "0x1df853292f5aa893ea455455b411651cd57243ca21a6efa94dd3e2f25f7c1835".parse()?;
        anyhow::ensure!(create_object_address(AccountAddress::ONE, b"ranvier v3 fee escrow secondary") == holder,
            "unexpected named secondary holder address");
        anyhow::ensure!(holder != primary && create_derived_object_address(holder, AccountAddress::TEN) == primary,
            "unexpected derived primary store address");
        let group = state.get_resource_group::<ObjectGroupResource>(holder)?
            .ok_or_else(|| anyhow::anyhow!("missing secondary holder object group"))?;
        let core: ObjectCoreResource = bcs::from_bytes(group.get(&ObjectCoreResource::struct_tag())
            .ok_or_else(|| anyhow::anyhow!("missing holder ObjectCore"))?)?;
        let store: FungibleStoreResource = bcs::from_bytes(group.get(&FungibleStoreResource::struct_tag())
            .ok_or_else(|| anyhow::anyhow!("missing holder FungibleStore"))?)?;
        let untransferable = "0x1::object::Untransferable".parse()?;
        anyhow::ensure!(core.owner == AccountAddress::ONE && group.get(&untransferable).is_some()
            && !core.allow_ungated_transfer, "holder owner or untransferability mismatch");
        let concurrent = "0x1::fungible_asset::ConcurrentFungibleBalance".parse()?;
        anyhow::ensure!(group.get(&concurrent).is_none(), "concurrent holder balance present");
        anyhow::ensure!(store.metadata == AccountAddress::TEN && store.balance == 0 && store.frozen,
            "secondary holder store metadata, frozen status or balance mismatch");
        println!("secondary holder={holder} metadata=0xa frozen=true balance=0 untransferable=true");
        let primary_group = state.get_resource_group::<ObjectGroupResource>(primary)?;
        println!("derived primary={primary} distinct=true object_group_present={}", primary_group.is_some());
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
    let publisher_account = state.get_resource::<aptos_types::account_config::AccountResource>(publisher)?
        .ok_or_else(|| anyhow::anyhow!("publisher account missing"))?;
    anyhow::ensure!(publisher_account.authentication_key() == &[0u8; 32]
        && publisher_account.signer_capability_offer().is_none()
        && publisher_account.rotation_capability_offer().is_none(), "unexpected publisher authority");
    anyhow::ensure!(state.get_module(&"0xa11ce::exit_recipient".parse()?)?.as_ref() == Some(&modules[0].1),
        "published exit recipient module differs from bundle");
    anyhow::ensure!(state.get_module(&"0x7::test_derivable_account_abstraction_ed25519_hex".parse()?)?.is_none(),
        "test authenticator module must not be published");
    let snapshot = state.to_btree_map();
    // Exercise the installed withdrawal module against this genesis, without
    // committing the direct VM session or claiming signed-transaction behavior.
    {
        use aptos_vm::{data_cache::AsMoveResolver, move_vm_ext::SessionId, AptosVM};
        use aptos_vm_environment::environment::AptosEnvironment;
        use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
        use move_binary_format::errors::Location;
        use move_core_types::{ident_str, value::MoveValue, vm_status::StatusCode};
        use move_vm_runtime::module_traversal::{TraversalContext, TraversalStorage};
        use move_vm_types::gas::UnmeteredGasMeter;
        let parent = Parent { values: snapshot.clone() };
        let env = AptosEnvironment::new(&parent);
        let vm = AptosVM::new(&env, &parent);
        let modules = parent.as_aptos_code_storage(&env);
        let resolver = parent.as_move_resolver();
        for zero in [true, false] {
            let mut recipient = vec![0u8; 32];
            if !zero { recipient[31] = 1; }
            let mut session = vm.new_session(&resolver, SessionId::Void, None);
            let result = session.execute_function_bypass_visibility(
                &"0x1::tao_withdraw".parse()?, ident_str!("withdraw"), vec![],
                vec![MoveValue::Signer("0x123".parse()?).simple_serialize().unwrap(),
                     bcs::to_bytes(&0u64)?, bcs::to_bytes(&1u64)?, bcs::to_bytes(&recipient)?],
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&TraversalStorage::new()), &modules,
            );
            let error = result.expect_err("unfunded withdrawal unexpectedly succeeded");
            let zero_guard = error.major_status() == StatusCode::ABORTED && error.sub_status() == Some(3)
                && matches!(error.location(), Location::Module(id) if id == &"0x1::tao_withdraw".parse()?);
            anyhow::ensure!(zero_guard == zero, "unexpected withdrawal guard result: {error:?}");
        }
        println!("v3 withdrawal: zero recipient rejected; nonzero control did not produce the zero-recipient abort");
    }
    let registry_key = StateKey::resource(&publisher, &"0x1::code::PackageRegistry".parse()?)?;
    let registry = snapshot.get(&registry_key).ok_or_else(|| anyhow::anyhow!("missing publisher package registry"))?;
    let registry: aptos_framework::natives::code::PackageRegistry = bcs::from_bytes(registry.bytes())?;
    anyhow::ensure!(registry.packages == vec![packs[0].metadata.clone()],
        "publisher package registry differs from immutable release metadata");
    #[derive(serde::Deserialize)]
    struct StorageEscrow { reserved: u64, earned: u64, holder: AccountAddress, transfer_ref: AccountAddress }
    #[derive(serde::Deserialize)]
    struct PairedRefs { mint_ref_opt: Option<AccountAddress>, transfer_ref_opt: Option<AccountAddress>, burn_ref_opt: Option<AccountAddress> }
    let escrow_key = StateKey::resource(&AccountAddress::ONE, &"0x1::transaction_fee::StorageEscrow".parse()?)?;
    let escrow: StorageEscrow = bcs::from_bytes(snapshot.get(&escrow_key)
        .ok_or_else(|| anyhow::anyhow!("missing diagnostic escrow"))?.bytes())?;
    let holder: AccountAddress = "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d".parse()?;
    anyhow::ensure!(escrow.reserved == 0 && escrow.earned == 0 && escrow.holder == holder
        && escrow.transfer_ref == AccountAddress::TEN, "unexpected diagnostic escrow");
    let metadata_group = state.get_resource_group::<aptos_types::account_config::ObjectGroupResource>(AccountAddress::TEN)?
        .ok_or_else(|| anyhow::anyhow!("missing TAO metadata object group"))?;
    let refs_tag = "0x1::coin::PairedFungibleAssetRefs".parse()?;
    let refs: PairedRefs = bcs::from_bytes(metadata_group.get(&refs_tag)
        .ok_or_else(|| anyhow::anyhow!("missing paired refs"))?)?;
    anyhow::ensure!(refs.transfer_ref_opt.is_none(), "paired transfer ref remains");
    println!("paired transfer_ref_opt=None; mint_ref_present={} burn_ref_present={}",
        refs.mint_ref_opt.is_some(), refs.burn_ref_opt.is_some());
    let live_principal = ranvier_aptos_executor::storage_principal::live_storage_principal(&snapshot);
    anyhow::ensure!(live_principal == 0, "nonzero live slot/byte deposits at zero reserve");
    println!("escrow reserved=0 earned=0 holding=0 complete_snapshot_live_principal=0");
    anyhow::ensure!(state.get_module(&"0xa11ce::refund_slot".parse()?)?.is_none(),
        "unexpected refund fixture module in diagnostic genesis");
    println!("refund_slot absent; no test actors provisioned by genesis recipe");
    for name in ["transaction_fee", "transaction_validation"] {
        let id: ModuleId = format!("0x1::{name}").parse()?;
        let found: Vec<_> = framework.code_and_compiled_modules().into_iter()
            .filter(|(_, module)| module.self_id() == id).collect();
        anyhow::ensure!(found.len() == 1, "missing or duplicate {id}");
        let key = StateKey::module_id(&id);
        let installed = snapshot.get(&key).ok_or_else(|| anyhow::anyhow!("missing installed {id}"))?.bytes();
        anyhow::ensure!(installed.as_ref() == found[0].0, "installed {id} differs from bundle");
        println!("{name}_sha3={:x}", HashValue::sha3_256_of(installed));
    }
    let root = state_commitment(&snapshot)?;
    let features_key = StateKey::on_chain_config::<Features>()?;
    let features_bytes = snapshot
        .get(&features_key)
        .ok_or_else(|| anyhow::anyhow!("missing on-chain features"))?
        .bytes();
    let actual_features: Features = bcs::from_bytes(features_bytes)?;
    for flag in [
        FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS,
        FeatureFlag::CONCURRENT_FUNGIBLE_ASSETS,
        FeatureFlag::CONCURRENT_FUNGIBLE_BALANCE,
        FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE,
    ] {
        anyhow::ensure!(!actual_features.is_enabled(flag), "forbidden concurrent feature enabled");
    }
    anyhow::ensure!(actual_features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE),
        "default account resource feature 91 disabled in genesis");
    for flag in [FeatureFlag::STORAGE_DELETION_REFUND, FeatureFlag::OPERATIONS_DEFAULT_TO_FA_APT_STORE] {
        anyhow::ensure!(actual_features.is_enabled(flag), "required refund or FA gas feature disabled");
    }
    println!("features 28,65,91 enabled; 36,50,67,68 disabled");
    let gas_key = StateKey::on_chain_config::<GasScheduleV2>()?;
    let gas_bytes = snapshot
        .get(&gas_key)
        .ok_or_else(|| anyhow::anyhow!("missing on-chain gas schedule"))?
        .bytes();
    let features_sha3 = HashValue::sha3_256_of(features_bytes);
    anyhow::ensure!(format!("{features_sha3:x}") ==
        "7f0aebd6c00f921c8e88462c0f5394e92ed7dcd849f87049fa01cf09426404f0",
        "unexpected genesis features digest");
    let gas_schedule: GasScheduleV2 = bcs::from_bytes(gas_bytes)?;
    let gas_entries = gas_schedule.into_btree_map();
    let minimum_gas_price = gas_entries.get("txn.min_price_per_gas_unit")
        .ok_or_else(|| anyhow::anyhow!("missing minimum gas price"))?;
    println!("on-chain txn.min_price_per_gas_unit={minimum_gas_price}; positive user price still requires admission enforcement");
    let gas_sha3 = HashValue::sha3_256_of(gas_bytes);
    anyhow::ensure!(
        format!("{gas_sha3:x}")
            == "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc",
        "unexpected genesis gas digest"
    );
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
    println!("framework_digest={framework_digest}");
    let parent = encode_parent(0, snapshot)?;
    fs::create_dir(&args[1])?;
    fs::write(args[1].join("parent.bcs"), &parent)?;
    println!(
        "ZERO ESCROW DIAGNOSTIC (NOT AUDITED OR FUNDED): root={root:x} bundle={:x} parent={:x}",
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
