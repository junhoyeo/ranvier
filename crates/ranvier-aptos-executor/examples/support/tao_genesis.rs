//! Ranvier test genesis only. Never import these public fixture keys in a node.
use anyhow::{ensure, Context, Result};
use aptos_crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey};
use aptos_framework::ReleaseBundle;
use aptos_transaction_simulation::{Account, InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{
        AccountResource, CoinInfoResource, CoinStoreResource, ConcurrentFungibleBalanceResource,
        FungibleStoreResource, ObjectGroupResource, TypeInfoResource,
    },
    chain_id::ChainId,
    on_chain_config::{OnChainConsensusConfig, OnChainExecutionConfig},
    AptosCoinType, CoinType,
};
use aptos_vm_genesis::{
    default_gas_schedule, encode_genesis_change_set, GenesisConfiguration, TestValidator,
};
use move_core_types::{
    account_address::AccountAddress, language_storage::TypeTag, move_resource::MoveStructType,
};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

pub const CHAIN_ID: u8 = 79;
pub fn bundle_sha3() -> Result<String> {
    let pins: std::collections::BTreeMap<String, String> = serde_json::from_str(include_str!(
        "../../../../move-profiles/taocoin-local-test/checksums.json"
    ))?;
    pins.get("ranvier-test.mrb")
        .cloned()
        .context("missing release bundle pin")
}
pub const SPONSOR_ALLOCATION: u64 = 1_000_000_000;
const METADATA: AccountAddress = AccountAddress::TEN;

#[derive(Serialize, Deserialize)]
pub struct TaoCoinType;
impl CoinType for TaoCoinType {
    fn type_tag() -> TypeTag {
        "0x1::tao_coin::TaoCoin"
            .parse()
            .expect("constant Move type")
    }
    fn coin_info_address() -> AccountAddress {
        AccountAddress::ONE
    }
}

/// Owner (publisher), sponsor, agent and provider. The last two are not genesis accounts.
pub fn actors() -> (Account, Account, Account, Account) {
    let account = |n: u8, address: Option<AccountAddress>| {
        let private = Ed25519PrivateKey::try_from(&[n; 32][..]).expect("fixture scalar");
        let public = private.public_key();
        match address {
            Some(address) => Account::new_validator(address, private, public),
            None => Account::with_keypair(private, public),
        }
    };
    (
        account(
            156,
            Some(AccountAddress::from_hex_literal("0xa11ce").unwrap()),
        ),
        account(157, None),
        account(158, None),
        account(159, None),
    )
}

/// Read native gas holdings, including pre-migration coin and paired FA balances.
pub fn balance(state: &InMemoryStateStore, owner: AccountAddress) -> Result<u64> {
    let legacy = state
        .get_resource::<CoinStoreResource<TaoCoinType>>(owner)?
        .map_or(0, |s| s.coin());
    let address = create_derived_object_address(owner, METADATA);
    let Some(group) = state.get_resource_group::<ObjectGroupResource>(address)? else {
        return Ok(legacy);
    };
    let Some(store) = group.get(&FungibleStoreResource::struct_tag()) else {
        return Ok(legacy);
    };
    let store: FungibleStoreResource = bcs::from_bytes(store)?;
    ensure!(
        store.metadata == METADATA,
        "wrong gas metadata in primary store"
    );
    let fungible = if store.balance == 0 {
        group
            .get(&ConcurrentFungibleBalanceResource::struct_tag())
            .map(|bytes| bcs::from_bytes::<ConcurrentFungibleBalanceResource>(bytes))
            .transpose()?
            .map_or(0, |b| b.balance())
    } else {
        store.balance
    };
    legacy
        .checked_add(fungible)
        .context("native balance overflow")
}

pub fn build(bundle_path: &Path) -> Result<InMemoryStateStore> {
    build_with_features(bundle_path, None)
}

/// Construct a distinct test-only genesis with explicitly selected features.
pub fn build_with_features(
    bundle_path: &Path,
    features: Option<aptos_types::on_chain_config::Features>,
) -> Result<InMemoryStateStore> {
    let bytes = fs::read(bundle_path)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == bundle_sha3()?,
        "unexpected Ranvier test framework bundle"
    );
    let framework: ReleaseBundle = bcs::from_bytes(&bytes)?;
    let validators = TestValidator::new_test_set(Some(1), Some(100_000_000))
        .into_iter()
        .map(|v| v.data)
        .collect::<Vec<_>>();
    let (publisher, sponsor, _, _) = actors();
    // No fixture participant holds this key. The Move test initializer does not
    // install a faucet or mint cap on the upstream core-resources account.
    let changes = encode_genesis_change_set(
        &aptos_vm_genesis::GENESIS_KEYPAIR.1,
        &validators,
        &framework,
        ChainId::new(CHAIN_ID),
        &GenesisConfiguration {
            allow_new_validators: false,
            epoch_duration_secs: 3600,
            is_test: true,
            min_stake: 0,
            min_voting_threshold: 0,
            max_stake: SPONSOR_ALLOCATION,
            recurring_lockup_duration_secs: 7200,
            required_proposer_stake: 0,
            rewards_apy_percentage: 10,
            voting_duration_secs: 3600,
            voting_power_increase_limit: 50,
            employee_vesting_start: 1663456089,
            employee_vesting_period_duration: 300,
            initial_features_override: features,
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
    ensure!(state.get_chain_id()?.id() == CHAIN_ID, "wrong chain ID");
    let info = state
        .get_resource::<CoinInfoResource<TaoCoinType>>(AccountAddress::ONE)?
        .context("missing TaoCoin info")?;
    ensure!(
        info.decimals() == 9 && info.symbol()? == "TAO",
        "unexpected native coin metadata"
    );
    ensure!(
        state
            .get_resource::<CoinInfoResource<AptosCoinType>>(AccountAddress::ONE)?
            .is_none()
            && state.get_module(&"0x1::aptos_coin".parse()?)?.is_none(),
        "legacy gas type present"
    );
    let group = state
        .get_resource_group::<ObjectGroupResource>(METADATA)?
        .context("missing gas metadata group")?;
    let paired = group
        .get(&"0x1::coin::PairedCoinType".parse()?)
        .context("missing paired gas type")?;
    let ty: TypeInfoResource = bcs::from_bytes(paired)?;
    ensure!(
        ty.account_address == AccountAddress::ONE
            && ty.module_name == b"tao_coin"
            && ty.struct_name == b"TaoCoin",
        "gas metadata is not paired with TaoCoin"
    );
    for (account, amount) in [(publisher, 0), (sponsor, SPONSOR_ALLOCATION)] {
        if let Some(resource) = state.get_resource::<AccountResource>(*account.address())? {
            ensure!(
                resource.authentication_key() == account.auth_key()
                    && resource.sequence_number() == 0,
                "incorrect explicit fixture authentication"
            );
        } else {
            // Default accounts authenticate with their address and start at sequence zero.
            ensure!(
                state.get_features()?.is_default_account_resource_enabled()
                    && account.auth_key() == account.address().to_vec(),
                "incorrect implicit fixture authentication"
            );
        }
        ensure!(
            balance(&state, *account.address())? == amount,
            "incorrect fixture allocation"
        );
    }
    // No faucet/delegation store may survive on *any* account, including 0x1
    // (genesis mint authority), core resources and test validator accounts.
    for (key, _) in changes.write_set().write_op_iter() {
        use aptos_types::state_store::state_key::inner::StateKeyInner;
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if let Some(tag) = path.get_struct_tag() {
                ensure!(
                    tag.address != AccountAddress::ONE
                        || tag.module.as_str() != "tao_coin"
                        || !matches!(tag.name.as_str(), "MintCapStore" | "Delegations"),
                    "retained TaoCoin faucet authority at {}",
                    path.address
                );
            }
        }
    }
    Ok(state)
}
