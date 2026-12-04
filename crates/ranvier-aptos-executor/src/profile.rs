//! Ranvier's unbacked test-genesis identity. Artifact provenance is the operator's
//! responsibility: an input bundle cannot authenticate its own genesis.
use crate::{StateSnapshot, APTOS_PIN};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    account_config::{CoinInfoResource, ObjectGroupResource, TypeInfoResource},
    on_chain_config::{Features, GasScheduleV2},
    state_store::state_key::{inner::StateKeyInner, StateKey},
    AptosCoinType, CoinType,
};
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{StructTag, TypeTag},
    move_resource::MoveStructType,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TEST_TAO_CHAIN_ID: u8 = 79;
/// Qualified module set, features and gas schedule for this test profile version.
pub const TEST_TAO_EXECUTION_SPEC_ID: &str =
    "0379c8c3142fb974a4eceb7310059b6150fc6b7035353e318868d198e2e057ec";
pub const TAO_TYPE: &str = "0x1::tao_coin::TaoCoin";
pub const TEST_TAO_DOMAIN: &str = "ranvier/test-taocoin/";
/// Reserved for a future, independently qualified zero-supply genesis. Until that
/// profile exists, never interpret this namespace as a legacy Aptos ledger.
pub const CANDIDATE_TAO_DOMAIN: &str = "ranvier/candidate-taocoin/";
const TEST_FEE_POLICY: &str = "ranvier/test-taocoin/fee/v1/net-burn-storage-refund";

#[derive(Debug, Serialize, Deserialize)]
pub struct TaoCoinType;
impl CoinType for TaoCoinType {
    fn type_tag() -> TypeTag {
        TAO_TYPE.parse().expect("fixed TaoCoin type")
    }
    fn coin_info_address() -> AccountAddress {
        AccountAddress::ONE
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TestTaoSpec {
    pub execution_spec_version: u32,
    pub framework_digest: String,
    pub fee_policy_id: String,
    pub execution_spec_id: String,
    pub gas_asset: &'static str,
    pub gas_decimals: u8,
    pub asset_status: &'static str,
}
impl TestTaoSpec {
    pub fn ledger_domain(&self) -> String {
        format!(
            "{TEST_TAO_DOMAIN}v{}/{}",
            self.execution_spec_version, self.execution_spec_id
        )
    }
}

pub(crate) fn has_tao_module(state: &StateSnapshot) -> bool {
    state.contains_key(&StateKey::module(
        &AccountAddress::ONE,
        ident_str!("tao_coin"),
    ))
}

/// Commit to the identities and actual bytecode of every module at the reserved Move addresses
/// (0x0 through 0xf); user package publication does not change the framework identity.
pub fn framework_digest(state: &StateSnapshot) -> Result<String> {
    let mut modules = BTreeMap::new();
    for (key, value) in state {
        if let StateKeyInner::AccessPath(path) = key.inner() {
            if path.address.is_special() {
                if let Some(id) = path.try_get_module_id() {
                    modules.insert(id, HashValue::sha3_256_of(value.bytes()));
                }
            }
        }
    }
    ensure!(!modules.is_empty(), "empty framework module set");
    Ok(hash(
        b"ranvier/framework-modules/v1",
        &bcs::to_bytes(&modules)?,
    ))
}

fn hash(tag: &[u8], bytes: &[u8]) -> String {
    let mut message = tag.to_vec();
    message.push(0);
    message.extend_from_slice(bytes);
    format!("{:x}", HashValue::sha3_256_of(&message))
}

/// Identify the test fork from native state, independently of any string supplied by a client.
pub fn test_tao_spec(state: &StateSnapshot) -> Result<TestTaoSpec> {
    let get = |key: &StateKey| {
        state
            .get(key)
            .map(|v| v.bytes().as_ref())
            .context("required Ranvier framework state absent")
    };
    ensure!(has_tao_module(state), "missing 0x1::tao_coin");
    ensure!(
        !state.contains_key(&StateKey::module(
            &AccountAddress::ONE,
            ident_str!("aptos_coin")
        )) && !state.contains_key(
            &StateKey::resource_typed::<CoinInfoResource<AptosCoinType>>(&AccountAddress::ONE)?
        ),
        "legacy AptosCoin in Ranvier state"
    );
    let cid: u8 = bcs::from_bytes(get(&StateKey::on_chain_config::<
        aptos_types::chain_id::ChainId,
    >()?)?)?;
    ensure!(cid == TEST_TAO_CHAIN_ID, "wrong test TaoCoin chain id");
    let coin: CoinInfoResource<TaoCoinType> = bcs::from_bytes(get(&StateKey::resource_typed::<
        CoinInfoResource<TaoCoinType>,
    >(&AccountAddress::ONE)?)?)?;
    ensure!(
        coin.decimals() == 9 && coin.symbol()? == "TAO",
        "wrong TaoCoin metadata"
    );
    let group: ObjectGroupResource = bcs::from_bytes(get(&StateKey::resource_group(
        &AccountAddress::TEN,
        &ObjectGroupResource::struct_tag(),
    ))?)?;
    let member = |tag: &str| -> Result<&[u8]> {
        group
            .group
            .get(&tag.parse::<StructTag>()?)
            .map(Vec::as_slice)
            .context("missing gas FA metadata member")
    };
    let pair = TypeInfoResource::try_from_bytes(member("0x1::coin::PairedCoinType")?)?;
    ensure!(
        pair.account_address == AccountAddress::ONE
            && pair.module_name == b"tao_coin"
            && pair.struct_name == b"TaoCoin",
        "0xa is not paired to TaoCoin"
    );
    let map: aptos_types::state_store::table::TableHandle =
        bcs::from_bytes(get(&StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::coin::CoinConversionMap".parse()?,
        )?)?)?;
    let linked: AccountAddress =
        bcs::from_bytes(get(&StateKey::table_item(&map, &bcs::to_bytes(&pair)?))?)?;
    ensure!(linked == AccountAddress::TEN, "TaoCoin does not map to 0xa");
    let (_, symbol, decimals, _, _): (String, String, u8, String, String) =
        bcs::from_bytes(member("0x1::fungible_asset::Metadata")?)?;
    ensure!(
        symbol == "TAO" && decimals == 9,
        "wrong gas FA denomination"
    );
    let framework_digest = framework_digest(state)?;
    let gas = get(&StateKey::on_chain_config::<GasScheduleV2>()?)?;
    let features = get(&StateKey::on_chain_config::<Features>()?)?;
    let fee_policy_id = hash(
        b"ranvier/fee-policy/v1",
        &bcs::to_bytes(&(TEST_FEE_POLICY, gas, features))?,
    );
    let execution_spec_version = 1u32;
    let execution_spec_id = hash(
        b"ranvier/execution-spec/v1",
        &bcs::to_bytes(&(
            execution_spec_version,
            APTOS_PIN,
            cid,
            TAO_TYPE,
            9u8,
            &framework_digest,
            &fee_policy_id,
        ))?,
    );
    ensure!(
        execution_spec_id == TEST_TAO_EXECUTION_SPEC_ID,
        "unsupported test TaoCoin execution spec: {execution_spec_id}"
    );
    Ok(TestTaoSpec {
        execution_spec_version,
        framework_digest,
        fee_policy_id,
        execution_spec_id,
        gas_asset: TAO_TYPE,
        gas_decimals: 9,
        asset_status: "test-only; not redeemable",
    })
}

pub fn validate_ledger_domain(domain: &str, spec: Option<&TestTaoSpec>) -> Result<()> {
    ensure!(
        !domain.starts_with(CANDIDATE_TAO_DOMAIN),
        "candidate TaoCoin genesis is not qualified"
    );
    match spec {
        Some(spec) => ensure!(
            domain == spec.ledger_domain(),
            "wrong test TaoCoin anchor domain"
        ),
        None => ensure!(
            !domain.starts_with(TEST_TAO_DOMAIN),
            "legacy genesis cannot use a test TaoCoin domain"
        ),
    }
    Ok(())
}

/// Legacy archives store the upstream VM pin. Ranvier archives store the committed
/// execution-spec ID instead, so a pre-existing archive cannot be relabeled on open.
pub fn ledger_build_id(domain: &str) -> Result<&str> {
    ensure!(
        !domain.starts_with(CANDIDATE_TAO_DOMAIN),
        "candidate TaoCoin genesis is not qualified"
    );
    if !domain.starts_with(TEST_TAO_DOMAIN) {
        return Ok(APTOS_PIN);
    }
    let id = domain
        .strip_prefix("ranvier/test-taocoin/v1/")
        .context("unsupported test TaoCoin domain")?;
    ensure!(
        id.len() == 64
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "noncanonical execution spec ID"
    );
    Ok(id)
}

pub(crate) fn classify(state: &StateSnapshot) -> Result<Option<TestTaoSpec>> {
    if has_tao_module(state) {
        Ok(Some(test_tao_spec(state)?))
    } else {
        Ok(None)
    }
}

pub(crate) fn check_unchanged(before: &Option<TestTaoSpec>, state: &StateSnapshot) -> Result<()> {
    ensure!(
        *before == classify(state)?,
        "native execution profile changed within batch"
    );
    Ok(())
}

pub use crate::wire::encode_test_tao_batch;

#[cfg(test)]
#[path = "../examples/support/tao_genesis.rs"]
mod test_genesis;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the pinned compiled test framework bundle"]
    fn changed_reserved_module_is_rejected_at_post_state() -> Result<()> {
        let path = std::env::var("RANVIER_TEST_TAO_BUNDLE")?;
        let state = test_genesis::build(std::path::Path::new(&path))?.to_btree_map();
        let before = classify(&state)?;
        ensure!(before.is_some(), "expected the pinned test profile");
        check_unchanged(&before, &state)?;
        let mut changed = state;
        let key = StateKey::module(&AccountAddress::ONE, ident_str!("coin"));
        ensure!(changed.remove(&key).is_some(), "missing original module");
        ensure!(
            check_unchanged(&before, &changed).is_err(),
            "changed module accepted"
        );
        Ok(())
    }
}
