//! SOURCE-ONLY EXPERIMENT: NOT BUILT, TESTED, PROOF-ELIGIBLE OR L1 AUTHORITY.
//! Actual signed VM projection over an authenticated parent witness. The
//! caller must requalify all profile pins and capture all projection reads.
use super::chain83_alpha::{Fee, PaymentState, Supply, TrustedPins};
use super::*;
use crate::authenticated_state::{CumulativeOverlay, WitnessState};
use anyhow::{bail, Context as _};
use aptos_types::{
    account_address::create_derived_object_address,
    account_config::{AccountResource, ObjectGroupResource},
    event::EventHandle,
    state_store::table::TableHandle,
    transaction::{
        authenticator::{AccountAuthenticator, TransactionAuthenticator},
        ReplayProtector, TransactionPayload,
    },
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag},
    move_resource::MoveStructType,
};
use std::collections::BTreeMap;
use std::sync::LazyLock;
pub struct SparseObservation {
    pub parent_root: HashValue,
    pub final_root: HashValue,
    pub final_version: u64,
    pub signed_bcs: Vec<u8>,
    pub outputs_bcs: Vec<u8>,
    pub fees: Vec<Fee>,
    pub payment_states: Vec<PaymentState>,
    /// Exact, ordered Alpha effect rows derived from VM outputs and state.
    pub alpha_effects: Vec<ranvier_core::alpha_effects::PaymentEffect>,
    /// Capability expiry authenticated from the pre-state for each payment.
    pub capability_expirations: Vec<u64>,
    pub tao_supply: Vec<Supply>,
    /// Tracked Alpha total, if its pinned Move supply view returns one.
    pub alpha_total_supply: Vec<Option<u128>>,
    pub payer_balances: Vec<u64>,
    pub holding_balances: Vec<u64>,
}

fn check_replay_sequence(parent: Option<u64>, index: usize, replay: ReplayProtector) -> Result<()> {
    let expected = parent
        .unwrap_or(0)
        .checked_add(u64::try_from(index)?)
        .context("sender sequence overflow")?;
    ensure!(
        matches!(replay, ReplayProtector::SequenceNumber(n) if n == expected),
        "unsupported replay protector or wrong sender sequence"
    );
    Ok(())
}

#[cfg(test)]
mod replay_sequence_tests {
    use super::*;
    #[test]
    fn absent_and_present_senders_require_their_expected_sequence() {
        assert!(check_replay_sequence(None, 0, ReplayProtector::SequenceNumber(0)).is_ok());
        assert!(check_replay_sequence(None, 0, ReplayProtector::SequenceNumber(1)).is_err());
        assert!(check_replay_sequence(Some(7), 0, ReplayProtector::SequenceNumber(7)).is_ok());
        assert!(check_replay_sequence(Some(7), 0, ReplayProtector::SequenceNumber(8)).is_err());
        assert!(check_replay_sequence(None, 1, ReplayProtector::SequenceNumber(1)).is_ok());
    }
}

#[derive(serde::Deserialize)]
struct Vault {
    owner: AccountAddress,
    custody: u64,
    capabilities: AccountAddress,
    next_id: u64,
    receipts: u64,
}
#[derive(serde::Deserialize)]
struct Capability {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    total: u64,
    spent: u64,
    expiry: u64,
    min: u64,
    max: u64,
    recipients: Vec<AccountAddress>,
    revoked: bool,
    nonces: AccountAddress,
}
#[derive(serde::Deserialize)]
struct PaymentEvent {
    id: u64,
    owner: AccountAddress,
    agent: AccountAddress,
    nonce: u64,
    recipient: AccountAddress,
    amount: u64,
    spent: u64,
    remaining: u64,
    statement: Vec<u8>,
    _time: u64,
}
fn typed_grant(
    state: &impl TStateView<Key = StateKey>,
    pins: &TrustedPins,
    observed: &PaymentState,
) -> Result<Capability> {
    use aptos_types::state_store::table::TableHandle;
    let tag = format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        pins.owner.to_hex_literal(),
        pins.owner.to_hex_literal()
    )
    .parse()?;
    let vault_bytes = state
        .get_state_value(&StateKey::resource(&pins.owner, &tag)?)?
        .context("required vault absent")?;
    let vault: Vault = bcs::from_bytes(vault_bytes.bytes())?;
    let cap_bytes = state
        .get_state_value(&StateKey::table_item(
            &TableHandle(vault.capabilities),
            pins.agent.as_ref(),
        ))?
        .context("required grant absent")?;
    let cap: Capability = bcs::from_bytes(cap_bytes.bytes())?;
    ensure!(
        vault.owner == pins.owner
            && vault.custody == observed.vault
            && vault.receipts == observed.receipts
            && vault.next_id > cap.id
            && cap.owner == pins.owner
            && cap.agent == pins.agent
            && cap.total.checked_sub(cap.spent) == Some(observed.grant_remaining)
            && cap.recipients.contains(&pins.provider)
            && !cap.revoked
            && cap.min == 0
            && cap.max >= 2,
        "typed grant mismatch"
    );
    Ok(cap)
}
// ---------------------------------------------------------------------------
// Direct authenticated storage reads.
//
// These helpers replace the previous fifteen `AptosVM::execute_view_function`
// calls. Each reader mirrors the exact Move semantics of the replaced view
// (`coin::balance`, `coin::supply`, `coin::coin_supply`, `coin::paired_metadata`,
// `fungible_asset::supply`, `primary_fungible_store::balance`,
// `payment_vault` views and `fixture_alpha::payment_state`), including the
// authenticated-absence results, the APT metadata short-circuits and the
// abort-on-underflow arithmetic. They read the same authenticated state keys
// the VM read, but skip module loading, bytecode verification, gas schedule
// deserialization and Move interpretation for every call.
// ---------------------------------------------------------------------------

/// @aptos_fungible_asset: fungible_asset module dispatch hooks short-circuit
/// on this metadata address. The paired TaoCoin metadata lives exactly there.
const APTOS_FUNGIBLE_ASSET: AccountAddress = AccountAddress::TEN;

/// SHA-256 digests of the two framework modules whose witness rows were
/// consumed only by the replaced view functions.
const MEM_MODULE_SHA3: &str = "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea";
const TAO_COIN_MODULE_SHA3: &str =
    "b6d166f2b40dd8aec1ff22b2cebd42675860c1f25c212577bb32e856fb5af2f8";

fn tag(source: &str) -> Result<StructTag> {
    source.parse()
}

fn struct_tags() -> &'static [(&'static str, LazyLock<StructTag>); 9] {
    static TAGS: [(&str, LazyLock<StructTag>); 9] = [
        (
            "CoinConversionMap",
            LazyLock::new(|| "0x1::coin::CoinConversionMap".parse().unwrap()),
        ),
        (
            "CoinInfo",
            LazyLock::new(|| "0x1::coin::CoinInfo".parse().unwrap()),
        ),
        (
            "CoinStore",
            LazyLock::new(|| "0x1::coin::CoinStore".parse().unwrap()),
        ),
        (
            "FungibleStore",
            LazyLock::new(|| "0x1::fungible_asset::FungibleStore".parse().unwrap()),
        ),
        (
            "DispatchFunctionStore",
            LazyLock::new(|| {
                "0x1::fungible_asset::DispatchFunctionStore"
                    .parse()
                    .unwrap()
            }),
        ),
        (
            "DeriveSupply",
            LazyLock::new(|| "0x1::fungible_asset::DeriveSupply".parse().unwrap()),
        ),
        (
            "Supply",
            LazyLock::new(|| "0x1::fungible_asset::Supply".parse().unwrap()),
        ),
        (
            "ConcurrentSupply",
            LazyLock::new(|| "0x1::fungible_asset::ConcurrentSupply".parse().unwrap()),
        ),
        (
            "ConcurrentFungibleBalance",
            LazyLock::new(|| {
                "0x1::fungible_asset::ConcurrentFungibleBalance"
                    .parse()
                    .unwrap()
            }),
        ),
    ];
    &TAGS
}

fn member_tag(name: &str) -> &'static StructTag {
    &struct_tags()
        .iter()
        .find(|(label, _)| *label == name)
        .expect("fixed member tag")
        .1
}

fn coin_info_tag(
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<StructTag> {
    tag(&format!(
        "0x1::coin::CoinInfo<{}::{}::{}>",
        coin_address.to_hex_literal(),
        coin_module,
        coin_name
    ))
}

fn coin_store_tag(
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<StructTag> {
    tag(&format!(
        "0x1::coin::CoinStore<{}::{}::{}>",
        coin_address.to_hex_literal(),
        coin_module,
        coin_name
    ))
}

/// BCS of `std::type_info::TypeInfo`, the conversion-map table key.
fn type_info_key(address: &AccountAddress, module: &str, name: &str) -> Result<Vec<u8>> {
    Ok(bcs::to_bytes(&(
        address,
        module.as_bytes().to_vec(),
        name.as_bytes().to_vec(),
    ))?)
}

/// One typed resource; an authenticated absence is `None`, exactly like the
/// Move `exists` check the replaced views performed.
fn typed_resource<T: serde::de::DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    address: &AccountAddress,
    key_tag: &StructTag,
) -> Result<Option<T>> {
    let key = StateKey::resource(address, key_tag)?;
    Ok(state
        .get_state_value(&key)?
        .map(|value| bcs::from_bytes(value.bytes()))
        .transpose()?)
}

/// One member of the object resource group at `address`. A missing group and a
/// missing member are both `None`, matching Move `exists<T>` over group
/// members.
fn group_member<T: serde::de::DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    address: &AccountAddress,
    member: &StructTag,
) -> Result<Option<T>> {
    let key = StateKey::resource_group(address, &ObjectGroupResource::struct_tag());
    let group: Option<BTreeMap<StructTag, Vec<u8>>> = state
        .get_state_value(&key)?
        .map(|value| bcs::from_bytes(value.bytes()))
        .transpose()?;
    Ok(match group {
        None => None,
        Some(members) => match members.get(member) {
            None => None,
            Some(bytes) => Some(bcs::from_bytes(bytes)?),
        },
    })
}

/// One table item; an authenticated absence is `None`.
fn table_item<T: serde::de::DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    handle: &TableHandle,
    key: &[u8],
) -> Result<Option<T>> {
    Ok(state
        .get_state_value(&StateKey::table_item(handle, key))?
        .map(|value| bcs::from_bytes(value.bytes()))
        .transpose()?)
}

/// `0x1::coin::CoinConversionMap` (a single table handle).
#[derive(serde::Deserialize)]
struct CoinConversionMapView {
    coin_to_fungible_asset_map: AccountAddress,
}

/// `0x1::coin::CoinInfo<CoinType>`.
#[derive(serde::Deserialize)]
struct CoinInfoView {
    _name: Vec<u8>,
    _symbol: Vec<u8>,
    _decimals: u8,
    supply: Option<OptionalAggregatorView>,
}

/// `0x1::optional_aggregator::OptionalAggregator`.
#[derive(serde::Deserialize)]
struct OptionalAggregatorView {
    aggregator: Option<AggregatorV1View>,
    integer: Option<IntegerView>,
}

/// `0x1::aggregator::Aggregator` (value in the factory table).
#[derive(serde::Deserialize)]
struct AggregatorV1View {
    handle: AccountAddress,
    key: AccountAddress,
    _limit: u128,
}

/// `0x1::optional_aggregator::Integer`.
#[derive(serde::Deserialize)]
struct IntegerView {
    value: u128,
    _limit: u128,
}

/// `0x1::coin::CoinStore<CoinType>`.
#[derive(serde::Deserialize)]
struct CoinStoreView {
    coin: u64,
    _frozen: bool,
    _deposit_events: EventHandle,
    _withdraw_events: EventHandle,
}

/// `0x1::fungible_asset::FungibleStore` (object-group member).
#[derive(serde::Deserialize)]
struct FungibleStoreView {
    metadata: AccountAddress,
    balance: u64,
    _frozen: bool,
}

/// `0x1::fungible_asset::Supply` (object-group member).
#[derive(serde::Deserialize)]
struct SupplyView {
    current: u128,
    _maximum: Option<u128>,
}

/// `0x1::fungible_asset::ConcurrentSupply` (object-group member). The v2
/// aggregator stores its value inline; no extra state read is needed.
#[derive(serde::Deserialize)]
struct ConcurrentSupplyView {
    current: AggregatorV2View,
}

#[derive(serde::Deserialize)]
struct AggregatorV2View {
    value: u128,
    _max_value: u128,
}

/// `0x1::fungible_asset::ConcurrentFungibleBalance` (object-group member).
#[derive(serde::Deserialize)]
struct ConcurrentFungibleBalanceView {
    balance: AggregatorV2U64View,
}

#[derive(serde::Deserialize)]
struct AggregatorV2U64View {
    value: u64,
    _max_value: u64,
}

/// `0x1::function_info::FunctionInfo`.
#[derive(serde::Deserialize)]
struct FunctionInfoView {
    _module_address: AccountAddress,
    _module_name: Vec<u8>,
    _function_name: Vec<u8>,
}

/// `0x1::fungible_asset::DispatchFunctionStore` (object-group member).
#[derive(serde::Deserialize)]
struct DispatchFunctionStoreView {
    _withdraw_function: Option<FunctionInfoView>,
    _deposit_function: Option<FunctionInfoView>,
    derived_balance_function: Option<FunctionInfoView>,
}

/// `0x1::fungible_asset::DeriveSupply` (object-group member).
#[derive(serde::Deserialize)]
struct DeriveSupplyView {
    _dispatch_function: Option<FunctionInfoView>,
}

/// `optional_aggregator::read`: the v1 aggregator value lives in its factory
/// table slot; the integer variant is inline.
fn optional_aggregator_value(
    state: &impl TStateView<Key = StateKey>,
    aggregator: &OptionalAggregatorView,
) -> Result<u128> {
    if let Some(v1) = &aggregator.aggregator {
        table_item::<u128>(state, &TableHandle(v1.handle), v1.key.as_ref())?
            .context("aggregator value absent")
    } else {
        Ok(aggregator
            .integer
            .as_ref()
            .context("empty optional aggregator")?
            .value)
    }
}

/// `coin::coin_supply<CoinType>`: `borrow_global<CoinInfo>` aborts when the
/// resource is absent; an untracked supply is `None`.
fn coin_supply(
    state: &impl TStateView<Key = StateKey>,
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<Option<u128>> {
    let info: CoinInfoView = typed_resource(
        state,
        coin_address,
        &coin_info_tag(coin_address, coin_module, coin_name)?,
    )?
    .context("CoinInfo absent")?;
    match info.supply {
        None => Ok(None),
        Some(aggregator) => Ok(Some(optional_aggregator_value(state, &aggregator)?)),
    }
}

/// `coin::paired_metadata<CoinType>`: the conversion map table lookup.
pub(crate) fn paired_metadata(
    state: &impl TStateView<Key = StateKey>,
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<Option<AccountAddress>> {
    let map: Option<CoinConversionMapView> =
        typed_resource(state, &AccountAddress::ONE, member_tag("CoinConversionMap"))?;
    let Some(map) = map else {
        return Ok(None);
    };
    let key = type_info_key(coin_address, coin_module, coin_name)?;
    table_item::<AccountAddress>(state, &TableHandle(map.coin_to_fungible_asset_map), &key)
        .context("conversion map read")
}

/// `fungible_asset::supply<Metadata>`: dispatchable supplies are rejected,
/// then `ConcurrentSupply` (inline v2 aggregator) or `Supply` or `None`.
/// `has_supply_dispatch_function` short-circuits on the APT metadata.
fn fungible_asset_supply(
    state: &impl TStateView<Key = StateKey>,
    metadata: AccountAddress,
) -> Result<Option<u128>> {
    if metadata != APTOS_FUNGIBLE_ASSET {
        let derive_supply: Option<DeriveSupplyView> =
            group_member(state, &metadata, member_tag("DeriveSupply"))?;
        ensure!(derive_supply.is_none(), "dispatchable supply unsupported");
    }
    if let Some(concurrent) =
        group_member::<ConcurrentSupplyView>(state, &metadata, member_tag("ConcurrentSupply"))?
    {
        return Ok(Some(concurrent.current.value));
    }
    if let Some(supply) = group_member::<SupplyView>(state, &metadata, member_tag("Supply"))? {
        return Ok(Some(supply.current));
    }
    Ok(None)
}

/// `coin::supply<CoinType>`: tracked coin supply plus the paired fungible
/// supply. The paired read happens whenever the pairing exists, and the sum
/// aborts on overflow, exactly like the Move implementation.
fn coin_total_supply(
    state: &impl TStateView<Key = StateKey>,
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<Option<u128>> {
    let coin = coin_supply(state, coin_address, coin_module, coin_name)?;
    let metadata = paired_metadata(state, coin_address, coin_module, coin_name)?;
    if let Some(metadata) = metadata {
        let fungible = fungible_asset_supply(state, metadata)?;
        if let Some(tracked) = coin {
            let fungible = fungible.context("untracked paired supply")?;
            return Ok(Some(
                tracked.checked_add(fungible).context("supply overflow")?,
            ));
        }
    }
    Ok(coin)
}

/// `fungible_asset::balance(store)` after the store's existence check: the
/// inline store balance, falling back to the concurrent balance only when the
/// inline balance is zero. Dispatch hooks must be absent.
fn store_balance(
    state: &impl TStateView<Key = StateKey>,
    store: &FungibleStoreView,
    store_address: &AccountAddress,
) -> Result<u64> {
    // has_balance_dispatch_function short-circuits on the APT metadata.
    if store.metadata != APTOS_FUNGIBLE_ASSET {
        let dispatch: Option<DispatchFunctionStoreView> =
            group_member(state, &store.metadata, member_tag("DispatchFunctionStore"))?;
        ensure!(
            dispatch.is_none_or(|d| d.derived_balance_function.is_none()),
            "dispatchable balance unsupported"
        );
    }
    if store.balance != 0 {
        return Ok(store.balance);
    }
    Ok(group_member::<ConcurrentFungibleBalanceView>(
        state,
        store_address,
        member_tag("ConcurrentFungibleBalance"),
    )?
    .map_or(0, |concurrent| concurrent.balance.value))
}

/// `primary_fungible_store::balance<Metadata>(account, metadata)`.
fn primary_store_balance(
    state: &impl TStateView<Key = StateKey>,
    account: &AccountAddress,
    metadata: AccountAddress,
) -> Result<u64> {
    let store_address = create_derived_object_address(*account, metadata);
    let store: Option<FungibleStoreView> =
        group_member(state, &store_address, member_tag("FungibleStore"))?;
    let Some(store) = store else {
        return Ok(0);
    };
    // derived_balance_dispatch_function checks the metadata's dispatch hook
    // without the APT short-circuit, so the metadata group is always read
    // once the store exists.
    let dispatch: Option<DispatchFunctionStoreView> =
        group_member(state, &store.metadata, member_tag("DispatchFunctionStore"))?;
    ensure!(
        dispatch.is_none_or(|d| d.derived_balance_function.is_none()),
        "dispatchable balance unsupported"
    );
    store_balance(state, &store, &store_address)
}

/// `coin::balance<CoinType>(account)`: legacy CoinStore plus the paired
/// primary fungible store balance.
fn coin_balance(
    state: &impl TStateView<Key = StateKey>,
    account: &AccountAddress,
    coin_address: &AccountAddress,
    coin_module: &str,
    coin_name: &str,
) -> Result<u64> {
    let metadata = paired_metadata(state, coin_address, coin_module, coin_name)?;
    let legacy: Option<CoinStoreView> = typed_resource(
        state,
        account,
        &coin_store_tag(coin_address, coin_module, coin_name)?,
    )?;
    let legacy = legacy.map_or(0, |store| store.coin);
    let fungible = match metadata {
        None => 0,
        Some(metadata) => primary_store_balance(state, account, metadata)?,
    };
    legacy.checked_add(fungible).context("balance overflow")
}

/// `fixture_alpha::payment_state(owner, agent, provider)` as direct reads of
/// the vault, the capability, its nonce table and the provider Alpha balance.
pub(crate) fn payment_state(
    state: &impl TStateView<Key = StateKey>,
    pins: &TrustedPins,
) -> Result<PaymentState> {
    let vault_tag = tag(&format!(
        "{}::payment_vault::Vault<{}::fixture_alpha::Alpha>",
        pins.owner.to_hex_literal(),
        pins.owner.to_hex_literal()
    ))?;
    let vault: Option<Vault> = typed_resource(state, &pins.owner, &vault_tag)?;
    // payment_vault::vault_balance / receipts_issued / capability_budget_remaining
    // / is_nonce_used all guard on the vault and capability existence and
    // default to zero/false on authenticated absence.
    let mut vault_balance = 0;
    let mut receipts = 0;
    let mut grant_remaining = 0;
    let mut nonce0_used = false;
    let mut nonce1_used = false;
    if let Some(vault) = &vault {
        vault_balance = vault.custody;
        receipts = vault.receipts;
        if let Some(capability) =
            table_item::<Capability>(state, &TableHandle(vault.capabilities), pins.agent.as_ref())?
        {
            grant_remaining = capability
                .total
                .checked_sub(capability.spent)
                .context("grant budget underflow")?;
            let used = |nonce: u64| -> Result<bool> {
                // borrow_with_default(used_nonces, nonce, 0) == capability_id
                let stored = table_item::<u64>(
                    state,
                    &TableHandle(capability.nonces),
                    &bcs::to_bytes(&nonce)?,
                )?;
                Ok(stored.map_or(0, |value| value) == capability.id)
            };
            nonce0_used = used(0)?;
            nonce1_used = used(1)?;
        }
    }
    let provider_balance =
        coin_balance(state, &pins.provider, &pins.owner, "fixture_alpha", "Alpha")?;
    Ok(PaymentState {
        vault: vault_balance,
        grant_remaining,
        receipts,
        nonce0_used,
        nonce1_used,
        provider_balance,
    })
}

/// The three TAO supply observations previously provided by
/// `coin::supply<TaoCoin>`, `coin::coin_supply<TaoCoin>` and
/// `fungible_asset::supply<Metadata>(0xa)`.
pub(crate) fn supply(state: &impl TStateView<Key = StateKey>) -> Result<Supply> {
    let total = coin_total_supply(state, &AccountAddress::ONE, "tao_coin", "TaoCoin")?;
    let coin = coin_supply(state, &AccountAddress::ONE, "tao_coin", "TaoCoin")?;
    let fungible = fungible_asset_supply(state, APTOS_FUNGIBLE_ASSET)?;
    if let (Some(t), Some(c), Some(f)) = (total, coin, fungible) {
        ensure!(c.checked_add(f) == Some(t), "supply mismatch");
    }
    Ok(Supply {
        total,
        coin,
        fungible,
    })
}

/// `coin::supply<Alpha>` for the tracked Alpha total.
pub(crate) fn alpha_supply(
    state: &impl TStateView<Key = StateKey>,
    owner: AccountAddress,
) -> Result<Option<u128>> {
    coin_total_supply(state, &owner, "fixture_alpha", "Alpha")
}

/// `coin::balance<TaoCoin>(address)`.
pub(crate) fn balance(
    state: &impl TStateView<Key = StateKey>,
    address: AccountAddress,
) -> Result<u64> {
    coin_balance(state, &address, &AccountAddress::ONE, "tao_coin", "TaoCoin")
}

/// `coin::paired_metadata<Alpha>`: the Alpha metadata object address.
pub(crate) fn alpha_metadata(
    state: &impl TStateView<Key = StateKey>,
    owner: AccountAddress,
) -> Result<Option<AccountAddress>> {
    paired_metadata(state, &owner, "fixture_alpha", "Alpha")
}

pub fn execute(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
) -> Result<SparseObservation> {
    execute_inner(witness, signed_bcs, pins, None)
}

/// Fixed-profile diagnostic: the caller explicitly assumes authenticated
/// parent modules were already verified under `verifier_config`.
#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
pub(crate) fn execute_assuming_verified_parent(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    verifier_config: move_vm_runtime::VerifierIdentity,
) -> Result<SparseObservation> {
    execute_inner(witness, signed_bcs, pins, Some(verifier_config))
}

#[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
type DiagnosticIdentity = move_vm_runtime::VerifierIdentity;
#[cfg(not(any(test, all(target_os = "zkvm", target_arch = "riscv64"))))]
type DiagnosticIdentity = ();

fn execute_inner(
    witness: &WitnessState,
    signed_bcs: &[u8],
    pins: &TrustedPins,
    assumption: Option<DiagnosticIdentity>,
) -> Result<SparseObservation> {
    ensure!(
        witness.version() == pins.parent_version && witness.root() == pins.parent_root,
        "wrong authenticated parent"
    );
    let chain = ChainId::fetch_config(witness).context("missing chain")?;
    ensure!(chain.id() == 184, "wrong chain184");
    let mut module_ids = Vec::new();
    for (name, expected) in [
        ("fixture_alpha", pins.fixture_module_sha3),
        ("payment_vault", pins.vault_module_sha3),
    ] {
        let id = ModuleId::new(pins.owner, Identifier::new(name)?);
        let value = witness
            .get_state_value(&StateKey::module_id(&id))?
            .context("fixture module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "fixture module mismatch"
        );
        module_ids.push(id);
    }
    // The sparse witness also carries the two framework modules only the
    // replaced view functions loaded (mem and tao_coin, the module that
    // defines the TaoCoin gas type). Their bytes are authenticated by the
    // pinned root; the digest checks keep those rows load-bearing instead of
    // silently dead, and pin the coin type's defining module in the profile.
    for (name, digest) in [("mem", MEM_MODULE_SHA3), ("tao_coin", TAO_COIN_MODULE_SHA3)] {
        let id = ModuleId::new(AccountAddress::ONE, Identifier::new(name)?);
        let value = witness
            .get_state_value(&StateKey::module_id(&id))?
            .context("framework module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == HashValue::from_hex(digest)?,
            "framework module mismatch"
        );
    }
    let txns: Vec<SignedTransaction> =
        bcs::from_bytes(signed_bcs).context("invalid signed batch")?;
    ensure!(
        bcs::to_bytes(&txns)? == signed_bcs && txns.len() == 2,
        "expected two canonical signed transactions"
    );
    let account_key = StateKey::resource_typed::<AccountResource>(&pins.agent)?;
    // The pinned profile permits deferred creation of a sender account. The
    // authenticated absence is distinct from a missing witness opening.
    let parent_sequence = witness
        .get_state_value(&account_key)?
        .map(|value| {
            bcs::from_bytes::<AccountResource>(value.bytes())
                .map(|account| account.sequence_number())
        })
        .transpose()?;
    let mut checked_txns = Vec::with_capacity(txns.len());
    for (index, tx) in txns.iter().enumerate() {
        check_replay_sequence(parent_sequence, index, tx.replay_protector())?;
        ensure!(
            tx.chain_id() == chain && tx.sender() == pins.agent,
            "sender or chain mismatch"
        );
        match tx.authenticator_ref() {
            TransactionAuthenticator::FeePayer {
                sender: AccountAuthenticator::Ed25519 { .. },
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_signer: AccountAuthenticator::Ed25519 { .. },
                fee_payer_address,
                ..
            } if secondary_signer_addresses.is_empty()
                && secondary_signers.is_empty()
                && *fee_payer_address == pins.payer => {}
            _ => bail!("unsupported authenticator"),
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            bail!("unsupported payload")
        };
        ensure!(
            entry.module() == &module_ids[0]
                && entry.function().as_str() == "pay"
                && entry.ty_args().is_empty()
                && entry.args().len() == 4,
            "unsupported entry"
        );
        let owner: AccountAddress = bcs::from_bytes(&entry.args()[0])?;
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let provider: AccountAddress = bcs::from_bytes(&entry.args()[2])?;
        let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
        ensure!(
            owner == pins.owner && provider == pins.provider && nonce == index as u64 && amount > 0,
            "unsupported payment arguments"
        );
        if index > 0 {
            ensure!(
                txns[0].sequence_number().checked_add(1) == Some(tx.sequence_number()),
                "signed order mismatch"
            );
        }
        checked_txns
            .push(crate::vm::CheckedForExecution::check(tx.clone()).context("invalid signature")?);
    }
    // The diagnostic assumption is installed on this execution's actual
    // runtime environment after cache readiness. Native non-test callers use
    // the cold path; parent validity remains an explicit trust assumption.
    let executor = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let outputs = match assumption {
        #[cfg(any(test, all(target_os = "zkvm", target_arch = "riscv64")))]
        Some(config) => executor.execute_checked_assuming_verified_parent(
            witness,
            checked_txns,
            Mode::SequentialOnly,
            config,
        )?,
        #[cfg(not(any(test, all(target_os = "zkvm", target_arch = "riscv64"))))]
        Some(()) => unreachable!("diagnostic assumption is unavailable on this target"),
        None => executor.execute_checked(witness, checked_txns, Mode::SequentialOnly)?,
    };
    ensure!(outputs.len() == 2, "VM output count");
    ensure!(
        matches!(
            outputs[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ),
        "first transaction not successful"
    );
    ensure!(
        matches!(outputs[1].status(), TransactionStatus::Keep(ExecutionStatus::MoveAbort { location, code: 204, .. }) if location == &move_core_types::vm_status::AbortLocation::Module(module_ids[1].clone())),
        "second transaction not expected kept abort"
    );
    let roots = witness.roots_after(&outputs)?;
    let mut state = CumulativeOverlay::new(witness);
    let mut fees = Vec::new();
    let mut alpha_effects = Vec::new();
    let mut capability_expirations = Vec::new();
    let mut payment_states = vec![payment_state(&state, pins)?];
    let mut tao_supply = vec![supply(&state)?];
    let mut alpha_total_supply = vec![alpha_supply(&state, pins.owner)?];
    let mut payer_balances = vec![balance(&state, pins.payer)?];
    let mut holding_balances = vec![balance(&state, pins.fee_holding)?];
    let alpha_type: move_core_types::language_storage::TypeTag =
        format!("{}::fixture_alpha::Alpha", pins.owner.to_hex_literal()).parse()?;
    let alpha_metadata: Option<AccountAddress> = alpha_metadata(&state, pins.owner)?;
    let alpha_metadata = alpha_metadata.context("Alpha metadata absent")?;
    for (index, (tx, output)) in txns.iter().zip(&outputs).enumerate() {
        let before = typed_grant(&state, pins, &payment_states[index])?;
        capability_expirations.push(before.expiry);
        let event_type: move_core_types::language_storage::TypeTag = format!(
            "{}::payment_vault::PaymentExecuted",
            pins.owner.to_hex_literal()
        )
        .parse()?;
        let events: Vec<_> = output
            .events()
            .iter()
            .filter(|event| event.type_tag() == &event_type)
            .collect();
        let fee_event: move_core_types::language_storage::TypeTag =
            "0x1::transaction_fee::FeeStatement".parse()?;
        let deposit_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Deposit".parse()?;
        let withdraw_event: move_core_types::language_storage::TypeTag =
            "0x1::fungible_asset::Withdraw".parse()?;
        let offset = if index == 0 { 2 } else { 0 };
        ensure!(
            output.events().len() == offset + 3
                && output.events()[offset].type_tag() == &withdraw_event
                && output.events()[offset + 1].type_tag() == &deposit_event
                && output.events()[offset + 2].type_tag() == &fee_event,
            "unsupported fee events"
        );
        if index == 0 {
            ensure!(
                events.len() == 1
                    && output.events()[0].type_tag() == &deposit_event
                    && output.events()[1].type_tag() == &event_type,
                "unsupported success events"
            );
            let event: PaymentEvent = bcs::from_bytes(events[0].event_data())?;
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                unreachable!()
            };
            let amount: u64 = bcs::from_bytes(&entry.args()[3])?;
            let deposit: (AccountAddress, u64) = bcs::from_bytes(output.events()[0].event_data())?;
            ensure!(
                deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.provider,
                            alpha_metadata
                        ),
                        amount
                    ),
                "Alpha deposit mismatch"
            );
            ensure!(
                event.id == before.id
                    && event.owner == pins.owner
                    && event.agent == pins.agent
                    && event.nonce == 0
                    && event.recipient == pins.provider
                    && event.amount == amount
                    && event.statement == b"service"
                    && before.spent.checked_add(amount) == Some(event.spent)
                    && before.total.checked_sub(event.spent) == Some(event.remaining),
                "typed payment event mismatch"
            );
        } else {
            ensure!(events.is_empty(), "unsupported kept-abort events");
        }
        ensure!(!output.has_new_epoch_event(), "epoch change unsupported");
        let fee = output
            .try_extract_fee_statement()?
            .context("missing fee statement")?;
        ensure!(fee.gas_used() == output.gas_used(), "gas mismatch");
        let mut old_values = StateSnapshot::new();
        for (key, _) in output.write_set().write_op_iter() {
            if let Some(value) = state.get_state_value(key)? {
                old_values.insert(key.clone(), value);
            }
        }
        let principal = crate::storage_principal::storage_principal(&old_values, output);
        ensure!(
            fee.storage_fee_refund() == 0
                && principal.slot.removed_rao == 0
                && principal.bytes.removed_rao == 0,
            "refund attribution unsupported"
        );
        let added = principal
            .slot
            .added_rao
            .checked_add(principal.bytes.added_rao)
            .context("principal overflow")?;
        ensure!(
            added == u128::from(fee.storage_fee_used()),
            "storage principal mismatch"
        );
        let transfer = u128::from(fee.gas_used()) * u128::from(tx.gas_unit_price());
        let transfer_u64 = u64::try_from(transfer).context("fee transfer overflow")?;
        let withdraw: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset].event_data())?;
        let deposit: (AccountAddress, u64) =
            bcs::from_bytes(output.events()[offset + 1].event_data())?;
        ensure!(
            withdraw
                == (
                    aptos_types::account_address::create_derived_object_address(
                        pins.payer,
                        AccountAddress::TEN
                    ),
                    transfer_u64
                )
                && deposit
                    == (
                        aptos_types::account_address::create_derived_object_address(
                            pins.fee_holding,
                            AccountAddress::TEN
                        ),
                        transfer_u64
                    ),
            "fee transfer event mismatch"
        );
        let non_storage = transfer.checked_sub(added).context("storage exceeds fee")?;
        fees.push(Fee {
            gas_used: fee.gas_used(),
            gas_unit_price: tx.gas_unit_price(),
            storage_fee: fee.storage_fee_used(),
            storage_refund: fee.storage_fee_refund(),
            fee_transfer: transfer,
            non_storage_fee: non_storage,
            principal,
        });
        state.apply(output)?;
        payment_states.push(payment_state(&state, pins)?);
        let after = typed_grant(&state, pins, &payment_states[index + 1])?;
        ensure!(
            before.id == after.id
                && before.owner == after.owner
                && before.agent == after.agent
                && before.total == after.total
                && before.expiry == after.expiry
                && before.min == after.min
                && before.max == after.max
                && before.recipients == after.recipients
                && before.revoked == after.revoked
                && before.nonces == after.nonces,
            "grant identity changed"
        );
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            unreachable!()
        };
        let nonce: u64 = bcs::from_bytes(&entry.args()[1])?;
        let requested: u64 = bcs::from_bytes(&entry.args()[3])?;
        let state_row = |s: &PaymentState| ranvier_core::alpha_effects::PaymentState {
            vault: s.vault,
            grant_remaining: s.grant_remaining,
            receipts: s.receipts,
            nonce0_used: s.nonce0_used,
            nonce1_used: s.nonce1_used,
            payee_balance: s.provider_balance,
        };
        alpha_effects.push(ranvier_core::alpha_effects::PaymentEffect {
            signed_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(tx)?).as_ref(),
            asset_type_bcs_sha3: *HashValue::sha3_256_of(&bcs::to_bytes(&alpha_type)?).as_ref(),
            metadata: alpha_metadata.into_bytes(),
            fixture_module_sha3: *pins.fixture_module_sha3.as_ref(),
            vault_module_sha3: *pins.vault_module_sha3.as_ref(),
            owner: pins.owner.into_bytes(),
            agent: pins.agent.into_bytes(),
            sponsor: pins.payer.into_bytes(),
            payee: pins.provider.into_bytes(),
            sequence: tx.sequence_number(),
            nonce,
            requested,
            paid: if index == 0 { requested } else { 0 },
            grant_id: before.id,
            grant_total: before.total,
            status: index as u8,
            abort_code: if index == 0 { 0 } else { 204 },
            before: state_row(&payment_states[index]),
            after: state_row(&payment_states[index + 1]),
        });
        tao_supply.push(supply(&state)?);
        alpha_total_supply.push(alpha_supply(&state, pins.owner)?);
        payer_balances.push(balance(&state, pins.payer)?);
        holding_balances.push(balance(&state, pins.fee_holding)?);
        // The Alpha vault is Coin-backed: its debit is a state delta, not
        // an FA Withdraw event. The only Alpha FA event is the provider deposit.
        let paid = if index == 0 { requested } else { 0 };
        let before_alpha = &payment_states[index];
        let after_alpha = &payment_states[index + 1];
        ensure!(
            before_alpha.vault.checked_sub(paid) == Some(after_alpha.vault)
                && before_alpha.provider_balance.checked_add(paid)
                    == Some(after_alpha.provider_balance),
            "per-output Alpha transfer mismatch"
        );
        // Exact event allowlist above leaves one TAO withdraw and one deposit;
        // both were independently matched to the FeeStatement transfer.
        ensure!(
            withdraw.1 == deposit.1 && u128::from(withdraw.1) == transfer,
            "TAO event conservation mismatch"
        );
        let net_fee = i128::from(fee.gas_used()) * i128::from(tx.gas_unit_price())
            - i128::from(fee.storage_fee_refund());
        let n = payer_balances.len();
        ensure!(
            i128::from(payer_balances[n - 2]) - i128::from(payer_balances[n - 1]) == net_fee,
            "payer balance mismatch"
        );
        ensure!(
            i128::from(holding_balances[n - 1]) - i128::from(holding_balances[n - 2]) == net_fee,
            "fee holding mismatch"
        );
        ensure!(
            tao_supply[n - 1].total.is_some()
                && tao_supply[n - 1].total == tao_supply[n - 2].total
                && tao_supply[n - 1].coin == tao_supply[n - 2].coin
                && tao_supply[n - 1].fungible == tao_supply[n - 2].fungible,
            "TAO supply not conserved"
        );
    }
    let requested: u64 = match txns[0].payload() {
        TransactionPayload::EntryFunction(e) => bcs::from_bytes(&e.args()[3])?,
        _ => unreachable!(),
    };
    let before = &payment_states[0];
    let after = &payment_states[1];
    ensure!(
        !before.nonce0_used
            && before.vault.checked_sub(requested) == Some(after.vault)
            && before.grant_remaining.checked_sub(requested) == Some(after.grant_remaining)
            && before.receipts.checked_add(1) == Some(after.receipts)
            && after.nonce0_used
            && before.nonce1_used == after.nonce1_used
            && before.provider_balance.checked_add(requested) == Some(after.provider_balance),
        "success Alpha effect mismatch"
    );
    ensure!(
        payment_states[1] == payment_states[2],
        "kept abort changed Alpha state"
    );
    for (id, expected) in module_ids
        .iter()
        .zip([pins.fixture_module_sha3, pins.vault_module_sha3])
    {
        let value = state
            .get_state_value(&StateKey::module_id(id))?
            .context("post module missing")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "post module mismatch"
        );
    }
    let final_root = *roots.last().context("no post root")?;
    let final_version = witness
        .version()
        .checked_add(2)
        .context("version overflow")?;
    Ok(SparseObservation {
        parent_root: witness.root(),
        final_root,
        final_version,
        signed_bcs: signed_bcs.to_vec(),
        outputs_bcs: bcs::to_bytes(&outputs)?,
        fees,
        payment_states,
        alpha_effects,
        capability_expirations,
        tao_supply,
        alpha_total_supply,
        payer_balances,
        holding_balances,
    })
}

// ---------------------------------------------------------------------------
// Native comparison test: the direct reads above must equal the replaced
// Move view functions on the pinned sparse witness, including the
// authenticated-absence rows it carries (absent CoinStore, absent provider
// primary store, absent used nonces).
// ---------------------------------------------------------------------------
#[cfg(test)]
mod direct_read_tests {
    use super::*;

    const ROOT: &str = "d717761674bf55571bc33ac6bf20976512becd91fdb4055eca4da95e7d4714d0";

    // The verifier-cache diagnostics are process-global across tests.
    use crate::VERIFIER_TEST_LOCK as SERIALIZE;

    fn pins() -> TrustedPins {
        TrustedPins {
            parent_version: 7,
            parent_root: HashValue::from_hex(ROOT).unwrap(),
            framework_digest: String::new(),
            owner: "0x76aaf2a5d183ad4395350f5e5c36908947caacea260d384e9348b9656419e554"
                .parse()
                .unwrap(),
            agent: "0x248a89f0f79a4fd6ed52f3e499ac714ad914f527f1dfa0b8796f7d32074a7b83"
                .parse()
                .unwrap(),
            payer: "0x9c385f8b49554d39896d49f162459554c20cc1bf64a609d7333d77bbaf54d3c6"
                .parse()
                .unwrap(),
            provider: "0x39d9a7a255787180cb5622312c506b265b7ca3d08d6591d61859736e67cbbb68"
                .parse()
                .unwrap(),
            fee_holding: "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d"
                .parse()
                .unwrap(),
            fixture_module_sha3: HashValue::sha3_256_of(&[]),
            vault_module_sha3: HashValue::sha3_256_of(&[]),
        }
    }

    fn pinned_witness() -> WitnessState {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/chain184-payment-pins/witness.bcs"
        ))
        .expect("pinned witness fixture");
        WitnessState::new(HashValue::from_hex(ROOT).unwrap(), 7, &bytes)
            .expect("valid pinned witness")
    }

    // ---- legacy implementations: the exact view calls this file used before
    // the direct reads replaced them. ---------------------------------------

    fn legacy_view<T: serde::de::DeserializeOwned>(
        state: &impl TStateView<Key = StateKey>,
        module: ModuleId,
        name: &str,
        types: Vec<move_core_types::language_storage::TypeTag>,
        args: Vec<Vec<u8>>,
    ) -> Result<T> {
        let values = aptos_vm::AptosVM::execute_view_function(
            state,
            module,
            Identifier::new(name)?,
            types,
            args,
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("view {name}: {e:?}"))?;
        ensure!(values.len() == 1, "unexpected view result count");
        Ok(bcs::from_bytes(&values[0])?)
    }

    fn legacy_payment_state(
        state: &impl TStateView<Key = StateKey>,
        pins: &TrustedPins,
    ) -> Result<PaymentState> {
        let values = aptos_vm::AptosVM::execute_view_function(
            state,
            ModuleId::new(pins.owner, Identifier::new("fixture_alpha")?),
            Identifier::new("payment_state")?,
            vec![],
            vec![
                bcs::to_bytes(&pins.owner)?,
                bcs::to_bytes(&pins.agent)?,
                bcs::to_bytes(&pins.provider)?,
            ],
            2_000_000,
        )
        .values
        .map_err(|e| anyhow::anyhow!("payment_state: {e:?}"))?;
        ensure!(values.len() == 6, "payment_state count");
        Ok(PaymentState {
            vault: bcs::from_bytes(&values[0])?,
            grant_remaining: bcs::from_bytes(&values[1])?,
            receipts: bcs::from_bytes(&values[2])?,
            nonce0_used: bcs::from_bytes(&values[3])?,
            nonce1_used: bcs::from_bytes(&values[4])?,
            provider_balance: bcs::from_bytes(&values[5])?,
        })
    }

    fn legacy_supply(state: &impl TStateView<Key = StateKey>) -> Result<Supply> {
        let coin: move_core_types::language_storage::TypeTag = "0x1::tao_coin::TaoCoin".parse()?;
        let metadata = "0x1::fungible_asset::Metadata".parse()?;
        let module = ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?);
        let total: Option<u128> =
            legacy_view(state, module.clone(), "supply", vec![coin.clone()], vec![])?;
        let coin: Option<u128> = legacy_view(state, module, "coin_supply", vec![coin], vec![])?;
        let fungible: Option<u128> = legacy_view(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("fungible_asset")?),
            "supply",
            vec![metadata],
            vec![bcs::to_bytes(&AccountAddress::TEN)?],
        )?;
        if let (Some(t), Some(c), Some(f)) = (total, coin, fungible) {
            ensure!(c.checked_add(f) == Some(t), "supply mismatch");
        }
        Ok(Supply {
            total,
            coin,
            fungible,
        })
    }

    fn legacy_alpha_supply(
        state: &impl TStateView<Key = StateKey>,
        owner: AccountAddress,
    ) -> Result<Option<u128>> {
        let asset = format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
        legacy_view(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "supply",
            vec![asset],
            vec![],
        )
    }

    fn legacy_balance(
        state: &impl TStateView<Key = StateKey>,
        address: AccountAddress,
    ) -> Result<u64> {
        legacy_view(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "balance",
            vec!["0x1::tao_coin::TaoCoin".parse()?],
            vec![bcs::to_bytes(&address)?],
        )
    }

    fn legacy_paired_metadata(
        state: &impl TStateView<Key = StateKey>,
        owner: AccountAddress,
    ) -> Result<Option<AccountAddress>> {
        let asset = format!("{}::fixture_alpha::Alpha", owner.to_hex_literal()).parse()?;
        legacy_view(
            state,
            ModuleId::new(AccountAddress::ONE, Identifier::new("coin")?),
            "paired_metadata",
            vec![asset],
            vec![],
        )
    }

    /// Every data key the direct readers touch must be a key the legacy view
    /// path read, and no module byte may be loaded by the direct readers.
    fn assert_access_is_strict_subset(direct: &WitnessState, legacy: &WitnessState) {
        let direct_keys = direct.accessed_keys().expect("direct access set");
        let legacy_keys = legacy.accessed_keys().expect("legacy access set");
        for key in &direct_keys {
            assert!(
                legacy_keys.contains(key),
                "direct read of {key:?} was not made by the legacy view path"
            );
            assert!(
                !matches!(
                    key.inner(),
                    aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path)
                        if path.try_get_module_id().is_some()
                ),
                "direct read loaded module bytes for {key:?}"
            );
        }
    }

    #[test]
    fn direct_reads_equal_legacy_views_on_pinned_witness() {
        let _guard = SERIALIZE.lock().unwrap_or_else(|e| e.into_inner());
        let pins = pins();

        // payment_state: includes the absent provider CoinStore, the absent
        // provider primary store and the absent used nonces.
        {
            let legacy_state = pinned_witness();
            let legacy = legacy_payment_state(&legacy_state, &pins).expect("legacy payment_state");
            let direct_state = pinned_witness();
            let direct = payment_state(&direct_state, &pins).expect("direct payment_state");
            assert_eq!(legacy, direct);
            assert_eq!(direct.provider_balance, 0, "absent provider balances");
            assert!(!direct.nonce0_used && !direct.nonce1_used, "absent nonces");
            assert_access_is_strict_subset(&direct_state, &legacy_state);
        }

        // supply: tracked total, zero legacy coin supply, FA-side supply.
        {
            let legacy_state = pinned_witness();
            let legacy = legacy_supply(&legacy_state).expect("legacy supply");
            let direct_state = pinned_witness();
            let direct = supply(&direct_state).expect("direct supply");
            assert_eq!(legacy, direct);
            assert_eq!(direct.coin, Some(0));
            assert_eq!(direct.total, Some(1_000_100_000));
            assert_access_is_strict_subset(&direct_state, &legacy_state);
        }

        // alpha_supply: the fixture does not track the Alpha supply.
        {
            let legacy_state = pinned_witness();
            let legacy = legacy_alpha_supply(&legacy_state, pins.owner).expect("legacy alpha");
            let direct_state = pinned_witness();
            let direct = alpha_supply(&direct_state, pins.owner).expect("direct alpha");
            assert_eq!(legacy, direct);
            assert_eq!(direct, None);
            assert_access_is_strict_subset(&direct_state, &legacy_state);
        }

        // balances: absent legacy CoinStore plus present primary stores.
        for address in [pins.payer, pins.fee_holding] {
            let legacy_state = pinned_witness();
            let legacy = legacy_balance(&legacy_state, address).expect("legacy balance");
            let direct_state = pinned_witness();
            let direct = balance(&direct_state, address).expect("direct balance");
            assert_eq!(legacy, direct, "balance for {address}");
            assert_access_is_strict_subset(&direct_state, &legacy_state);
        }

        // paired_metadata for Alpha.
        {
            let legacy_state = pinned_witness();
            let legacy =
                legacy_paired_metadata(&legacy_state, pins.owner).expect("legacy paired metadata");
            let direct_state = pinned_witness();
            let direct = alpha_metadata(&direct_state, pins.owner).expect("direct metadata");
            assert_eq!(legacy, direct);
            assert!(direct.is_some());
            assert_access_is_strict_subset(&direct_state, &legacy_state);
        }
    }

    #[test]
    fn authenticated_parent_cold_and_assumed_warm_outputs_match() {
        use aptos_types::on_chain_config::{Features, GasScheduleV2, OnChainConfig};
        let _guard = SERIALIZE.lock().unwrap_or_else(|e| e.into_inner());
        let mut pins = pins();
        pins.fixture_module_sha3 =
            HashValue::from_hex("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f")
                .unwrap();
        pins.vault_module_sha3 =
            HashValue::from_hex("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb")
                .unwrap();
        let signed = signed_fixture();
        let cold_state = pinned_witness();
        let features = Features::fetch_config(&cold_state).expect("features");
        let gas = GasScheduleV2::fetch_config(&cold_state).expect("gas");
        let config = move_vm_runtime::VerifierIdentity::new(
            aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
                gas.feature_version,
                &features,
            ),
            aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
        );
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let cold = execute(&cold_state, &signed, &pins).expect("cold execution");
        assert!(!move_vm_runtime::take_verified_module_cache_misses().is_empty());
        let warm_state = pinned_witness();
        let _ = Features::fetch_config(&warm_state).expect("features");
        let _ = GasScheduleV2::fetch_config(&warm_state).expect("gas");
        move_vm_runtime::RuntimeEnvironment::flush_verified_module_cache();
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let warm = execute_assuming_verified_parent(&warm_state, &signed, &pins, config)
            .expect("assumed warm execution");
        assert!(move_vm_runtime::take_verified_module_cache_misses().is_empty());
        assert_eq!(cold.outputs_bcs, warm.outputs_bcs); // gas, writes, events, VM statuses
        assert_eq!(cold.parent_root, warm.parent_root);
        assert_eq!(cold.final_root, warm.final_root);
        assert_eq!(cold.final_version, warm.final_version);
        assert_eq!(
            bcs::to_bytes(&cold.fees).unwrap(),
            bcs::to_bytes(&warm.fees).unwrap()
        );
        assert_eq!(
            bcs::to_bytes(&cold.payment_states).unwrap(),
            bcs::to_bytes(&warm.payment_states).unwrap()
        );
        assert_eq!(
            cold_state.accessed_keys().unwrap(),
            warm_state.accessed_keys().unwrap()
        );
    }

    #[test]
    fn tampered_module_row_rejects_before_any_qualification() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/chain184-payment-pins/witness.bcs"
        ))
        .unwrap();
        let mut rows: Vec<crate::authenticated_state::WitnessRow> =
            bcs::from_bytes(&bytes).unwrap();
        let row = rows
            .iter_mut()
            .find(|row| {
                matches!(row.key.inner(),
            aptos_types::state_store::state_key::inner::StateKeyInner::AccessPath(path)
                if path.try_get_module_id().is_some())
                    && row.value.is_some()
            })
            .expect("module row");
        let mut changed = row.value.as_ref().unwrap().bytes().to_vec();
        changed[0] ^= 1;
        row.value =
            Some(aptos_types::state_store::state_value::StateValue::new_legacy(changed.into()));
        let encoded = bcs::to_bytes(&rows).unwrap();
        assert!(WitnessState::new(HashValue::from_hex(ROOT).unwrap(), 7, &encoded).is_err());
    }

    /// The verified-module warm-up must leave no bytecode-verification work
    /// for the executor: every module the transaction path loads is
    /// root-authenticated, so its digest is pinned and no cache miss may
    /// occur. This is the executable form of the skip-verification argument.
    #[test]
    fn module_verification_is_skipped_for_authenticated_modules() {
        let _guard = SERIALIZE.lock().unwrap_or_else(|e| e.into_inner());
        let _ = move_vm_runtime::take_verified_module_cache_misses();
        let projection =
            chain184_sparse_qualification::derive_on_witness(&pinned_witness(), &signed_fixture())
                .expect("full sparse derivation");
        let misses = move_vm_runtime::take_verified_module_cache_misses();
        let pinned = pinned_witness().module_row_hashes().unwrap();
        let unknown: Vec<String> = misses
            .iter()
            .filter(|m| !pinned.iter().any(|p| p.as_ref() == *m))
            .map(|m| aptos_crypto::HashValue::from_slice(m).unwrap().to_hex())
            .collect();
        assert!(
            misses.is_empty(),
            "root-authenticated modules were re-verified: {} misses, {} not in witness: {:?}",
            misses.len(),
            unknown.len(),
            unknown
        );
        // The derivation itself is unchanged.
        let public = chain184_sparse_qualification::qualification_bytes(&projection).unwrap();
        assert_eq!(
            HashValue::sha3_256_of(&public).to_hex(),
            "333e8267ac20fe9071878369dab3475ca62f55bba09d7c8b46aab58bba695ca3"
        );
    }

    #[test]
    fn checked_reuse_preserves_signature_rejections_at_the_validation_point() {
        use aptos_crypto::{
            ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
            traits::SigningKey,
        };
        use aptos_types::transaction::{
            authenticator::TransactionAuthenticator, RawTransactionWithData, SignedTransaction,
        };

        fn corrupt_payer(tx: &SignedTransaction) -> SignedTransaction {
            let TransactionAuthenticator::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } = tx.authenticator()
            else {
                panic!("expected sponsored fixture")
            };
            let AccountAuthenticator::Ed25519 {
                public_key,
                signature,
            } = fee_payer_signer
            else {
                panic!("expected ed25519 payer")
            };
            let mut bytes = signature.to_bytes();
            bytes[0] ^= 1;
            SignedTransaction::new_fee_payer(
                tx.raw_transaction_ref().clone(),
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                AccountAuthenticator::ed25519(
                    public_key,
                    Ed25519Signature::try_from(&bytes[..]).unwrap(),
                ),
            )
        }

        let signed = signed_fixture();
        let txns: Vec<SignedTransaction> = bcs::from_bytes(&signed).unwrap();
        assert_eq!(txns.len(), 2);
        for tx in &txns {
            tx.verify_signature().expect("fixture signature");
            assert_eq!(tx.clone().check_signature().unwrap().into_inner(), *tx);
        }
        let tx = &txns[0];
        let sender_key = Ed25519PrivateKey::try_from(&[7u8; 32][..]).unwrap();
        let payer_key = Ed25519PrivateKey::try_from(&[9u8; 32][..]).unwrap();
        let payer_address = pins().payer;
        let raw = tx.raw_transaction_ref().clone();
        let payer_message =
            RawTransactionWithData::new_fee_payer(raw.clone(), vec![], payer_address);
        for sender_address in [AccountAddress::ZERO, payer_address] {
            let sender_message =
                RawTransactionWithData::new_fee_payer(raw.clone(), vec![], sender_address);
            let transaction = SignedTransaction::new_fee_payer(
                raw.clone(),
                AccountAuthenticator::ed25519(
                    Ed25519PublicKey::from(&sender_key),
                    sender_key.sign(&sender_message).unwrap(),
                ),
                vec![],
                vec![],
                payer_address,
                AccountAuthenticator::ed25519(
                    Ed25519PublicKey::from(&payer_key),
                    payer_key.sign(&payer_message).unwrap(),
                ),
            );
            assert!(transaction.verify_signature().is_ok());
            assert!(crate::vm::CheckedForExecution::check(transaction).is_ok());
        }
        let TransactionAuthenticator::FeePayer {
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        } = tx.authenticator()
        else {
            panic!("expected sponsored fixture")
        };
        let AccountAuthenticator::Ed25519 {
            public_key,
            signature,
        } = sender
        else {
            panic!("expected ed25519 sender")
        };
        let AccountAuthenticator::Ed25519 {
            public_key: payer_key,
            ..
        } = &fee_payer_signer
        else {
            panic!("expected ed25519 payer")
        };
        let mut bad_bytes = signature.to_bytes();
        bad_bytes[0] ^= 1;
        let bad_signature = Ed25519Signature::try_from(&bad_bytes[..]).unwrap();
        let make = |raw, key, signature| {
            SignedTransaction::new_fee_payer(
                raw,
                AccountAuthenticator::ed25519(key, signature),
                secondary_signer_addresses.clone(),
                secondary_signers.clone(),
                fee_payer_address,
                fee_payer_signer.clone(),
            )
        };
        let invalid_signature = make(
            tx.raw_transaction_ref().clone(),
            public_key.clone(),
            bad_signature,
        );
        let wrong_signer = make(
            tx.raw_transaction_ref().clone(),
            payer_key.clone(),
            signature.clone(),
        );
        let mut modified_raw = tx.raw_transaction_ref().clone();
        modified_raw.set_gas_unit_price(tx.gas_unit_price() ^ 1);
        let tampered_message = make(modified_raw, public_key, signature);
        let invalid_payer = corrupt_payer(&txns[0]);
        let invalid_second = corrupt_payer(&txns[1]);
        let key1 = Ed25519PrivateKey::try_from(&[7u8; 32][..]).unwrap();
        let key2 = Ed25519PrivateKey::try_from(&[9u8; 32][..]).unwrap();
        let forged_checked = tx
            .raw_transaction_ref()
            .clone()
            .sign(&key1, Ed25519PublicKey::from(&key2))
            .unwrap();
        assert!(crate::vm::CheckedForExecution::check(forged_checked.into_inner()).is_err());
        let mut pins = pins();
        pins.fixture_module_sha3 =
            HashValue::from_hex("5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f")
                .unwrap();
        pins.vault_module_sha3 =
            HashValue::from_hex("5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb")
                .unwrap();
        for (index, bad) in [
            (0, invalid_signature),
            (0, wrong_signer),
            (0, tampered_message),
            (0, invalid_payer),
            (1, invalid_second),
        ] {
            let expected = bad.verify_signature().unwrap_err();
            let checked = match crate::vm::CheckedForExecution::check(bad.clone()) {
                Ok(_) => panic!("invalid signature was accepted"),
                Err(error) => error,
            };
            assert_eq!(format!("{expected:#}"), format!("{checked:#}"));
            let mut altered = txns.clone();
            altered[index] = bad;
            let error = execute(&pinned_witness(), &bcs::to_bytes(&altered).unwrap(), &pins)
                .err()
                .expect("invalid signature must reject");
            assert_eq!(
                format!("{error:#}"),
                format!("invalid signature: {expected:#}")
            );
        }
    }

    fn signed_fixture() -> Vec<u8> {
        let envelope = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/chain184-payment-pins/envelope.bcs"
        ))
        .expect("pinned envelope fixture");
        let witness = pinned_witness();
        let ordered = HashValue::sha3_256_of(&envelope);
        chain184_envelope::open_payment_sparse(&witness, &envelope, ordered)
            .expect("pinned signed fixture")
    }
}
