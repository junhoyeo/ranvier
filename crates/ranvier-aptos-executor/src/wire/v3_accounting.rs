// SPDX-License-Identifier: AGPL-3.0-or-later
//! Authenticated resource projections for the fixed TaoCoin v3 framework ABI.
use anyhow::{ensure, Context, Result};
use aptos_types::{
    account_config::{
        CoinInfoResource, FungibleStoreResource, ObjectCoreResource, ObjectGroupResource,
        TypeInfoResource,
    },
    state_store::{state_key::StateKey, table::TableHandle, TStateView},
};
use move_core_types::{
    account_address::AccountAddress, language_storage::StructTag, move_resource::MoveStructType,
};
use ranvier_core::tao_statement::TaoBoundary;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

pub const HOLDER: &str = "0xc81398fedc7dfec9b3f95d08e1a2dbbb75e63c72c14d3e490ae9944b00e8ee6d";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingState {
    Unbound,
    Bound { instance: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consumed {
    pub binding: BindingState,
    pub next_index: u64,
    pub cumulative_rao: u128,
    pub prefix_digest: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEscrow {
    pub reserved: u64,
    pub earned: u64,
    // Object<FungibleStore> and TransferRef each serialize one address.
    pub holder: AccountAddress,
    pub transfer_ref: AccountAddress,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accounting {
    pub consumed: Consumed,
    pub supply: u128,
    pub escrow: StorageEscrow,
    pub holding: u64,
}

fn resource<T: DeserializeOwned>(
    state: &impl TStateView<Key = StateKey>,
    address: AccountAddress,
    tag: &str,
) -> Result<T> {
    let value = state
        .get_state_value(&StateKey::resource(&address, &tag.parse()?)?)?
        .with_context(|| format!("missing resource {tag}"))?;
    Ok(bcs::from_bytes(value.bytes())?)
}

fn group(
    state: &impl TStateView<Key = StateKey>,
    address: AccountAddress,
) -> Result<ObjectGroupResource> {
    let value = state
        .get_state_value(&StateKey::resource_group(
            &address,
            &ObjectGroupResource::struct_tag(),
        ))?
        .context("missing accounting object group")?;
    Ok(bcs::from_bytes(value.bytes())?)
}

fn member<T: DeserializeOwned>(group: &ObjectGroupResource, tag: StructTag) -> Result<T> {
    Ok(bcs::from_bytes(group.group.get(&tag).with_context(
        || {
            format!(
                "missing accounting group member {}",
                tag.to_canonical_string()
            )
        },
    )?)?)
}

pub fn read(state: &impl TStateView<Key = StateKey>) -> Result<Accounting> {
    let consumed: Consumed = resource(state, AccountAddress::ONE, "0x1::tao_deposit::Consumed")?;
    ensure!(
        consumed.prefix_digest.len() == 32,
        "invalid deposit prefix digest"
    );
    let escrow: StorageEscrow = resource(
        state,
        AccountAddress::ONE,
        "0x1::transaction_fee::StorageEscrow",
    )?;
    let holder: AccountAddress = HOLDER.parse()?;
    ensure!(
        escrow.holder == holder && escrow.transfer_ref == AccountAddress::TEN,
        "wrong escrow authority"
    );
    let holding_group = group(state, holder)?;
    let core: ObjectCoreResource = member(&holding_group, ObjectCoreResource::struct_tag())?;
    let store: FungibleStoreResource = member(&holding_group, FungibleStoreResource::struct_tag())?;
    ensure!(
        core.owner == AccountAddress::ONE
            && !core.allow_ungated_transfer
            && holding_group
                .group
                .contains_key(&"0x1::object::Untransferable".parse()?),
        "transferable escrow holder"
    );
    ensure!(
        !holding_group
            .group
            .contains_key(&"0x1::fungible_asset::ConcurrentFungibleBalance".parse()?),
        "unsupported concurrent holder"
    );
    ensure!(
        store.metadata == AccountAddress::TEN && store.frozen,
        "invalid escrow store"
    );
    ensure!(
        escrow.reserved.checked_add(escrow.earned) == Some(store.balance),
        "holder does not equal escrow plus earned"
    );

    let metadata = group(state, AccountAddress::TEN)?;
    let pair: TypeInfoResource = member(&metadata, "0x1::coin::PairedCoinType".parse()?)?;
    ensure!(
        pair.account_address == AccountAddress::ONE
            && pair.module_name == b"tao_coin"
            && pair.struct_name == b"TaoCoin",
        "wrong TaoCoin pairing"
    );
    let map: TableHandle = resource(state, AccountAddress::ONE, "0x1::coin::CoinConversionMap")?;
    let reverse = state
        .get_state_value(&StateKey::table_item(&map, &bcs::to_bytes(&pair)?))?
        .context("missing reverse TaoCoin pairing")?;
    ensure!(
        bcs::from_bytes::<AccountAddress>(reverse.bytes())? == AccountAddress::TEN,
        "wrong reverse pairing"
    );
    let refs: (
        Option<AccountAddress>,
        Option<AccountAddress>,
        Option<AccountAddress>,
    ) = member(&metadata, "0x1::coin::PairedFungibleAssetRefs".parse()?)?;
    ensure!(
        refs.0 == Some(AccountAddress::TEN)
            && refs.1.is_none()
            && refs.2 == Some(AccountAddress::TEN),
        "unexpected paired capability custody"
    );

    let info: CoinInfoResource<crate::profile::TaoCoinType> = resource(
        state,
        AccountAddress::ONE,
        "0x1::coin::CoinInfo<0x1::tao_coin::TaoCoin>",
    )?;
    ensure!(
        info.decimals() == 9 && info.symbol()? == "TAO",
        "wrong TaoCoin metadata"
    );
    let supply = info.supply().as_ref().context("untracked coin supply")?;
    let coin = match (&supply.aggregator, &supply.integer) {
        (Some(aggregator), None) => {
            let value = state
                .get_state_value(&aggregator.state_key())?
                .context("missing coin supply cell")?;
            bcs::from_bytes::<u128>(value.bytes())?
        }
        (None, Some(integer)) => integer.value,
        _ => anyhow::bail!("ambiguous coin supply"),
    };
    // Feature 50 is disabled in the exit-compatible genesis. Its authenticated
    // supply is inline; accepting the legacy concurrent layout would weaken
    // the same invariant in the genesis/profile builders.
    let inline = metadata.group.get(&"0x1::fungible_asset::Supply".parse()?);
    let concurrent = metadata
        .group
        .get(&"0x1::fungible_asset::ConcurrentSupply".parse()?);
    let fungible = match (inline, concurrent) {
        (Some(bytes), None) => {
            let (current, maximum): (u128, Option<u128>) = bcs::from_bytes(bytes)?;
            ensure!(
                maximum.is_none_or(|limit| current <= limit),
                "fungible supply exceeds maximum"
            );
            current
        }
        _ => anyhow::bail!("v3 requires only inline fungible supply"),
    };
    ensure!(
        !metadata
            .group
            .contains_key(&"0x1::fungible_asset::DeriveSupply".parse()?)
            && !metadata
                .group
                .contains_key(&"0x1::fungible_asset::DispatchFunctionStore".parse()?),
        "unsupported TaoCoin supply hooks"
    );
    let total = coin
        .checked_add(fungible)
        .context("total TaoCoin supply overflow")?;
    Ok(Accounting {
        consumed,
        supply: total,
        escrow,
        holding: store.balance,
    })
}

impl Accounting {
    /// Match the physical secondary-holder and escrow changes to a unique
    /// VM-derived fee statement for this exact user transaction.
    pub fn check_fee_successor(
        &self,
        after: &Self,
        gross: u128,
        deposited: u128,
        refunded: u128,
    ) -> Result<()> {
        ensure!(
            self.consumed == after.consumed,
            "user transaction changed deposit cursor"
        );
        ensure!(
            self.escrow.holder == after.escrow.holder
                && self.escrow.transfer_ref == after.escrow.transfer_ref,
            "user changed escrow authority"
        );
        ensure!(deposited <= gross, "deposit exceeds gross fee");
        let reserved = u128::from(self.escrow.reserved)
            .checked_sub(refunded)
            .and_then(|v| v.checked_add(deposited))
            .context("escrow reserve underflow or overflow")?;
        let earned = u128::from(self.escrow.earned)
            .checked_add(gross - deposited)
            .context("earned fee overflow")?;
        let holding = u128::from(self.holding)
            .checked_add(gross)
            .and_then(|v| v.checked_sub(refunded))
            .context("holder underflow or overflow")?;
        ensure!(
            reserved == u128::from(after.escrow.reserved)
                && earned == u128::from(after.escrow.earned)
                && holding == u128::from(after.holding),
            "physical fee allocation mismatch"
        );
        Ok(())
    }

    pub fn check_boundary(
        &self,
        boundary: &TaoBoundary,
        instance: [u8; 32],
        init: bool,
    ) -> Result<()> {
        if init {
            ensure!(
                self.consumed.binding == BindingState::Unbound,
                "genesis already bound"
            );
            ensure!(
                boundary == &TaoBoundary::default(),
                "nonzero initialization boundary"
            );
        } else {
            ensure!(
                matches!(&self.consumed.binding,BindingState::Bound{instance:bound} if bound.as_slice()==instance),
                "wrong bound instance"
            );
        }
        ensure!(
            self.consumed.next_index == boundary.deposits_count
                && self.consumed.cumulative_rao == boundary.deposits_cumulative
                && self.consumed.prefix_digest.as_slice() == boundary.deposits_digest
                && self.supply == boundary.supply,
            "accounting boundary differs from authenticated state"
        );
        ensure!(
            boundary
                .escrow_deposited
                .checked_sub(boundary.escrow_refunded)
                == Some(u128::from(self.escrow.reserved)),
            "escrow reserve mismatch"
        );
        ensure!(
            boundary
                .fee_account_transferred
                .checked_sub(boundary.escrow_deposited)
                == Some(u128::from(self.escrow.earned)),
            "earned fees mismatch"
        );
        ensure!(
            boundary
                .fee_account_transferred
                .checked_sub(boundary.escrow_refunded)
                == Some(u128::from(self.holding)),
            "holder cumulative mismatch"
        );
        Ok(())
    }
}
