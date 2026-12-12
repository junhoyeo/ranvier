// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only checks for a future general user executor. Not an admission path.
use super::{chain184_sparse_alpha, chain83_alpha::Supply};
use anyhow::{bail, ensure, Context, Result};
use aptos_types::{
    access_path::Path,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        TStateView,
    },
    transaction::TransactionOutput,
};
use move_core_types::account_address::AccountAddress;

// Pinned framework resource names. This defense-in-depth inventory is not a
// substitute for framework authentication or a complete governance audit.
const CONFIGS: &[(&str, &str)] = &[
    ("features", "Features"),
    ("features", "PendingFeatures"),
    ("reconfiguration_state", "State"),
    ("chain_id", "ChainId"),
    ("timestamp", "CurrentTimeMicroseconds"),
    ("version", "Version"),
    ("gas_schedule", "GasSchedule"),
    ("gas_schedule", "GasScheduleV2"),
    ("storage_gas", "StorageGas"),
    ("storage_gas", "StorageGasConfig"),
    ("execution_config", "ExecutionConfig"),
    ("consensus_config", "ConsensusConfig"),
    ("staking_config", "StakingConfig"),
    ("staking_config", "StakingRewardsConfig"),
    ("jwk_consensus_config", "JWKConsensusConfig"),
    ("jwks", "SupportedOIDCProviders"),
    ("jwks", "ObservedJWKs"),
    ("jwks", "Patches"),
    ("jwks", "PatchedJWKs"),
    ("randomness_config", "RandomnessConfig"),
    ("randomness_config_seqnum", "RandomnessConfigSeqNum"),
    ("randomness_api_v0_config", "RequiredGasDeposit"),
    ("randomness_api_v0_config", "AllowCustomMaxGasFlag"),
    ("config_buffer", "PendingConfigs"),
    ("reconfiguration", "Configuration"),
    ("reconfiguration", "DisableReconfiguration"),
];

/// `additional_reserved` is authenticated spec data, not transaction input.
/// Other module writes still require same-transaction VM publication evidence.
pub fn check_user_output(
    before: &impl TStateView<Key = StateKey>,
    output: &TransactionOutput,
    additional_reserved: &[AccountAddress],
) -> Result<()> {
    let ranvier_address: AccountAddress = "0xa11ce".parse()?;
    ensure!(!output.has_new_epoch_event(), "epoch event forbidden");
    for event in output.events() {
        if let move_core_types::language_storage::TypeTag::Struct(tag) = event.type_tag() {
            ensure!(
                !(tag.address == AccountAddress::ONE
                    && tag.module.as_str() == "reconfiguration"
                    && matches!(tag.name.as_str(), "NewEpoch" | "NewEpochEvent")),
                "reconfiguration event forbidden"
            );
        }
    }
    for (key, op) in output.write_set().write_op_iter() {
        match key.inner() {
            StateKeyInner::AccessPath(access) => {
                let path: Path = bcs::from_bytes(&access.path).context("invalid access path")?;
                match path {
                    Path::Code(id) => {
                        ensure!(
                            access.address == *id.address(),
                            "inconsistent module address"
                        );
                        let kind =
                            reserved_kind(&access.address, &ranvier_address, additional_reserved);
                        #[cfg(not(target_os = "zkvm"))]
                        if let Some(kind) = kind {
                            return Err(ReservedAddressWrite { module: id, kind }.into());
                        }
                        #[cfg(target_os = "zkvm")]
                        ensure!(kind.is_none(), "reserved module write");
                    }
                    Path::Resource(tag) => {
                        let protected = access.address == AccountAddress::ONE
                            && tag.address == AccountAddress::ONE
                            && tag.type_args.is_empty()
                            && CONFIGS.iter().any(|(module, name)| {
                                tag.module.as_str() == *module && tag.name.as_str() == *name
                            });
                        ensure!(!protected, "configuration write forbidden");
                    }
                    Path::ResourceGroup(tag) => {
                        if access.address == AccountAddress::ONE
                            && tag == "0x1::keyless_account::Group".parse()?
                        {
                            let old = before.get_state_value(key)?;
                            check_keyless_members(
                                old.as_ref().map(|v| v.bytes().as_ref()),
                                op.bytes().map(|v| v.as_ref()),
                            )?;
                        }
                    }
                }
            }
            StateKeyInner::TableItem { .. } => {}
            StateKeyInner::Raw(_) => bail!("raw state key unsupported"),
        }
    }
    Ok(())
}

fn check_keyless_members(old: Option<&[u8]>, new: Option<&[u8]>) -> Result<()> {
    use move_core_types::language_storage::StructTag;
    use std::collections::BTreeMap;
    let decode = |bytes: Option<&[u8]>| -> Result<BTreeMap<StructTag, Vec<u8>>> {
        bytes
            .map(bcs::from_bytes)
            .transpose()
            .map(|v| v.unwrap_or_default())
            .map_err(Into::into)
    };
    let (old, new) = (decode(old)?, decode(new)?);
    for name in ["Configuration", "Groth16VerificationKey"] {
        let tag: StructTag = format!("0x1::keyless_account::{name}").parse()?;
        ensure!(
            old.get(&tag) == new.get(&tag),
            "keyless configuration changed"
        );
    }
    Ok(())
}

/// This must come from the authenticated pinned spec, not the transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeProfile {
    Burn,
    TransferToHolder,
}

fn total(supply: &Supply) -> Result<u128> {
    let coin = supply.coin.context("missing coin supply")?;
    let fungible = supply.fungible.context("missing fungible supply")?;
    let total = coin.checked_add(fungible).context("supply overflow")?;
    ensure!(supply.total == Some(total), "inconsistent total supply");
    Ok(total)
}

fn check_delta(
    before: &Supply,
    after: &Supply,
    profile: FeeProfile,
    fee_burn: u128,
    withdrawal: u128,
) -> Result<()> {
    let fee = match profile {
        FeeProfile::Burn => fee_burn,
        FeeProfile::TransferToHolder => 0,
    };
    let expected = total(before)?
        .checked_sub(fee)
        .and_then(|v| v.checked_sub(withdrawal))
        .context("supply underflow")?;
    ensure!(total(after)? == expected, "incorrect TAO supply delta");
    Ok(())
}

fn check_tao_pairing(state: &impl TStateView<Key = StateKey>) -> Result<()> {
    use aptos_types::{
        account_config::{ObjectGroupResource, TypeInfoResource},
        state_store::table::TableHandle,
    };
    use move_core_types::move_resource::MoveStructType;
    let group_key =
        StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
    let group_value = state
        .get_state_value(&group_key)?
        .context("missing TAO metadata group")?;
    let group: ObjectGroupResource = bcs::from_bytes(group_value.bytes())?;
    let pair = group
        .group
        .get(&"0x1::coin::PairedCoinType".parse()?)
        .context("missing TAO pairing")?;
    let pair = TypeInfoResource::try_from_bytes(pair)?;
    ensure!(
        pair.account_address == AccountAddress::ONE
            && pair.module_name == b"tao_coin"
            && pair.struct_name == b"TaoCoin",
        "wrong TAO pairing"
    );
    let key = StateKey::resource(
        &AccountAddress::ONE,
        &"0x1::coin::CoinConversionMap".parse()?,
    )?;
    let value = state
        .get_state_value(&key)?
        .context("missing coin conversion map")?;
    let handle: TableHandle = bcs::from_bytes(value.bytes())?;
    let value = state
        .get_state_value(&StateKey::table_item(&handle, &bcs::to_bytes(&pair)?))?
        .context("missing reverse TAO pairing")?;
    let linked: AccountAddress = bcs::from_bytes(value.bytes())?;
    ensure!(linked == AccountAddress::TEN, "wrong reverse TAO pairing");
    Ok(())
}

/// Both views must be authenticated pre/post transaction views. `fee_burn` and
/// `withdrawal` must be derived from the pinned fee profile and validated VM
/// output/outbox, never accepted from the envelope. Issuance is separate (#205).
pub fn check_tao_supply(
    before: &impl TStateView<Key = StateKey>,
    after: &impl TStateView<Key = StateKey>,
    profile: FeeProfile,
    fee_burn: u128,
    withdrawal: u128,
) -> Result<()> {
    check_tao_pairing(before)?;
    check_tao_pairing(after)?;
    let old = chain184_sparse_alpha::supply(before)?;
    let new = chain184_sparse_alpha::supply(after)?;
    check_delta(&old, &new, profile, fee_burn, withdrawal)
}

/// Why an address is reserved for module writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservedKind {
    /// `0x0`-`0xf`.
    Special,
    /// The Ranvier system address `0xa11ce`.
    Ranvier,
    /// An address in the authenticated spec's `additional_reserved` set.
    Spec,
}

/// Typed form of the "reserved module write" rejection. Native builds only;
/// the guest keeps its string-only rejection. Recover it with
/// `error.downcast_ref::<ReservedAddressWrite>()`.
#[cfg(not(target_os = "zkvm"))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservedAddressWrite {
    pub module: move_core_types::language_storage::ModuleId,
    pub kind: ReservedKind,
}

#[cfg(not(target_os = "zkvm"))]
impl std::fmt::Display for ReservedAddressWrite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("reserved module write")
    }
}

#[cfg(not(target_os = "zkvm"))]
impl std::error::Error for ReservedAddressWrite {}

/// The single reserved-module-address predicate used by both builds.
fn reserved_kind(
    address: &AccountAddress,
    ranvier_address: &AccountAddress,
    additional_reserved: &[AccountAddress],
) -> Option<ReservedKind> {
    if address.is_special() {
        Some(ReservedKind::Special)
    } else if address == ranvier_address {
        Some(ReservedKind::Ranvier)
    } else if additional_reserved.contains(address) {
        Some(ReservedKind::Spec)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{
        transaction::TransactionOutput,
        write_set::{WriteOp, WriteSetMut},
    };
    use move_core_types::{identifier::Identifier, language_storage::ModuleId};

    fn empty_state() -> super::super::Parent {
        super::super::Parent {
            tag: [0; 8],
            version: 0,
            values: Default::default(),
        }
    }
    fn output(key: StateKey) -> TransactionOutput {
        TransactionOutput::new_success_with_write_set(
            WriteSetMut::new(vec![(key, WriteOp::legacy_deletion())])
                .freeze()
                .unwrap(),
        )
    }
    fn supply(coin: u128, fungible: u128) -> Supply {
        Supply {
            total: coin.checked_add(fungible),
            coin: Some(coin),
            fungible: Some(fungible),
        }
    }
    #[test]
    fn rejects_both_epoch_event_encodings() {
        use aptos_types::{
            contract_event::ContractEvent,
            event::EventKey,
            transaction::{ExecutionStatus, TransactionAuxiliaryData, TransactionStatus},
        };
        let v1 = ContractEvent::new_v1(
            EventKey::new(0, AccountAddress::ONE),
            0,
            "0x1::reconfiguration::NewEpochEvent".parse().unwrap(),
            vec![],
        )
        .unwrap();
        let v2 = ContractEvent::new_v2("0x1::reconfiguration::NewEpoch".parse().unwrap(), vec![])
            .unwrap();
        for event in [v1, v2] {
            let output = TransactionOutput::new(
                Default::default(),
                vec![event],
                0,
                TransactionStatus::Keep(ExecutionStatus::Success),
                TransactionAuxiliaryData::None,
            );
            assert!(check_user_output(&empty_state(), &output, &[]).is_err());
        }
    }
    #[test]
    fn output_guard_reads_the_immediate_keyless_prestate() {
        use aptos_types::state_store::state_value::StateValue;
        use move_core_types::language_storage::StructTag;
        use std::collections::BTreeMap;
        let key = StateKey::resource_group(
            &AccountAddress::ONE,
            &"0x1::keyless_account::Group".parse().unwrap(),
        );
        let mut state = empty_state();
        let mut members = BTreeMap::<StructTag, Vec<u8>>::new();
        members.insert(
            "0x1::keyless_account::Configuration".parse().unwrap(),
            vec![1],
        );
        state.values.insert(
            key.clone(),
            StateValue::new_legacy(bcs::to_bytes(&members).unwrap().into()),
        );
        assert!(check_user_output(&state, &output(key.clone()), &[]).is_err());
        state.values.remove(&key);
        assert!(check_user_output(&state, &output(key), &[]).is_ok());
    }
    #[test]
    fn reserved_modules_and_config_only() {
        let id = ModuleId::new(AccountAddress::ONE, Identifier::new("m").unwrap());
        assert!(check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &[]).is_err());
        let id = ModuleId::new("0xa11ce".parse().unwrap(), Identifier::new("m").unwrap());
        assert!(check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &[]).is_err());
        for address in ["0x0", "0xb", "0xf"] {
            let id = ModuleId::new(address.parse().unwrap(), Identifier::new("m").unwrap());
            assert!(
                check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &[]).is_err()
            );
        }
        let id = ModuleId::new("0x10".parse().unwrap(), Identifier::new("m").unwrap());
        assert!(check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &[]).is_ok());
        assert!(check_user_output(
            &empty_state(),
            &output(StateKey::module_id(&id)),
            &[*id.address()]
        )
        .is_err());
        for (module, name) in CONFIGS {
            let tag = format!("0x1::{module}::{name}").parse().unwrap();
            assert!(check_user_output(
                &empty_state(),
                &output(StateKey::resource(&AccountAddress::ONE, &tag).unwrap()),
                &[]
            )
            .is_err());
        }
        let tag = "0x1::jwks::FederatedJWKs".parse().unwrap();
        assert!(check_user_output(
            &empty_state(),
            &output(StateKey::resource(&"0x10".parse().unwrap(), &tag).unwrap()),
            &[]
        )
        .is_ok());
        let tag = "0x1::account::Account".parse().unwrap();
        assert!(check_user_output(
            &empty_state(),
            &output(StateKey::resource(&AccountAddress::ONE, &tag).unwrap()),
            &[]
        )
        .is_ok());
        assert!(check_user_output(&empty_state(), &output(StateKey::raw(b"bad")), &[]).is_err());
    }
    #[test]
    fn reserved_module_write_is_typed_and_other_rejections_are_not() {
        let module =
            |address: &str| ModuleId::new(address.parse().unwrap(), Identifier::new("m").unwrap());
        for (address, extra, kind) in [
            ("0x0", vec![], ReservedKind::Special),
            ("0xf", vec![], ReservedKind::Special),
            ("0xa11ce", vec![], ReservedKind::Ranvier),
            ("0x10", vec!["0x10".parse().unwrap()], ReservedKind::Spec),
        ] {
            let id = module(address);
            let error =
                check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &extra)
                    .unwrap_err();
            let typed = error.downcast_ref::<ReservedAddressWrite>().unwrap();
            assert_eq!(typed, &ReservedAddressWrite { module: id, kind });
            assert_eq!(error.to_string(), "reserved module write");
        }
        let id = module("0x10");
        assert!(check_user_output(&empty_state(), &output(StateKey::module_id(&id)), &[]).is_ok());
        let tag = "0x1::version::Version".parse().unwrap();
        let config = output(StateKey::resource(&AccountAddress::ONE, &tag).unwrap());
        let error = check_user_output(&empty_state(), &config, &[]).unwrap_err();
        assert!(error.downcast_ref::<ReservedAddressWrite>().is_none());
    }
    #[test]
    fn tao_pairing_requires_both_directions() {
        use aptos_types::{
            account_config::{ObjectGroupResource, TypeInfoResource},
            state_store::{state_value::StateValue, table::TableHandle},
        };
        use move_core_types::move_resource::MoveStructType;
        let mut state = empty_state();
        assert!(check_tao_pairing(&state).is_err());
        let pair = TypeInfoResource {
            account_address: AccountAddress::ONE,
            module_name: b"tao_coin".to_vec(),
            struct_name: b"TaoCoin".to_vec(),
        };
        let mut group = ObjectGroupResource::default();
        group.insert(
            "0x1::coin::PairedCoinType".parse().unwrap(),
            bcs::to_bytes(&pair).unwrap(),
        );
        let group_key =
            StateKey::resource_group(&AccountAddress::TEN, &ObjectGroupResource::struct_tag());
        state.values.insert(
            group_key,
            StateValue::new_legacy(bcs::to_bytes(&group).unwrap().into()),
        );
        let map_key = StateKey::resource(
            &AccountAddress::ONE,
            &"0x1::coin::CoinConversionMap".parse().unwrap(),
        )
        .unwrap();
        let handle = TableHandle(AccountAddress::ONE);
        state.values.insert(
            map_key,
            StateValue::new_legacy(bcs::to_bytes(&handle).unwrap().into()),
        );
        assert!(check_tao_pairing(&state).is_err());
        let item = StateKey::table_item(&handle, &bcs::to_bytes(&pair).unwrap());
        state.values.insert(
            item.clone(),
            StateValue::new_legacy(bcs::to_bytes(&AccountAddress::ONE).unwrap().into()),
        );
        assert!(check_tao_pairing(&state).is_err());
        state.values.insert(
            item,
            StateValue::new_legacy(bcs::to_bytes(&AccountAddress::TEN).unwrap().into()),
        );
        assert!(check_tao_pairing(&state).is_ok());
    }
    #[test]
    fn keyless_only_protects_configuration_members() {
        use move_core_types::language_storage::StructTag;
        use std::collections::BTreeMap;
        let config: StructTag = "0x1::keyless_account::Configuration".parse().unwrap();
        let vk: StructTag = "0x1::keyless_account::Groth16VerificationKey"
            .parse()
            .unwrap();
        let other: StructTag = "0x1::keyless_account::Other".parse().unwrap();
        let mut old: BTreeMap<StructTag, Vec<u8>> = BTreeMap::new();
        old.insert(config.clone(), vec![1]);
        old.insert(vk.clone(), vec![2]);
        let mut changed = old.clone();
        changed.insert(other, vec![3]);
        assert!(check_keyless_members(
            Some(&bcs::to_bytes(&old).unwrap()),
            Some(&bcs::to_bytes(&changed).unwrap())
        )
        .is_ok());
        changed.insert(config, vec![4]);
        assert!(check_keyless_members(
            Some(&bcs::to_bytes(&old).unwrap()),
            Some(&bcs::to_bytes(&changed).unwrap())
        )
        .is_err());
        assert!(check_keyless_members(Some(&bcs::to_bytes(&old).unwrap()), None).is_err());
        assert!(
            check_keyless_members(Some(&bcs::to_bytes(&old).unwrap()), Some(b"invalid")).is_err()
        );
    }
    #[test]
    fn both_fee_profiles_and_conversion() {
        let before = supply(60, 40);
        assert!(check_delta(&before, &supply(10, 75), FeeProfile::Burn, 5, 10).is_ok());
        assert!(check_delta(
            &before,
            &supply(10, 80),
            FeeProfile::TransferToHolder,
            5,
            10
        )
        .is_ok());
        assert!(check_delta(&before, &supply(10, 80), FeeProfile::Burn, 5, 10).is_err());
        assert!(check_delta(&before, &supply(0, 0), FeeProfile::Burn, 101, 0).is_err());
        assert!(check_delta(
            &Supply {
                total: None,
                coin: None,
                fungible: Some(0)
            },
            &supply(0, 0),
            FeeProfile::Burn,
            0,
            0
        )
        .is_err());
    }
}
