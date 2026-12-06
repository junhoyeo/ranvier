// SPDX-License-Identifier: AGPL-3.0-or-later
//! Shared per-output checks. These do not authenticate publication or the execution profile.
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
                        ensure!(
                            !access.address.is_special()
                                && access.address != ranvier_address
                                && !additional_reserved.contains(&access.address),
                            "reserved module write"
                        );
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
}
