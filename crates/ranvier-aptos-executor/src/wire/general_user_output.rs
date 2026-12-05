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
    write_set::TransactionWrite,
};
use move_core_types::account_address::AccountAddress;

// Pinned framework resource names. This defense-in-depth inventory is not a
// substitute for framework authentication or a complete governance audit.
const CONFIGS: &[(&str, &str)] = &[
    ("features", "Features"),
    ("chain_id", "ChainId"),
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
    for (key, _) in output.write_set().write_op_iter() {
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
                            !(access.address >= AccountAddress::ONE
                                && access.address <= AccountAddress::TEN)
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
                    Path::ResourceGroup(_) => {}
                }
            }
            StateKeyInner::TableItem { .. } => {}
            StateKeyInner::Raw(_) => bail!("raw state key unsupported"),
        }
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
    let old = chain184_sparse_alpha::supply(before)?;
    let new = chain184_sparse_alpha::supply(after)?;
    check_delta(&old, &new, profile, fee_burn, withdrawal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::{
        transaction::TransactionOutput,
        write_set::{WriteOp, WriteSetMut},
    };
    use move_core_types::{identifier::Identifier, language_storage::ModuleId};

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
    fn reserved_modules_and_config_only() {
        let id = ModuleId::new(AccountAddress::ONE, Identifier::new("m").unwrap());
        assert!(check_user_output(&output(StateKey::module_id(&id)), &[]).is_err());
        let id = ModuleId::new("0xa11ce".parse().unwrap(), Identifier::new("m").unwrap());
        assert!(check_user_output(&output(StateKey::module_id(&id)), &[]).is_err());
        let id = ModuleId::new("0xb".parse().unwrap(), Identifier::new("m").unwrap());
        assert!(check_user_output(&output(StateKey::module_id(&id)), &[]).is_ok());
        assert!(check_user_output(&output(StateKey::module_id(&id)), &[*id.address()]).is_err());
        for (module, name) in CONFIGS {
            let tag = format!("0x1::{module}::{name}").parse().unwrap();
            assert!(check_user_output(
                &output(StateKey::resource(&AccountAddress::ONE, &tag).unwrap()),
                &[]
            )
            .is_err());
        }
        let tag = "0x1::account::Account".parse().unwrap();
        assert!(check_user_output(
            &output(StateKey::resource(&AccountAddress::ONE, &tag).unwrap()),
            &[]
        )
        .is_ok());
        assert!(check_user_output(&output(StateKey::raw(b"bad")), &[]).is_err());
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
