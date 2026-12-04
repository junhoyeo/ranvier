//! Restricted local chain184 Alpha observations. Not an accepted statement or proof.
use super::chain83_alpha::{self, Observation, TrustedPins};
use super::*;
use aptos_types::on_chain_config::{FeatureFlag, Features, GasScheduleV2};

/// Exact byte hashes must be independently pinned from the qualified chain184
/// snapshot. Neither these pins nor the claimed genesis authenticate ancestry.
#[derive(Clone)]
pub struct Chain184Pins {
    pub parent: TrustedPins,
    pub genesis_root: HashValue,
}

pub struct Projection {
    pub transition: Observation,
    /// SHA3 of BCS Vec<SignedTransaction>; this is not a #123 batch-envelope digest.
    pub signed_vector_sha3: HashValue,
    pub native_outputs_sha3: HashValue,
    /// This restricted direct Alpha entry emits no withdrawal obligation.
    pub new_withdrawal_obligations: u64,
    pub new_withdrawal_rao: u128,
    pub new_refundable_principal_rao: u128,
    pub holding_inflow_rao: u128,
    /// Residual after subtracting new principal from holding inflow; not an
    /// authenticated cumulative earned-fee counter.
    pub non_storage_remainder_rao: u128,
}

/// Recompute the profile from the canonical parent, then execute its exact
/// signed inputs. Does not authenticate the parent, prior counters or genesis.
pub fn execute(parent_bytes: &[u8], signed_bcs: &[u8], pins: &Chain184Pins) -> Result<Projection> {
    let parent: Parent = bcs::from_bytes(parent_bytes).context("invalid chain184 parent")?;
    ensure!(
        parent.tag == PARENT_V1 && bcs::to_bytes(&parent)? == parent_bytes,
        "noncanonical parent"
    );
    ensure!(
        ChainId::fetch_config(&parent)
            .context("missing chain")?
            .id()
            == 184,
        "wrong chain184 chain id"
    );
    let genesis =
        HashValue::from_hex("6b850daede54a69fbaeb15739c1c332183fb6769b53e003fd10be876a963ee26")?;
    ensure!(
        pins.genesis_root == genesis,
        "wrong qualified genesis context"
    );
    let features = Features::fetch_config(&parent).context("missing features")?;
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "chain184 feature 36 enabled"
    );
    for (key, expected) in [
        (
            StateKey::on_chain_config::<Features>()?,
            HashValue::from_hex(
                "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316",
            )?,
        ),
        (
            StateKey::on_chain_config::<GasScheduleV2>()?,
            HashValue::from_hex(
                "55ac7ee133effe7a0072e93301aee3be5a1adc6b0ee778b5ae8f838434219bbc",
            )?,
        ),
    ] {
        let value = parent
            .values
            .get(&key)
            .context("missing chain184 profile bytes")?;
        ensure!(
            HashValue::sha3_256_of(value.bytes()) == expected,
            "chain184 profile pin mismatch"
        );
    }
    ensure!(
        pins.parent.framework_digest
            == "1f6d96bafcb1d187fd16239cfe130f5cd7f3743cef08a96c89d65f6f6f91bebf"
            && pins.parent.fixture_module_sha3
                == HashValue::from_hex(
                    "5b2fb4a7f29f6e1c555d2c2263a588fa2f9fb8253ceff288b8a49412d129149f"
                )?
            && pins.parent.vault_module_sha3
                == HashValue::from_hex(
                    "5f3aa2f0b053318889ae756074a252a6ec2f019a7506ec3ba26c635dfd21f6fb"
                )?
            && pins.parent.fee_holding
                == "0x14732031863ebd5cb0da03c2d7225bba2aa6b854a6eb338c75596fd2ebba676d".parse()?,
        "wrong qualified code or holding pin"
    );
    let transition = chain83_alpha::execute_for_chain(parent_bytes, signed_bcs, &pins.parent, 184)?;
    let mut principal = 0u128;
    let mut holding_inflow = 0u128;
    for fee in &transition.fees {
        principal = principal
            .checked_add(fee.principal.slot.added_rao)
            .and_then(|x| x.checked_add(fee.principal.bytes.added_rao))
            .context("principal overflow")?;
        holding_inflow = holding_inflow
            .checked_add(fee.fee_transfer)
            .context("fee overflow")?;
    }
    let non_storage_remainder = holding_inflow
        .checked_sub(principal)
        .context("principal exceeds holding inflow")?;
    let signed_vector_sha3 = HashValue::sha3_256_of(&transition.signed_bcs);
    let native_outputs_sha3 = HashValue::sha3_256_of(&transition.outputs_bcs);
    Ok(Projection {
        transition,
        signed_vector_sha3,
        native_outputs_sha3,
        new_withdrawal_obligations: 0,
        new_withdrawal_rao: 0,
        new_refundable_principal_rao: principal,
        holding_inflow_rao: holding_inflow,
        non_storage_remainder_rao: non_storage_remainder,
    })
}
