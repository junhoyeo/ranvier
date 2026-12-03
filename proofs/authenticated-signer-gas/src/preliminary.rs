//! Non-governance, non-keyless, nonzero sequence path of pinned aptos-vm/src/gas.rs.
use super::{gas_parameters, resource};
use aptos_gas_algebra::{FeePerGasUnit, Gas, GasExpression};
use move_core_types::vm_status::StatusCode;
use ranvier_signed_account_precheck::PrecheckedScript;
use serde::Serialize;
use sha3::{Digest, Sha3_256};

#[derive(Debug, PartialEq, Serialize)]
pub struct PreliminaryGas {
    pub gas_feature_version: u64,
    pub raw_transaction_size: u64,
    pub max_gas_amount: u64,
    pub gas_unit_price: u64,
    pub minimum_gas_units: u64,
}

/// Check only preliminary gas bounds; no gas meter, debit or transaction status.
pub fn check_legacy_preliminary_gas(
    tx: &PrecheckedScript,
    schedule_witness: &[u8],
    approved_hashes_witness: &[u8],
) -> Result<PreliminaryGas, String> {
    check_legacy_gas_parameters(tx, schedule_witness, approved_hashes_witness).map(|(r, _)| r)
}

/// Return the same authenticated parameters used for the bounds and governance decision.
pub fn check_legacy_gas_parameters(
    tx: &PrecheckedScript,
    schedule_witness: &[u8],
    approved_hashes_witness: &[u8],
) -> Result<(PreliminaryGas, aptos_gas_schedule::AptosGasParameters), String> {
    if tx.sequence_number == 0 {
        return Err("unsupported account-creation check at sequence zero".into());
    }
    let tag = "0x1::aptos_governance::ApprovedExecutionHashes"
        .parse()
        .expect("static tag");
    let entries: Vec<(u64, Vec<u8>)> =
        bcs::from_bytes(resource(&tx.parent_root, approved_hashes_witness, &tag)?)
            .map_err(|e| e.to_string())?;
    let script_hash = Sha3_256::digest(&tx.script.code);
    if entries
        .iter()
        .any(|(_, hash)| hash.as_slice() == script_hash.as_slice())
    {
        return Err("unsupported approved governance script".into());
    }
    let (version, gas) = gas_parameters(&tx.parent_root, schedule_witness)?;
    let txn = &gas.vm.txn;
    let size = tx.raw_transaction_size.into();
    let max: Gas = tx.max_gas_amount.into();
    let price: FeePerGasUnit = tx.gas_unit_price.into();
    let reject = |s: StatusCode| format!("{s:?}");
    if size > txn.max_transaction_size_in_bytes {
        return Err(reject(StatusCode::EXCEEDED_MAX_TRANSACTION_SIZE));
    }
    if max > txn.maximum_number_of_gas_units {
        return Err(reject(
            StatusCode::MAX_GAS_UNITS_EXCEEDS_MAX_GAS_UNITS_BOUND,
        ));
    }
    // Ed25519 only. The keyless surcharge in check_gas is zero for this authenticator.
    let intrinsic = txn.calculate_intrinsic_gas(size).evaluate(version, &gas.vm);
    let minimum: Gas = intrinsic.to_unit_round_up_with_params(txn);
    if max < minimum {
        return Err(reject(
            StatusCode::MAX_GAS_UNITS_BELOW_MIN_TRANSACTION_GAS_UNITS,
        ));
    }
    if price < txn.min_price_per_gas_unit {
        return Err(reject(StatusCode::GAS_UNIT_PRICE_BELOW_MIN_BOUND));
    }
    if price > txn.max_price_per_gas_unit {
        return Err(reject(StatusCode::GAS_UNIT_PRICE_ABOVE_MAX_BOUND));
    }
    Ok((
        PreliminaryGas {
            gas_feature_version: version,
            raw_transaction_size: tx.raw_transaction_size,
            max_gas_amount: tx.max_gas_amount,
            gas_unit_price: tx.gas_unit_price,
            minimum_gas_units: minimum.into(),
        },
        gas,
    ))
}
