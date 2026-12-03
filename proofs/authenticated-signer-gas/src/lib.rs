mod preliminary;
#[cfg(test)]
mod preliminary_tests;
use aptos_gas_algebra::GasExpression;
use aptos_gas_schedule::{
    gas_params::natives::move_stdlib::SIGNER_BORROW_ADDRESS_BASE, AptosGasParameters,
    FromOnChainGasSchedule,
};
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::StructTag};
pub use preliminary::{check_legacy_gas_parameters, check_legacy_preliminary_gas, PreliminaryGas};
use ranvier_authenticated_module_read::verify_resource_inclusion;

fn resource<'a>(root: &[u8; 32], witness: &'a [u8], tag: &StructTag) -> Result<&'a [u8], String> {
    let (value, siblings): (&[u8], Vec<[u8; 32]>) =
        bcs::from_bytes(witness).map_err(|e| e.to_string())?;
    verify_resource_inclusion(root, &AccountAddress::ONE, tag, value, &siblings)
        .map_err(String::from)
}

fn gas_parameters(root: &[u8; 32], witness: &[u8]) -> Result<(u64, AptosGasParameters), String> {
    let tag = StructTag {
        address: AccountAddress::ONE,
        module: ident_str!("gas_schedule").to_owned(),
        name: ident_str!("GasScheduleV2").to_owned(),
        type_args: vec![],
    };
    let resource = resource(root, witness, &tag)?;
    // Exact BCS layout of aptos_types::on_chain_config::GasScheduleV2 at the pin.
    let (version, entries): (u64, Vec<(String, u64)>) =
        bcs::from_bytes(resource).map_err(|e| e.to_string())?;
    let params =
        AptosGasParameters::from_on_chain_gas_schedule(&entries.into_iter().collect(), version)?;
    Ok((version, params))
}

/// Evaluate the first signer native's *base* charge; do not invoke it or meter a transaction.
pub fn signer_base_cost(root: &[u8; 32], witness: &[u8]) -> Result<(u64, u64), String> {
    let (version, params) = gas_parameters(root, witness)?;
    Ok((
        version,
        SIGNER_BORROW_ADDRESS_BASE
            .evaluate(version, &params.natives)
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: [u8; 32] =
        *include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
    const WITNESS: &[u8] = include_bytes!("../fixture/gas-schedule-v2-read.bcs");

    #[test]
    fn matches_pinned_native_evaluation() {
        assert_eq!(signer_base_cost(&ROOT, WITNESS).unwrap(), (43, 735));
    }
    #[test]
    fn rejects_wrong_context() {
        assert!(signer_base_cost(&[0; 32], WITNESS).is_err());
        assert!(signer_base_cost(
            &ROOT,
            include_bytes!("../../authenticated-module-read/fixture/account-read.bcs")
        )
        .is_err());
    }
}
