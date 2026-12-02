//! Witness-backed pre-validation meter for the ordinary legacy Script/Ed25519 path.
//! No post-execution event/write pricing API, changeset settlement or account debit.
extern crate self as aptos_gas_meter;
extern crate self as aptos_vm_types;

#[path = "upstream/algebra.rs"]
mod algebra;
#[path = "upstream/factory.rs"]
mod factory;
#[path = "upstream/memory.rs"]
pub mod memory;
#[path = "upstream/meter.rs"]
mod meter;
#[path = "upstream/resolver.rs"]
pub mod resolver;
#[path = "upstream/traits.rs"]
mod traits;
pub use algebra::StandardGasAlgebra;
pub use factory::ProdGasMeter;
pub use meter::StandardGasMeter;
pub use traits::{AptosGasMeter, CacheValueSizes, GasAlgebra};

pub mod storage;
#[cfg(test)]
mod tests;
use aptos_gas_algebra::Gas;
use move_core_types::account_address::AccountAddress;
use ranvier_authenticated_module_read::verify_resource_inclusion;
use ranvier_authenticated_signer_gas::check_legacy_gas_parameters;
use ranvier_native_config::on_chain_config::Features;
use ranvier_signed_account_precheck::PrecheckedScript;
use resolver::NoopBlockSynchronizationKillSwitch;
use storage::{
    StorageGasParameters,
    change_set_configs::ChangeSetConfigs,
    io_pricing::{IoPricing, IoPricingV4},
    space_pricing::DiskSpacePricing,
};

pub type FreshMeter = ProdGasMeter<'static, NoopBlockSynchronizationKillSwitch>;

/// Construct a new meter at the production VM's pre-validation boundary.
/// Standalone sequential execution uses the pin's no-op block scheduling interrupt.
pub fn fresh_meter(
    tx: &PrecheckedScript,
    schedule: &[u8],
    approved: &[u8],
    features: &[u8],
) -> Result<(FreshMeter, Features), String> {
    let (bounds, gas) = check_legacy_gas_parameters(tx, schedule, approved)?;
    let tag = "0x1::features::Features"
        .parse()
        .expect("static framework tag");
    let (value, siblings): (&[u8], Vec<[u8; 32]>) =
        bcs::from_bytes(features).map_err(|e| e.to_string())?;
    let bytes = verify_resource_inclusion(
        &tx.parent_root,
        &AccountAddress::ONE,
        &tag,
        value,
        &siblings,
    )?;
    let features: Features = bcs::from_bytes(bytes).map_err(|e| e.to_string())?;
    let version = bounds.gas_feature_version;
    // IoPricing::new only fetches the old curve at versions 1..=9; v12+ uses V4.
    if version < 12 {
        return Err("unsupported pre-V4 storage IO pricing".into());
    }
    let storage = StorageGasParameters {
        io_pricing: IoPricing::V4(IoPricingV4),
        space_pricing: DiskSpacePricing::new(version, &features),
        change_set_configs: ChangeSetConfigs::new(version, &gas),
    };
    let max: Gas = tx.max_gas_amount.into();
    let initial = if features.is_account_abstraction_enabled()
        || features.is_derivable_account_abstraction_enabled()
    {
        gas.vm.txn.max_aa_gas.min(max)
    } else {
        max
    };
    let meter = factory::make_prod_gas_meter(
        version,
        gas.vm,
        storage,
        false,
        initial,
        &NoopBlockSynchronizationKillSwitch {},
    );
    Ok((meter, features))
}

pub fn observe(
    root: &[u8; 32],
    signed: &[u8],
    account: &[u8],
    schedule: &[u8],
    approved: &[u8],
    features: &[u8],
) -> Result<Vec<u8>, String> {
    let tx = ranvier_signed_account_precheck::precheck_signed_script(root, signed, account)?;
    let (m, f) = fresh_meter(&tx, schedule, approved, features)?;
    let params = &m.vm_gas_params().txn;
    m.algebra().check_consistency().map_err(|e| e.to_string())?;
    let values = (
        m.feature_version(),
        u64::from(m.balance()),
        u64::from(m.algebra().balance_internal()),
        u64::from(params.max_aa_gas),
        u64::from(params.memory_quota),
        u64::from(m.execution_gas_used()),
        u64::from(m.io_gas_used()),
        u64::from(m.storage_fee_used()),
        f.is_account_abstraction_enabled(),
        f.is_derivable_account_abstraction_enabled(),
        matches!(m.io_pricing(), IoPricing::V4(_)),
        matches!(m.disk_space_pricing(), DiskSpacePricing::V2),
    );
    bcs::to_bytes(&(b"RVGMTR01", root, tx.signed_bcs_sha3, values)).map_err(|e| e.to_string())
}
