use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
use aptos_native_interface::SafeNativeBuilder;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    language_storage::{ModuleId, StructTag},
};
use move_vm_runtime::native_functions::{make_table_from_iter, NativeFunctionTable};
use ranvier_authenticated_module_read::{verify_module_read, verify_resource_inclusion};
use ranvier_native_config::{
    chain_id::ChainId,
    on_chain_config::{Features, TimedFeatures, TimedFeaturesBuilder},
};
#[rustfmt::skip]
#[path="upstream/signer.rs"]
mod signer;
type Witness<'a> = (&'a [u8], Vec<[u8; 32]>);
fn config<'a>(root: &[u8; 32], tag: &str, witness: &'a [u8]) -> &'a [u8] {
    let (v, s): Witness = bcs::from_bytes(witness).expect("config witness BCS");
    let tag: StructTag = tag.parse().expect("config type");
    verify_resource_inclusion(root, &AccountAddress::ONE, &tag, v, &s)
        .expect("invalid config inclusion")
}

pub struct VerifiedConfig<'a> {
    pub version: u64,
    pub params: AptosGasParameters,
    pub timed: TimedFeatures,
    pub features: Features,
    pub signer_module: &'a [u8],
}
pub fn verified_config<'a>(root: [u8; 32], input: &'a [u8]) -> VerifiedConfig<'a> {
    let (gas, features, chain, reconfiguration, signer_module): (
        &[u8],
        &[u8],
        &[u8],
        &[u8],
        &[u8],
    ) = bcs::from_bytes(input).expect("five serialized native witnesses");
    let (version, entries): (u64, Vec<(String, u64)>) =
        bcs::from_bytes(config(&root, "0x1::gas_schedule::GasScheduleV2", gas)).unwrap();
    let features: Features =
        bcs::from_bytes(config(&root, "0x1::features::Features", features)).unwrap();
    let chain: ChainId = bcs::from_bytes(config(&root, "0x1::chain_id::ChainId", chain)).unwrap();
    // ConfigurationResource: epoch, last_reconfiguration_time, EventHandle{count,key}.
    let (_, last_reconfiguration_time, _): (u64, u64, (u64, (u64, AccountAddress))) =
        bcs::from_bytes(config(
            &root,
            "0x1::reconfiguration::Configuration",
            reconfiguration,
        ))
        .unwrap();
    let params =
        AptosGasParameters::from_on_chain_gas_schedule(&entries.into_iter().collect(), version)
            .expect("full gas schedule");
    let timed = TimedFeaturesBuilder::new(chain, last_reconfiguration_time).build();
    let id = ModuleId::new(AccountAddress::ONE, ident_str!("signer").to_owned());
    let (value, siblings): Witness = bcs::from_bytes(signer_module).expect("signer witness BCS");
    let signer_module =
        verify_module_read(&root, &id, value, &siblings).expect("invalid signer module inclusion");
    VerifiedConfig {
        version,
        params,
        timed,
        features,
        signer_module,
    }
}
pub fn signer_natives(builder: &mut SafeNativeBuilder) -> NativeFunctionTable {
    builder.with_incremental_gas_charging(false, |builder| {
        make_table_from_iter(
            AccountAddress::ONE,
            signer::make_all(builder).map(|(name, f)| ("signer".to_owned(), name, f)),
        )
    })
}
