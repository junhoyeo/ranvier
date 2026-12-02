//! Build the actual signer native from this snapshot's config. Never create a signer or invoke it.
mod read_witness;
use anyhow::{ensure, Result};
use aptos_gas_algebra::GasExpression;
use aptos_gas_schedule::{
    gas_params::natives::move_stdlib::SIGNER_BORROW_ADDRESS_BASE, AptosGasParameters,
    FromOnChainGasSchedule,
};
use aptos_native_interface::SafeNativeBuilder;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{
        ConfigurationResource, Features, GasScheduleV2, OnChainConfig, TimedFeaturesBuilder,
    },
    state_store::state_key::StateKey,
};
use move_core_types::account_address::AccountAddress;
use std::{env, fs, io::Write};

fn read<T: OnChainConfig>(parent: &str, root: &str) -> Result<(T, Vec<u8>)> {
    let (value, witness) = read_witness::make(parent, root, StateKey::on_chain_config::<T>()?)?;
    Ok((T::deserialize_into_config(value.bytes())?, witness))
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, out, rest @ ..] = args.as_slice() else {
        anyhow::bail!("usage: signer_gas_witness PARENT.bcs ROOT NEW_GAS_WITNESS.bcs [NEW_FACTORY_INPUTS.bcs]")
    };
    ensure!(rest.len() <= 1, "too many paths");
    let (sched, witness) = read::<GasScheduleV2>(parent, root)?;
    let (features, feature_witness) = read::<Features>(parent, root)?;
    let (chain, chain_witness) = read::<ChainId>(parent, root)?;
    let (config, config_witness) = read::<ConfigurationResource>(parent, root)?;
    let timed = TimedFeaturesBuilder::new(chain, config.last_reconfiguration_time_micros()).build();
    let version = sched.feature_version;
    let params = AptosGasParameters::from_on_chain_gas_schedule(&sched.into_btree_map(), version)
        .map_err(anyhow::Error::msg)?;
    let cost: u64 = SIGNER_BORROW_ADDRESS_BASE
        .evaluate(version, &params.natives)
        .into();
    let mut builder = SafeNativeBuilder::new(
        version,
        params.natives,
        params.vm.misc,
        timed,
        features,
        None,
    );
    let natives = aptos_move_stdlib::natives::all_natives(AccountAddress::ONE, &mut builder);
    ensure!(
        natives
            .iter()
            .filter(|(addr, module, name, _)| *addr == AccountAddress::ONE
                && module.as_str() == "signer"
                && name.as_str() == "borrow_address")
            .count()
            == 1,
        "expected exactly one signer::borrow_address"
    );
    eprintln!("registered 0x1::signer::borrow_address; gas_feature_version={version} base_internal_gas={cost}");
    fs::File::create_new(out)?.write_all(&witness)?;
    if let [bundle] = rest {
        let (_, signer_module_witness) = read_witness::make(
            parent,
            root,
            StateKey::module(&AccountAddress::ONE, move_core_types::ident_str!("signer")),
        )?;
        fs::File::create_new(bundle)?.write_all(&bcs::to_bytes(&(
            witness,
            feature_witness,
            chain_witness,
            config_witness,
            signer_module_witness,
        ))?)?;
    }
    Ok(())
}
