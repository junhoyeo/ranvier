// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local native reference. The spec and digest must come from the guest build,
//! never from the witness. This is a diagnostic, not an authorization boundary.
use anyhow::{ensure, Context, Result};
use aptos_types::on_chain_config::{Features, GasScheduleV2};
use aptos_crypto::HashValue;
use ranvier_aptos_executor::{execution_spec::ExecutionSpecV1, proving_work_spec::Calibrated, AptosExecutor, ExecutionSettings};
use std::{ffi::OsStr, fs};

pub fn load_spec(spec_path: &OsStr, pin_path: &OsStr) -> Result<(ExecutionSpecV1, [u8; 32])> {
    let bytes = fs::read(spec_path)?;
    ensure!(bytes.len() <= ranvier_aptos_executor::execution_spec::MAX_EMBEDDED_EXECUTION_SPEC_BYTES, "spec too large");
    let spec: ExecutionSpecV1 = bcs::from_bytes(&bytes).context("decode guest execution spec")?;
    ensure!(bcs::to_bytes(&spec)? == bytes, "noncanonical execution spec");
    let pin: [u8; 32] = fs::read(pin_path)?.try_into().map_err(|_| anyhow::anyhow!("expected 32-byte spec pin"))?;
    ensure!(spec.matches_trusted_pin(&pin)?, "untrusted spec pin");
    spec.check_v3_execution_mode(ranvier_core::Mode::SequentialOnly)?;
    ensure!(spec.proving_work.schema_version == 6, "unsupported proving-work schema");
    Ok((spec, pin))
}

pub fn executor_with_spec(spec: &ExecutionSpecV1, pin: &[u8; 32], chain_id: u8, features: &[u8], gas: &[u8]) -> Result<AptosExecutor> {
    ensure!(chain_id == 184 && spec.chain_id == Calibrated::Value(chain_id), "chain ID differs from #222 parent or spec");
    ensure!(spec.features_bcs == Calibrated::Value(features.to_vec()), "spec features differ from parent");
    let gas_digest: [u8; 32] = *HashValue::sha3_256_of(gas).as_ref();
    ensure!(spec.gas_schedule_hash == Calibrated::Value(gas_digest), "spec gas differs from parent");
    let feature_config: Features = bcs::from_bytes(features).context("invalid parent features")?;
    let gas_config: GasScheduleV2 = bcs::from_bytes(gas).context("invalid parent gas schedule")?;
    use aptos_gas_schedule::{AptosGasParameters, FromOnChainGasSchedule};
    let gas_params = AptosGasParameters::from_on_chain_gas_schedule(&gas_config.clone().into_btree_map(), gas_config.feature_version)
        .map_err(|error| anyhow::anyhow!("invalid gas schedule: {error}"))?;
    let minimum: u64 = gas_params.vm.txn.min_price_per_gas_unit.into();
    ensure!(minimum >= 1 && spec.minimum_user_gas_unit_price == Calibrated::Value(minimum), "spec minimum gas price differs from parent");
    let mut verifier = aptos_vm_environment::prod_configs::aptos_prod_verifier_config(gas_config.feature_version, &feature_config);
    verifier.max_function_definitions = Some(2048);
    ensure!(spec.v3_verifier_config()? == verifier, "spec verifier differs from parent-derived draft config");
    AptosExecutor::new_v3_draft_sparse(ExecutionSettings { concurrency_level: 1, ..Default::default() }, spec, pin)
}

pub fn executor(spec_path: &OsStr, pin_path: &OsStr, chain_id: u8, features: &[u8], gas: &[u8]) -> Result<(AptosExecutor, ExecutionSpecV1)> {
    let (spec, pin) = load_spec(spec_path, pin_path)?;
    let executor = executor_with_spec(&spec, &pin, chain_id, features, gas)?;
    Ok((executor, spec))
}
