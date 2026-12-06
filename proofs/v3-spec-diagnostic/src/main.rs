// SPDX-License-Identifier: AGPL-3.0-or-later
//! Synthetic local verifier observer only. Not a transition guest or proof authority.
#![no_main]

use aptos_crypto::HashValue;
use aptos_types::on_chain_config::{Features, GasScheduleV2, OnChainConfig};
use aptos_vm_environment::{environment::AptosEnvironment, prod_configs::aptos_prod_verifier_config};
use ranvier_aptos_executor::{authenticated_state::WitnessState, execution_spec::CompiledExecutionSpecV1};

sp1_zkvm::entrypoint!(main);

pub fn main() {
    // #273 chain-4 fixture: locally pinned for this experiment, not production genesis.
    let root = HashValue::from_hex("a0b492e09410f2cd7b00eb8ac33176caa672b6321ddfe9da3f1900dff5fd3841")
        .expect("synthetic root");
    let state = WitnessState::new(root, 0,
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/witness.bcs"))
        .expect("synthetic witness");
    let compiled = CompiledExecutionSpecV1::from_embedded(
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/spec.bcs"),
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/spec-digest.bin"),
    ).expect("synthetic embedded spec");
    let expected = compiled.spec().v3_verifier_config().expect("spec verifier");
    let features = Features::fetch_config(&state).expect("fixture features");
    let gas = GasScheduleV2::fetch_config(&state).expect("fixture gas schedule");
    let mut derived = aptos_prod_verifier_config(gas.feature_version, &features);
    derived.max_function_definitions = expected.max_function_definitions;
    assert!(expected.max_function_definitions.is_some() && !expected.verify_nothing());
    assert_eq!(derived, expected, "state-derived verifier mismatch");
    let environment = AptosEnvironment::new_with_verifier_config(&state, expected.clone());
    assert_eq!(environment.features(), &features);
    assert_eq!(environment.gas_feature_version(), gas.feature_version);
    assert!(environment.gas_params().is_ok());
    compiled.spec().check_v3_runtime_verifier(&environment).expect("effective verifier mismatch");
    assert_eq!(environment.verifier_config_bytes().as_slice(),
        include_bytes!("../../../crates/ranvier-aptos-executor/fixtures/v3-diagnostic-spec/verifier.bcs"));
    // A synthetic lower-cap control checks that the effective config responds to
    // the supplied config. It is not an independently pinned deployment profile.
    let mut lower = expected.clone();
    lower.max_function_definitions = Some(17);
    assert_ne!(lower, expected);
    let control = AptosEnvironment::new_with_verifier_config(&state, lower.clone());
    assert_eq!(control.vm_config().verifier_config, lower);
    assert!(compiled.spec().check_v3_runtime_verifier(&control).is_err());
    assert!(compiled.spec().validate_for_finalization(compiled.digest()).is_err());
    // No public values are emitted by this diagnostic.
}
