// SPDX-License-Identifier: AGPL-3.0-or-later
//! Fixture-self-consistent calibration only. The profile is not a trust anchor.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!(
    "../../../chain184-settlement-draft/src/memcmp.s"
));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    lab_publish_batch::{
        boundary_verifier_config_bcs, execute_on_assumed_witness, LabBatchContext,
        StrictOverridePins,
    },
};
use serde::{Deserialize, Serialize};

// All fields are caller-supplied diagnostic assumptions. The host must pin the
// entire canonical profile independently and compare the public result to the
// native capture. Nothing here authenticates the parent or its module history.
#[derive(Serialize, Deserialize)]
struct Profile {
    schema_version: u8,
    family: String,
    case: String,
    witness_sha3: [u8; 32],
    signed_sha3: [u8; 32],
    parent_root: [u8; 32],
    parent_version: u64,
    chain_id: u8,
    transaction_count: u64,
    features_bcs: Vec<u8>,
    gas_v1_bcs: Option<Vec<u8>>,
    gas_v2_bcs: Vec<u8>,
    max_gas_per_block: u64,
    enable_enum_option: bool,
    enable_framework_for_option: bool,
    option_builtin_hash: [u8; 32],
    mem_builtin_hash: [u8; 32],
    expected_outputs_bcs: Vec<u8>,
    expected_roots: Vec<[u8; 32]>,
}

pub fn main() {
    // read_vec allocates before validation. This is for trusted local fixtures.
    let profile_bcs = sp1_zkvm::io::read_vec();
    let witness_bcs = sp1_zkvm::io::read_vec();
    let signed_bcs = sp1_zkvm::io::read_vec();
    let expected_verifier_bcs = sp1_zkvm::io::read_vec();
    let profile: Profile = bcs::from_bytes(&profile_bcs).expect("profile BCS");
    assert_eq!(
        bcs::to_bytes(&profile).expect("profile encoding"),
        profile_bcs,
        "noncanonical profile"
    );
    assert_eq!(profile.schema_version, 1, "profile schema");
    assert_eq!(profile.family, "verifier-boundary", "boundary family");
    assert!(
        ["limit", "over", "upgrade-incompatible"].contains(&profile.case.as_str()),
        "boundary case"
    );
    assert_eq!(
        *HashValue::sha3_256_of(&witness_bcs).as_ref(),
        profile.witness_sha3,
        "witness digest"
    );
    assert_eq!(
        *HashValue::sha3_256_of(&signed_bcs).as_ref(),
        profile.signed_sha3,
        "signed digest"
    );
    let count = usize::try_from(profile.transaction_count).expect("transaction count");
    assert!(
        count == 1 && profile.expected_roots.len() == count,
        "fixture count"
    );
    let root = HashValue::new(profile.parent_root);
    let context = LabBatchContext {
        expected_chain_id: profile.chain_id,
        fixed_features_bcs: profile.features_bcs,
        fixed_gas_v1_bcs: profile.gas_v1_bcs,
        fixed_gas_v2_bcs: profile.gas_v2_bcs,
        override_pins: StrictOverridePins {
            enable_enum_option: profile.enable_enum_option,
            enable_framework_for_option: profile.enable_framework_for_option,
            option_builtin_hash: profile.option_builtin_hash,
            mem_builtin_hash: profile.mem_builtin_hash,
        },
        max_transactions: count,
        max_signed_bytes: signed_bcs.len(),
        max_gas_per_block: profile.max_gas_per_block,
    };
    let witness = WitnessState::new(root, profile.parent_version, &witness_bcs).expect("witness");
    let result = execute_on_assumed_witness(
        &context,
        root,
        profile.parent_version,
        &witness,
        &signed_bcs,
    )
    .expect("strict sparse replay");
    let verifier_bcs =
        boundary_verifier_config_bcs(&result.witness).expect("boundary verifier config");
    assert!(
        result
            .witness
            .missing_keys()
            .expect("config missing-key audit")
            .is_empty(),
        "environment observation read a missing key"
    );
    assert_eq!(
        verifier_bcs, expected_verifier_bcs,
        "native verifier configuration mismatch"
    );
    assert_eq!(result.outputs.len(), count, "output count");
    let output_bcs = bcs::to_bytes(&result.outputs).expect("output BCS");
    assert_eq!(
        output_bcs, profile.expected_outputs_bcs,
        "native output mismatch"
    );
    let roots: Vec<[u8; 32]> = result.roots.iter().map(|root| *root.as_ref()).collect();
    assert_eq!(roots, profile.expected_roots, "native roots mismatch");
    assert_eq!(
        result.post_version,
        profile
            .parent_version
            .checked_add(profile.transaction_count)
            .expect("version overflow"),
        "post version"
    );
    result.witness.ensure_no_extra().expect("witness closure");
    let public = bcs::to_bytes(&(
        b"ranvier/verifier-boundary/v1".to_vec(),
        HashValue::sha3_256_of(&profile_bcs).as_ref().to_vec(),
        HashValue::sha3_256_of(&signed_bcs).as_ref().to_vec(),
        profile.parent_root,
        profile.parent_version,
        output_bcs,
        roots,
        result.post_version,
        verifier_bcs,
    ))
    .expect("public result BCS");
    sp1_zkvm::io::commit_slice(&public);
}
