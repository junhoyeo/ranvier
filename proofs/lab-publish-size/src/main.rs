// SPDX-License-Identifier: AGPL-3.0-or-later
//! Local execute-only diagnostic; no production admission or proof authority.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use aptos_types::transaction::{ExecutionStatus, TransactionStatus};
use ranvier_aptos_executor::{
    authenticated_state::{WitnessState, MAX_WITNESS_BYTES},
    lab_publish_batch::{execute_on_assumed_witness, LabBatchContext, StrictOverridePins},
};

type Context = ([u8; 32], u64, u8, Vec<u8>, Vec<u8>, u64, u64, [u8; 32]);

pub fn main() {
    // read_vec allocates before these checks. The host must bound each record.
    let witness = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    let encoded = sp1_zkvm::io::read_vec();
    let decoded: Context = bcs::from_bytes(&encoded).expect("context");
    assert_eq!(
        bcs::to_bytes(&decoded).unwrap(),
        encoded,
        "noncanonical context"
    );
    let (root_bytes, version, chain, features, gas_v2, signed_limit, block_gas, signed_hash) =
        decoded;
    assert!(witness.len() <= MAX_WITNESS_BYTES, "witness cap");
    assert!(
        signed_limit > 0 && u64::try_from(signed.len()).unwrap() <= signed_limit,
        "signed cap"
    );
    assert_eq!(
        *HashValue::sha3_256_of(&signed).as_ref(),
        signed_hash,
        "signed hash"
    );
    let root = HashValue::new(root_bytes);
    let context = LabBatchContext {
        expected_chain_id: chain,
        fixed_features_bcs: features,
        fixed_gas_v1_bcs: None,
        fixed_gas_v2_bcs: gas_v2,
        override_pins: StrictOverridePins {
            enable_enum_option: true,
            enable_framework_for_option: true,
            option_builtin_hash: *HashValue::from_hex(
                "4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae",
            )
            .unwrap()
            .as_ref(),
            mem_builtin_hash: *HashValue::from_hex(
                "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea",
            )
            .unwrap()
            .as_ref(),
        },
        max_transactions: 1,
        max_signed_bytes: usize::try_from(signed_limit).expect("signed cap overflow"),
        max_gas_per_block: block_gas,
    };
    let witness = WitnessState::new(root, version, &witness).expect("authenticated witness");
    let result = execute_on_assumed_witness(&context, root, version, &witness, &signed)
        .expect("lab execution");
    assert!(
        result.outputs.len() == 1
            && result.outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success),
        "publish failed"
    );
    result.witness.ensure_no_extra().expect("witness closure");
    let public = bcs::to_bytes(&(
        b"ranvier/lab-publish-size/v1".to_vec(),
        root_bytes,
        version,
        signed_hash,
        &result.outputs,
        &result.roots,
        result.post_version,
    ))
    .expect("public output");
    sp1_zkvm::io::commit_slice(&public);
}
