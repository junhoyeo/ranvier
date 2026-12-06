// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE ONLY: local test profile; no proof, accepted head or authority.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use aptos_types::transaction::{ExecutionStatus, TransactionStatus};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    authenticated_state::{CumulativeOverlay, WitnessState, MAX_WITNESS_BYTES},
    lab_minimal_amm_observation::observe,
    lab_publish_batch::{execute_on_assumed_witness, LabBatchContext, StrictOverridePins},
};

pub fn main() {
    let root =
        HashValue::from_hex("e02732facb80ae76b71db22689fdb4e35a5633d112e24d4204941ec7f0806c67")
            .unwrap();
    let signed_digest =
        HashValue::from_hex("9f3def65a481abef4b756da6318809ae45cdd15dd106378a8c8e6b8fd071fc0c")
            .unwrap();
    let witness_bytes = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    // Prover-controlled SP1 read_vec allocates before these checks; host
    // pre-proof size limits are required independently.
    assert!(
        witness_bytes.len() <= MAX_WITNESS_BYTES && signed.len() == 9359,
        "input length"
    );
    assert_eq!(
        HashValue::sha3_256_of(&signed),
        signed_digest,
        "signed fixture mismatch"
    );
    let context = LabBatchContext {
        expected_chain_id: 4,
        fixed_features_bcs: include_bytes!("../pins/features.bcs").to_vec(),
        fixed_gas_v2_bcs: include_bytes!("../pins/gas-v2.bcs").to_vec(),
        fixed_gas_v1_bcs: None,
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
        max_transactions: 2,
        max_signed_bytes: 9359,
        max_gas_per_block: 100_000_000,
    };
    let profile = bcs::to_bytes(&(
        b"ranvier/lab-minimal-amm/profile/v1".to_vec(),
        root.as_ref().to_vec(),
        9u64,
        context.expected_chain_id,
        context.fixed_features_bcs.clone(),
        context.fixed_gas_v2_bcs.clone(),
        context.fixed_gas_v1_bcs.clone(),
        context.max_transactions as u64,
        context.max_signed_bytes as u64,
        context.max_gas_per_block,
        context.override_pins.enable_enum_option,
        context.override_pins.enable_framework_for_option,
        context.override_pins.option_builtin_hash,
        context.override_pins.mem_builtin_hash,
    ))
    .expect("profile");
    let profile_digest = HashValue::sha3_256_of(&profile);
    let witness = WitnessState::new(root, 9, &witness_bytes).expect("witness");
    let result = execute_on_assumed_witness(&context, root, 9, &witness, &signed)
        .expect("scoped lab execution");
    assert_eq!(result.post_version, 11, "post version");
    assert_eq!(result.outputs.len(), 2, "output count");
    assert!(
        result.outputs.iter().all(|out| matches!(
            out.status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        )),
        "non-success output"
    );
    let outputs_bcs = bcs::to_bytes(&result.outputs).expect("outputs BCS");
    assert_eq!(
        HashValue::sha3_256_of(&outputs_bcs),
        HashValue::from_hex("4c415e42f9f3428500de46954683c6972c236ab6b8e5040d477b2b9940667684")
            .unwrap(),
        "native output mismatch"
    );
    assert_eq!(
        result.roots,
        vec![
            HashValue::from_hex("710374fd3a170799d7787716e80f518e05ad4097c05e88677d5674adecf2be07")
                .unwrap(),
            HashValue::from_hex("4d4560e048f7c3916ee70fcab80c2a9cbfb0e51032021ed54a09a270cc241432")
                .unwrap(),
        ],
        "native root mismatch"
    );
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042"
            .parse()
            .unwrap();
    let caller: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718"
            .parse()
            .unwrap();
    let pool_hash =
        HashValue::from_hex("b73c53dc5d6cd735a436ccae5b6d576bcdf28dc2d2705248ad8fa2b244c21aee")
            .unwrap();
    let mut overlay = CumulativeOverlay::new(&result.witness);
    let observation = observe(
        &mut overlay,
        &result.outputs,
        publisher,
        caller,
        pool_hash,
        |state, output| state.apply(output),
    )
    .expect("minimal AMM observation");
    let roots: Vec<(Vec<u8>, u64)> = result
        .roots
        .iter()
        .enumerate()
        .map(|(i, root)| (root.as_ref().to_vec(), 10 + u64::try_from(i).unwrap()))
        .collect();
    let public = bcs::to_bytes(&(
        b"ranvier/lab-minimal-amm/v1".to_vec(),
        root.as_ref().to_vec(),
        9u64,
        signed_digest.as_ref().to_vec(),
        profile_digest.as_ref().to_vec(),
        outputs_bcs,
        roots,
        observation,
    ))
    .expect("public BCS");
    result.witness.ensure_no_extra().expect("witness closure");
    sp1_zkvm::io::commit_slice(&public);
}
