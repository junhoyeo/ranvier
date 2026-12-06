// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE ONLY: no proof, finality, or production authority. The scoped executor
//! still rejects module writes; this guest cannot yet complete the publish case.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use ranvier_aptos_executor::{
    authenticated_state::WitnessState,
    lab_publish_batch::{execute_on_assumed_witness, LabBatchContext},
};

pub fn main() {
    // These fixture constants are diagnostic assumptions, not a genesis anchor.
    let root =
        HashValue::from_hex("3a437d36ed6a9b9dfd35b983f9026c41bf096ffc75cb60d1ca429cd0be42ce86")
            .expect("fixed root");
    let signed_digest =
        HashValue::from_hex("e92dda86ff523ba9906055712dd2eb0ac17f03486ca45a2750256e8118952997")
            .expect("fixed transaction digest");
    let witness_bytes = sp1_zkvm::io::read_vec();
    let signed_bcs = sp1_zkvm::io::read_vec();
    // SP1 read_vec allocates before these checks; inputs are not adversarially bounded.
    assert!(
        witness_bytes.len() <= 8 * 1024 * 1024 && signed_bcs.len() == 171_820,
        "invalid fixture input length"
    );
    assert_eq!(
        HashValue::sha3_256_of(&signed_bcs),
        signed_digest,
        "wrong signed fixture"
    );
    let context = LabBatchContext {
        expected_chain_id: 4,
        fixed_features_bcs: include_bytes!("../pins/features.bcs").to_vec(),
        fixed_gas_v2_bcs: include_bytes!("../pins/gas-v2.bcs").to_vec(),
        fixed_gas_v1_bcs: None,
        max_transactions: 24,
        max_gas_per_block: 100_000_000,
    };
    let profile = bcs::to_bytes(&(
        b"ranvier/lab-open-user-publish/profile/v1".to_vec(),
        root.as_ref().to_vec(),
        2u64,
        context.expected_chain_id,
        context.fixed_features_bcs.clone(),
        context.fixed_gas_v2_bcs.clone(),
        context.fixed_gas_v1_bcs.clone(),
        context.max_transactions as u64,
        context.max_gas_per_block,
    ))
    .expect("profile BCS");
    let profile_digest = HashValue::sha3_256_of(&profile);
    let witness = WitnessState::new(root, 2, &witness_bytes).expect("witness");
    let result = execute_on_assumed_witness(&context, root, 2, &witness, &signed_bcs)
        .expect("diagnostic scoped batch");
    assert_eq!(result.outputs.len(), 24, "fixture count");
    let output_bcs = bcs::to_bytes(&result.outputs).expect("output BCS");
    let roots_and_versions: Vec<(Vec<u8>, u64)> = result
        .roots
        .iter()
        .enumerate()
        .map(|(i, root)| (root.as_ref().to_vec(), 3 + u64::try_from(i).expect("index")))
        .collect();
    let public = bcs::to_bytes(&(
        b"ranvier/lab-open-user-publish/v1".to_vec(),
        root.as_ref().to_vec(),
        2u64,
        signed_digest.as_ref().to_vec(),
        profile_digest.as_ref().to_vec(),
        output_bcs,
        roots_and_versions,
    ))
    .expect("lab result BCS");
    // Closure must be enforced after every output and observation postcheck.
    witness.ensure_no_extra().expect("witness closure");
    sp1_zkvm::io::commit_slice(&public);
}
