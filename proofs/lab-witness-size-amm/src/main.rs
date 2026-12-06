// SPDX-License-Identifier: AGPL-3.0-or-later
//! Source-only research guest. Not a proof, accepted head or production profile.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use aptos_types::{state_store::{state_key::StateKey, TStateView}, transaction::{ExecutionStatus, TransactionStatus}};
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use ranvier_aptos_executor::{
    authenticated_state::{CumulativeOverlay, WitnessState, MAX_WITNESS_BYTES},
    lab_minimal_amm_observation::observe,
    lab_publish_batch::{execute_on_assumed_witness, LabBatchContext, StrictOverridePins},
};
use serde::{Deserialize, Serialize};

/// The operator must independently pin these exact bytes outside the guest.
/// They are public inputs, not evidence of accepted-chain provenance.
#[derive(Serialize, Deserialize)]
struct Case {
    root: [u8; 32],
    version: u64,
    signed_sha3: [u8; 32],
    signed_len: u64,
    blob_bytes: u64,
    outputs_sha3: [u8; 32],
    roots: [[u8; 32]; 2],
    publisher: [u8; 32],
    caller: [u8; 32],
    pool_sha3: [u8; 32],
}

// Check the one-field Blob length prefix and first byte. This does not
// independently examine every payload byte; the native capture does that.
fn check_blob_bytes(bytes: &[u8], expected: u64) {
    let mut remaining = expected;
    let mut prefix = [0u8; 10];
    let mut len = 0;
    loop {
        let mut byte = (remaining & 0x7f) as u8;
        remaining >>= 7;
        if remaining != 0 { byte |= 0x80; }
        prefix[len] = byte;
        len += 1;
        if remaining == 0 { break; }
    }
    let total = len.checked_add(usize::try_from(expected).expect("blob size")).expect("blob overflow");
    assert_eq!(bytes.len(), total, "blob length");
    assert_eq!(&bytes[..len], &prefix[..len], "blob length prefix");
    assert_eq!(bytes[len], 7, "blob content");
}

pub fn main() {
    let case_bytes = sp1_zkvm::io::read_vec();
    let witness_bytes = sp1_zkvm::io::read_vec();
    let signed = sp1_zkvm::io::read_vec();
    // SP1 read_vec allocates before these checks; the host must cap inputs.
    // The Case BCS format contains eight fixed 32-byte arrays and three u64s.
    assert_eq!(case_bytes.len(), 8 * 32 + 3 * 8, "invalid case length");
    let case: Case = bcs::from_bytes(&case_bytes).expect("invalid case BCS");
    assert_eq!(bcs::to_bytes(&case).expect("case BCS"), case_bytes, "noncanonical case");
    assert!(case.blob_bytes > 0 && witness_bytes.len() <= MAX_WITNESS_BYTES, "invalid input");
    assert_eq!(u64::try_from(signed.len()).expect("signed length"), case.signed_len);
    assert_eq!(*HashValue::sha3_256_of(&signed).as_ref(), case.signed_sha3, "signed pin");

    let root = HashValue::new(case.root);
    let context = LabBatchContext {
        expected_chain_id: 4,
        fixed_features_bcs: include_bytes!("../pins/features.bcs").to_vec(),
        fixed_gas_v2_bcs: include_bytes!("../pins/gas-v2.bcs").to_vec(),
        fixed_gas_v1_bcs: None,
        override_pins: StrictOverridePins {
            enable_enum_option: true,
            enable_framework_for_option: true,
            option_builtin_hash: *HashValue::from_hex("4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae").unwrap().as_ref(),
            mem_builtin_hash: *HashValue::from_hex("2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea").unwrap().as_ref(),
        },
        max_transactions: 2,
        max_signed_bytes: signed.len(),
        max_gas_per_block: 100_000_000,
    };
    let witness = WitnessState::new(root, case.version, &witness_bytes).expect("witness");
    let result = execute_on_assumed_witness(&context, root, case.version, &witness, &signed)
        .expect("scoped lab execution");
    assert_eq!(result.post_version, case.version.checked_add(2).expect("version overflow"));
    assert_eq!(result.outputs.len(), 2);
    assert!(result.outputs.iter().all(|out| matches!(out.status(),
        TransactionStatus::Keep(ExecutionStatus::Success))), "non-success output");
    let outputs_bcs = bcs::to_bytes(&result.outputs).expect("outputs BCS");
    assert_eq!(*HashValue::sha3_256_of(&outputs_bcs).as_ref(), case.outputs_sha3, "outputs pin");
    assert_eq!(result.roots, vec![HashValue::new(case.roots[0]), HashValue::new(case.roots[1])]);
    let publisher = AccountAddress::new(case.publisher);
    let blob_tag: StructTag = format!("{}::read_probe::Blob", publisher.to_hex_literal())
        .parse().expect("blob tag");
    let blob_key = StateKey::resource(&publisher, &blob_tag).expect("blob key");
    // This is the aggregate attempt read set, not a transaction-indexed trace.
    assert!(result.witness.accessed_keys().expect("read set").contains(&blob_key),
        "aggregate execution did not read blob");
    let blob = result.witness.get_state_value(&blob_key).expect("blob lookup").expect("blob missing");
    check_blob_bytes(blob.bytes(), case.blob_bytes);
    let mut overlay = CumulativeOverlay::new(&result.witness);
    let observation = observe(
        &mut overlay, &result.outputs, publisher,
        AccountAddress::new(case.caller), HashValue::new(case.pool_sha3),
        |state, output| state.apply(output),
    ).expect("minimal AMM observation");
    let public = bcs::to_bytes(&(
        b"ranvier/lab-witness-size-amm/v1".to_vec(), case_bytes,
        outputs_bcs, result.roots.iter().map(|r| r.as_ref().to_vec()).collect::<Vec<_>>(),
        observation,
    )).expect("public BCS");
    result.witness.ensure_no_extra().expect("witness closure");
    sp1_zkvm::io::commit_slice(&public);
}
