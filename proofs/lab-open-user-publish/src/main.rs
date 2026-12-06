// SPDX-License-Identifier: AGPL-3.0-or-later
//! SOURCE ONLY: no proof, finality, or production authority. The scoped publish
//! path is unqualified for this fixture; no successful guest run is claimed.
#![no_main]
#[cfg(all(target_os = "zkvm", target_arch = "riscv64"))]
core::arch::global_asm!(include_str!("../../chain184-settlement-draft/src/memcmp.s"));
sp1_zkvm::entrypoint!(main);

use aptos_crypto::HashValue;
use aptos_types::transaction::{
    ExecutionStatus, SignedTransaction, TransactionPayload, TransactionStatus,
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    authenticated_state::{CumulativeOverlay, WitnessState},
    lab_amm_observation::{check_swap, observe, AMM_FIXTURE_VIEW_GAS},
    lab_publish_batch::{execute_on_assumed_witness, LabBatchContext, StrictOverridePins},
};

pub fn main() {
    // These fixture constants are diagnostic assumptions, not a genesis anchor.
    let root =
        HashValue::from_hex("19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9")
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
        fixed_features_bcs: include_bytes!("../pins/features-no-delayed.bcs").to_vec(),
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
        max_transactions: 24,
        max_signed_bytes: 171_820,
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
        context.max_signed_bytes as u64,
        context.max_gas_per_block,
        context.override_pins.enable_enum_option,
        context.override_pins.enable_framework_for_option,
        context.override_pins.option_builtin_hash,
        context.override_pins.mem_builtin_hash,
    ))
    .expect("profile BCS");
    let profile_digest = HashValue::sha3_256_of(&profile);
    let witness = WitnessState::new(root, 2, &witness_bytes).expect("witness");
    let result = execute_on_assumed_witness(&context, root, 2, &witness, &signed_bcs)
        .expect("diagnostic scoped batch");
    assert_eq!(result.outputs.len(), 24, "fixture count");
    assert!(
        result.outputs.iter().all(|output| matches!(
            output.status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        )),
        "fixture transaction did not succeed"
    );
    let output_bcs = bcs::to_bytes(&result.outputs).expect("output BCS");
    assert_eq!(
        HashValue::sha3_256_of(&output_bcs),
        HashValue::from_hex("ec0a67f06e3213ee03a229bed57a6582dfd58ebeae63a95c87693c98f07e8316")
            .unwrap(),
        "native output mismatch"
    );
    assert_eq!(result.roots.len(), 24, "root count");
    assert_eq!(
        *result.roots.last().unwrap(),
        HashValue::from_hex("7270f288c042461231af7401e25df315d0168d1273ce2f60e6c8e6da6c7ea5a3")
            .unwrap(),
        "native final root mismatch"
    );
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042"
            .parse()
            .unwrap();
    let caller: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718"
            .parse()
            .unwrap();
    assert_ne!(publisher, caller, "fixture identities");
    let txns: Vec<SignedTransaction> = bcs::from_bytes(&signed_bcs).expect("signed fixture");
    let (mut swaps, mut versions) = (Vec::new(), Vec::new());
    for (i, tx) in txns.iter().enumerate() {
        if tx.sender() != caller {
            continue;
        }
        let TransactionPayload::EntryFunction(entry) = tx.payload() else {
            continue;
        };
        if *entry.module().address() != publisher || entry.module().name().as_str() != "fixture" {
            continue;
        }
        match entry.function().as_str() {
            "swap" => {
                assert!(entry.ty_args().is_empty() && entry.args().is_empty());
                swaps.push(i);
            }
            "assert_pool_version" => {
                assert!(entry.ty_args().is_empty() && entry.args().len() == 1);
                versions.push((
                    i,
                    bcs::from_bytes::<u64>(&entry.args()[0]).expect("version argument"),
                ));
            }
            _ => (),
        }
    }
    assert!(
        swaps.len() == 2
            && versions.len() == 2
            && versions[0].1 == 1
            && versions[1].1 == 2
            && swaps[0] < versions[0].0
            && versions[0].0 < versions[1].0
            && versions[1].0 < swaps[1]
            && swaps[1] < result.outputs.len(),
        "invalid observation positions"
    );
    let mut overlay = CumulativeOverlay::new(&result.witness);
    let (observations, probe, pool_hashes) = observe(
        &mut overlay,
        &result.outputs,
        [swaps[0], swaps[1]],
        [versions[0].0, versions[1].0],
        publisher,
        caller,
        AMM_FIXTURE_VIEW_GAS,
        |state, output| state.apply(output),
    )
    .expect("AMM observations");
    assert_eq!(observations.len(), 2, "swap observation count");
    for (before, after) in &observations {
        assert!(before.0.len() == 5 && after.0.len() == 5, "snapshot arity");
        check_swap(before, after).expect("swap effects");
    }
    assert_eq!(
        observations[0].0 .0[0], observations[1].0 .0[0],
        "pool identity changed"
    );
    assert_eq!(
        pool_hashes,
        vec![
            HashValue::from_hex("2f9016943eac48dd3daaf8e54ce25bfa8b4fb9db280d890e79fb90e8e88c9a19")
                .unwrap(),
            HashValue::from_hex("bbb29375b3c756c077ecfbaac2c9881116155d1b61cfeec0ffa2e8a3f117c951")
                .unwrap(),
        ],
        "pool module pins"
    );
    let probe = probe.expect("missing upgraded probe");
    assert_eq!(
        HashValue::sha3_256_of(probe.bytes()),
        HashValue::from_hex("9f2068cae2d2dea031ee994ef05f2b8ccf169a06126a0c63b1245e05fbfedffe")
            .unwrap(),
        "upgrade probe pin"
    );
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
        observations,
        pool_hashes
            .iter()
            .map(|hash| hash.as_ref().to_vec())
            .collect::<Vec<_>>(),
        HashValue::sha3_256_of(probe.bytes()).as_ref().to_vec(),
    ))
    .expect("lab result BCS");
    // Closure must be enforced after every output and observation postcheck.
    result.witness.ensure_no_extra().expect("witness closure");
    sp1_zkvm::io::commit_slice(&public);
}
