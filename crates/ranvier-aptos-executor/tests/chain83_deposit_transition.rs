use anyhow::Result;
use ranvier_aptos_executor::wire::execute_chain83_genesis_deposits;
use ranvier_core::tao_deposit_witness::DepositWitness;
use std::{env, fs};

const RECORDS: &[u8] = include_bytes!("../../../fixtures/chain83-deposit-witness/witness-v1.bcs");
const EXPECTED: &[u8] =
    include_bytes!("../../../fixtures/chain83-deposit-witness/expected-public-v1.bin");

#[test]
fn reject_bad_suffix_before_applying_it() {
    let mut w = DepositWitness::decode(RECORDS).unwrap();
    w.records[0].move_receiver[0] ^= 1;
    let err = execute_chain83_genesis_deposits(&[], &w.encode()).unwrap_err();
    assert!(err.to_string().contains("suffix/end"));
}

#[test]
#[ignore = "requires the separately materialized, pinned chain-83 genesis snapshot"]
fn execution_reproduces_independent_native_public_values() -> Result<()> {
    let parent = fs::read(env::var("RANVIER_CHAIN83_GENESIS_SNAPSHOT")?)?;
    let result = execute_chain83_genesis_deposits(&parent, RECORDS)?;
    assert_eq!(result.encode(), EXPECTED);
    assert_eq!(result.post_version, 2);
    assert_eq!(result.post_total_supply, 1_000_100_000);
    // For the one-deposit window, reconstruct its reference state using the independently
    // captured first native transaction output, not the guest's post-state or expected file.
    #[derive(serde::Deserialize)]
    struct Snapshot([u8; 8], u64, ranvier_aptos_executor::StateSnapshot);
    let Snapshot(tag, version, mut reference) = bcs::from_bytes(&parent)?;
    assert_eq!(&tag, b"RVAPAR01");
    assert_eq!(version, 0);
    let outputs: Vec<aptos_types::transaction::TransactionOutput> = bcs::from_bytes(
        include_bytes!("../../../fixtures/taocoin-combined-local-observations/deposit-outputs.bcs"),
    )?;
    assert_eq!(outputs.len(), 2);
    let first = &outputs[..1];
    ranvier_aptos_executor::apply_outputs(&mut reference, first);
    let mut w = DepositWitness::decode(RECORDS).unwrap();
    w.records.truncate(1);
    w.end = w.fold().unwrap();
    let one = execute_chain83_genesis_deposits(&parent, &w.encode())?;
    assert_eq!(one.post_version, 1);
    assert_eq!(one.post_total_supply, 100_000);
    assert_eq!(
        one.post_state_root,
        *ranvier_aptos_executor::state_commitment(&reference)?.as_ref()
    );
    assert_eq!(
        one.outputs_sha3,
        *aptos_crypto::HashValue::sha3_256_of(&bcs::to_bytes(first)?).as_ref()
    );
    println!(
        "prefix-one root={} outputs={} public_sha256={}",
        ranvier_core::sha256::hex(&one.post_state_root),
        ranvier_core::sha256::hex(&one.outputs_sha3),
        ranvier_core::sha256::sha256_hex(&one.encode())
    );
    Ok(())
}
