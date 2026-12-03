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
    Ok(())
}
