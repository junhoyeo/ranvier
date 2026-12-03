//! Run the positive gate with the actual genesis produced by tao_genesis.
use aptos_types::state_store::state_key::StateKey;
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::{profile, wire, StateSnapshot, APTOS_PIN};
use std::{env, fs};

#[test]
fn legacy_domains_and_tags_are_disjoint() {
    assert_eq!(
        profile::ledger_build_id("ranvier-local-ledger-v1").unwrap(),
        APTOS_PIN
    );
    assert!(profile::ledger_build_id("ranvier/test-taocoin/v1/unpinned").is_err());
    assert!(profile::validate_ledger_domain("ranvier/test-taocoin/v1/arbitrary", None).is_err());
    assert!(profile::ledger_build_id("ranvier/candidate-taocoin/v1/unpinned").is_err());
    assert!(
        profile::validate_ledger_domain("ranvier/candidate-taocoin/v1/unpinned", None).is_err()
    );
    assert!(profile::test_tao_spec(&StateSnapshot::new()).is_err());
    assert!(!wire::is_test_tao_batch(b"RVABAT01"));
}

#[test]
#[ignore = "requires a real compiled test TaoCoin genesis and sponsored batch export"]
fn actual_test_genesis_and_sponsored_output_bind_the_spec() -> anyhow::Result<()> {
    let dir = std::path::PathBuf::from(env::var("RANVIER_TAO_FIXTURES")?);
    let genesis = wire::decode_snapshot(&fs::read(dir.join("genesis.bcs"))?)?;
    let rows = genesis
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<anyhow::Result<StateSnapshot>>()?;
    let spec = profile::test_tao_spec(&rows)?;
    assert_eq!(genesis.chain_id, profile::TEST_TAO_CHAIN_ID);
    assert_eq!(spec.gas_decimals, 9);
    assert_eq!(
        profile::ledger_build_id(&spec.ledger_domain())?,
        spec.execution_spec_id
    );
    assert!(profile::validate_ledger_domain("ranvier-local-ledger-v1", Some(&spec)).is_err());
    assert!(profile::validate_ledger_domain(&spec.ledger_domain(), None).is_err());
    let parent = fs::read(dir.join("parent.bcs"))?;
    let batch = fs::read(dir.join("batch.bcs"))?;
    assert!(wire::is_test_tao_batch(&batch));
    let out = wire::execute_native(&parent, &batch, ranvier_core::Mode::BothComparison, 2)?;
    assert_eq!(out.test_tao.as_ref(), Some(&spec));
    assert_eq!(out.outputs_bcs, fs::read(dir.join("outputs.bcs"))?);
    let mut wrong_id = batch.clone();
    let from = wrong_id
        .windows(64)
        .position(|w| w == spec.execution_spec_id.as_bytes())
        .unwrap();
    wrong_id[from] = if wrong_id[from] == b'0' { b'1' } else { b'0' };
    assert!(
        wire::execute_native(&parent, &wrong_id, ranvier_core::Mode::SequentialOnly, 1).is_err()
    );
    let mut wrong_tag = batch;
    wrong_tag[..8].copy_from_slice(b"RVABAT01");
    assert!(
        wire::execute_native(&parent, &wrong_tag, ranvier_core::Mode::SequentialOnly, 1).is_err()
    );
    let mut altered = rows;
    altered.remove(&StateKey::module(&AccountAddress::ONE, ident_str!("coin")));
    assert_ne!(profile::framework_digest(&altered)?, spec.framework_digest);
    assert!(profile::test_tao_spec(&altered).is_err());
    Ok(())
}
