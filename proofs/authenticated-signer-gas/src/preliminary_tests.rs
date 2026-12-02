use super::*;
use ranvier_signed_account_precheck::precheck_signed_script;

const ROOT: &[u8; 32] =
    include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
const SIGNED: &[u8] = include_bytes!("../../signed-account-precheck/fixtures/agent_pay.signed.bcs");
const ACCOUNT: &[u8] = include_bytes!("../../authenticated-module-read/fixture/account-read.bcs");
const SCHEDULE: &[u8] = include_bytes!("../fixture/gas-schedule-v2-read.bcs");
const APPROVED: &[u8] = include_bytes!("../fixture/approved-execution-hashes-read.bcs");

#[test]
fn native_b_alt_metadata_and_minimum() {
    let tx = precheck_signed_script(ROOT, SIGNED, ACCOUNT).unwrap();
    let report = check_legacy_preliminary_gas(&tx, SCHEDULE, APPROVED).unwrap();
    assert_eq!(
        report,
        PreliminaryGas {
            gas_feature_version: 43,
            raw_transaction_size: 477,
            max_gas_amount: 500_000,
            gas_unit_price: 100,
            minimum_gas_units: 3,
        }
    );
    assert!(check_legacy_preliminary_gas(&tx, APPROVED, SCHEDULE).is_err());
}
