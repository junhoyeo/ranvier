use super::*;
use move_core_types::vm_status::StatusCode;
use move_vm_types::gas::NativeGasMeter;
use ranvier_signed_account_precheck::precheck_signed_script;

#[test]
fn actual_meter_starts_capped_and_enforces_native_memory_limit() {
    let root = include_bytes!("../../move-core-session/fixture/payment-loader/parent-root.bin");
    let signed = include_bytes!("../../signed-account-precheck/fixtures/agent_pay.signed.bcs");
    let account = include_bytes!("../../authenticated-module-read/fixture/account-read.bcs");
    let schedule =
        include_bytes!("../../authenticated-signer-gas/fixture/gas-schedule-v2-read.bcs");
    let approved =
        include_bytes!("../../authenticated-signer-gas/fixture/approved-execution-hashes-read.bcs");
    let (features, _, _, _): (&[u8], &[u8], &[u8], &[u8]) = bcs::from_bytes(include_bytes!(
        "../../signer-native-factory/fixture/non-gas-witnesses.bcs"
    ))
    .unwrap();
    let tx = precheck_signed_script(root, signed, account).unwrap();
    let (mut meter, _) = fresh_meter(&tx, schedule, approved, features).unwrap();
    assert_eq!(u64::from(meter.balance()), 60);
    let quota: u64 = meter.vm_gas_params().txn.memory_quota.into();
    meter.use_heap_memory_in_native_context(quota).unwrap();
    assert_eq!(
        meter
            .use_heap_memory_in_native_context(1)
            .unwrap_err()
            .major_status(),
        StatusCode::MEMORY_LIMIT_EXCEEDED
    );
    assert!(fresh_meter(&tx, schedule, approved, schedule).is_err());
}
