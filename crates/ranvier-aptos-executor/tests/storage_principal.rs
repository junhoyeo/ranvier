use anyhow::Result;
use std::{env, fs, path::PathBuf};

#[test]
#[ignore = "requires the independently generated signed native export with --refund"]
fn principal_is_derived_from_each_canonical_write() -> Result<()> {
    let dir = PathBuf::from(env::var("RANVIER_TAO_FIXTURES")?);
    let expected: serde_json::Value = serde_json::from_str(include_str!(
        "../../../fixtures/tao-sponsored/storage-principal.json"
    ))?;
    for (name, p, b, o) in [
        ("setup", "genesis.bcs", "setup.bcs", "setup.outputs.bcs"),
        ("payment", "parent.bcs", "batch.bcs", "outputs.bcs"),
        (
            "refund",
            "final.bcs",
            "refund/batch.bcs",
            "refund/outputs.bcs",
        ),
    ] {
        let (transition, rows) = ranvier_aptos_executor::wire::observe_test_storage_fees(
            &fs::read(dir.join(p))?,
            &fs::read(dir.join(b))?,
        )?;
        assert_eq!(transition.outputs_bcs, fs::read(dir.join(o))?);
        for row in &rows {
            let principal = &row.principal;
            let added = principal.slot.added_rao + principal.bytes.added_rao;
            let removed = principal.slot.removed_rao + principal.bytes.removed_rao;
            assert_eq!(added, u128::from(row.storage_fee_rao));
            assert_eq!(removed, u128::from(row.storage_refund_rao));
            assert!(added <= row.gross_charge_rao);
        }
        assert_eq!(
            serde_json::json!({"charges":rows,"parent_root":transition.parent_root,"final_root":transition.final_root,"outputs_digest":transition.outputs_digest}),
            expected[name]
        );
    }
    Ok(())
}
