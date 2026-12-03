//! Full native replay and fail-closed mutations against the local legacy corpus.
#[allow(dead_code)]
#[path = "../examples/reconcile_fee_fixture.rs"]
mod fixture;

#[test]
#[ignore = "requires the separately generated native --refund fixture"]
fn allocation_matches_ten_native_outputs_and_rejects_corruption() -> anyhow::Result<()> {
    fixture::run(
        std::env::var_os("RANVIER_TAO_FIXTURES")
            .expect("fixture path")
            .into(),
    )
}
