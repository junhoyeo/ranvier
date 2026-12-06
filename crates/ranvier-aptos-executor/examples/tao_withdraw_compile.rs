use anyhow::{bail, Result};
use aptos_gas_schedule::{MiscGasParameters, NativeGasParameters, LATEST_GAS_FEATURE_VERSION};
use aptos_types::on_chain_config::{
    aptos_test_feature_flags_genesis, Features, TimedFeaturesBuilder,
};
use move_cli::base::test::{run_move_unit_tests, UnitTestResult};
use move_unit_test::UnitTestingConfig;
use std::path::PathBuf;

fn main() -> Result<()> {
    let path = PathBuf::from(std::env::args().nth(1).expect("package path"));
    let filter = std::env::args().nth(2);
    aptos_framework::BuiltPackage::build(
        path.clone(),
        aptos_framework::BuildOptions {
            dev: true,
            check_test_code: true,
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    aptos_vm::natives::configure_for_unit_test();
    let natives = aptos_vm::natives::aptos_natives(
        LATEST_GAS_FEATURE_VERSION,
        NativeGasParameters::zeros(),
        MiscGasParameters::zeros(),
        TimedFeaturesBuilder::enable_all().build(),
        Features::default(),
    );
    let config = move_package::BuildConfig {
        test_mode: true,
        full_model_generation: true,
        compiler_config: move_package::CompilerConfig {
            print_errors: true,
            known_attributes: aptos_framework::extended_checks::get_all_attribute_names().clone(),
            ..Default::default()
        },
        ..Default::default()
    };
    let result = run_move_unit_tests(
        &path,
        config,
        UnitTestingConfig {
            filter,
            ..Default::default()
        },
        natives,
        aptos_test_feature_flags_genesis(),
        Some(100_000),
        None,
        false,
        &mut std::io::stdout(),
        true,
    )?;
    if result == UnitTestResult::Failure {
        bail!("Move tests failed");
    }
    Ok(())
}
