//! Compile-only reproducibility check. No state, issuance, execution or proof.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use std::{env, fs, path::PathBuf};

const PUBLISHER: &str = "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042";
const SOURCE_SHA3: &str = "f277259465ddc45d944acd8b8c4982b5531de11c84ab4882ced1ef4aad703790";
const EXPECTED_BYTECODE_SHA3: &str =
    "f4ba4337d0db0949c0e44867ebc3d93edc3bc8fff6a0ab1e06a56dd2d0f5ee50";

fn main() -> Result<()> {
    let args = env::args().skip(1).map(PathBuf::from).collect::<Vec<_>>();
    let [framework, expected_file, expected_metadata_file, output] = args.as_slice() else {
        anyhow::bail!(
            "usage: v3_refund_compile_check ISOLATED_FRAMEWORK_DIR CLI_BYTECODE CLI_METADATA NEW_OUTPUT_DIR"
        );
    };
    for (name, expected) in [
        (
            "transaction_fee.move",
            "787c67227677067f7e42510533db3904db05446245aba39bb3b713e68a1e6b58",
        ),
        (
            "transaction_validation.move",
            "2968a92350abef05b78f31b88e844cb1fc2bedfd9036b61b9690d343c3c16311",
        ),
    ] {
        let source = fs::read(framework.join("aptos-framework/sources").join(name))?;
        ensure!(
            format!("{:x}", HashValue::sha3_256_of(&source)) == expected,
            "framework source mismatch: {name}"
        );
    }
    let source = include_bytes!("../../../fixtures/v3-storage-refund/sources/refund_slot.move");
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(source)) == SOURCE_SHA3,
        "fixture source mismatch"
    );
    let expected = fs::read(expected_file)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&expected)) == EXPECTED_BYTECODE_SHA3,
        "unexpected CLI bytecode"
    );
    let expected_metadata = fs::read(expected_metadata_file)?;
    let parsed: aptos_framework::natives::code::PackageMetadata =
        bcs::from_bytes(&expected_metadata)?;
    ensure!(
        bcs::to_bytes(&parsed)? == expected_metadata,
        "noncanonical CLI metadata"
    );
    let package = framework.join("v3-refund-diagnostic-package");
    fs::create_dir(&package)?;
    fs::create_dir(package.join("sources"))?;
    fs::write(package.join("sources/refund_slot.move"), source)?;
    fs::write(package.join("Move.toml"), format!("[package]\nname = \"V3StorageRefundDiagnostic\"\nversion = \"0.0.0\"\n\n[addresses]\nranvier = \"{PUBLISHER}\"\n\n[dependencies]\nRanvierFramework = {{ local = \"../aptos-framework\" }}\n"))?;
    let built = aptos_framework::BuiltPackage::build(
        package,
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..Default::default()
        },
    )?;
    let publisher: AccountAddress = PUBLISHER.parse()?;
    let module = ModuleId::new(publisher, Identifier::new("refund_slot")?);
    let code = built.extract_code();
    ensure!(
        code.len() == 1
            && built.modules().count() == 1
            && built.modules().next().context("missing module")?.self_id() == module,
        "unexpected module set"
    );
    let metadata = bcs::to_bytes(&built.extract_metadata()?)?;
    fs::create_dir(output)?;
    fs::write(output.join("refund_slot-unverified.mv"), &code[0])?;
    fs::write(output.join("package-metadata-unverified.bcs"), &metadata)?;
    let digest = format!("{:x}", HashValue::sha3_256_of(&code[0]));
    println!("fixture source sha3={SOURCE_SHA3}");
    println!("Rust BuiltPackage module sha3={digest}");
    println!("CLI module sha3={EXPECTED_BYTECODE_SHA3}");
    ensure!(
        code[0] == expected,
        "Rust BuiltPackage and CLI bytecode differ"
    );
    println!(
        "Rust BuiltPackage metadata sha3={:x}",
        HashValue::sha3_256_of(&metadata)
    );
    println!(
        "CLI metadata sha3={:x}",
        HashValue::sha3_256_of(&expected_metadata)
    );
    ensure!(
        metadata == expected_metadata,
        "Rust BuiltPackage and CLI package metadata differ"
    );
    fs::write(output.join("refund_slot.mv"), &code[0])?;
    fs::write(output.join("package-metadata.bcs"), &metadata)?;
    println!("bytecode and package metadata equality verified; no runtime executed");
    Ok(())
}
