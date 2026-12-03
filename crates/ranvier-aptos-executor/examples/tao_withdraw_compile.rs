use anyhow::Result;
use std::path::PathBuf;
fn main() -> Result<()> {
    let path = PathBuf::from(std::env::args().nth(1).expect("package path"));
    let package = aptos_framework::BuiltPackage::build(
        path,
        aptos_framework::BuildOptions {
            skip_fetch_latest_git_deps: true,
            check_test_code: true,
            ..Default::default()
        },
    )?;
    println!("compiled {} module(s)", package.extract_code().len());
    Ok(())
}
