// SPDX-License-Identifier: AGPL-3.0-or-later
//! Build an ordered, experimental chain-184 v3 release bundle.
use anyhow::{ensure, Context, Result};
use aptos_framework::{
    natives::code::UpgradePolicy, BuildOptions, BuiltPackage, ReleaseBundle, ReleasePackage,
    ReleaseTarget,
};
use std::path::PathBuf;

fn main() -> Result<()> {
    let out = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .context("expected materialized directory")?,
    );
    let mut packages = vec![];
    for (name, _, latest) in ReleaseTarget::Head.packages() {
        let options = BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..BuildOptions::default()
        };
        let built = BuiltPackage::build(
            out.join("aptos-move/framework").join(name),
            if latest {
                options.set_latest_language()
            } else {
                options
            },
        )?;
        packages.push(ReleasePackage::new(built)?);
    }
    let built = BuiltPackage::build(
        out.join("exit-recipient"),
        BuildOptions {
            skip_fetch_latest_git_deps: true,
            ..BuildOptions::default()
        },
    )?;
    let mut package = ReleasePackage::new(built)?;
    package.package_metadata_mut().upgrade_policy = UpgradePolicy::immutable();
    let modules = package.sorted_code_and_modules();
    ensure!(
        modules.len() == 1 && modules[0].1.self_id() == "0xa11ce::exit_recipient".parse()?,
        "unexpected exit recipient module"
    );
    packages.push(package);
    ReleaseBundle::new(packages, vec![]).write(out.join("ranvier-chain184-v3.mrb"))?;
    Ok(())
}
