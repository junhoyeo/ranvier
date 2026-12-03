//! Builds a local TEST ReleaseBundle with the same compiler and package format as vm-genesis.
use anyhow::{Context, Result};
use aptos_framework::{BuildOptions, BuiltPackage, ReleaseBundle, ReleasePackage, ReleaseTarget};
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
    ReleaseBundle::new(packages, vec![]).write(out.join("ranvier-test.mrb"))?;
    Ok(())
}
