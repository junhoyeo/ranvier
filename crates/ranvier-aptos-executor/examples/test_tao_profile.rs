//! Inspect a materialized native test genesis; never installs or trusts it.
use anyhow::{Context, Result};
use ranvier_aptos_executor::wire::decode_snapshot;
use std::{env, fs};

fn main() -> Result<()> {
    let path = env::args_os()
        .nth(1)
        .context("usage: test_tao_profile PARENT.bcs")?;
    let state = decode_snapshot(&fs::read(path)?)?;
    let spec = state
        .test_tao
        .context("not a Ranvier test TaoCoin parent")?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "execution_spec": spec, "domain": spec.ledger_domain(), "chain_id": state.chain_id,
            "parent_version": state.version, "parent_root": state.root
        }))?
    );
    Ok(())
}
