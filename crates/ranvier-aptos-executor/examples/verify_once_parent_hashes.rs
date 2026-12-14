// SPDX-License-Identifier: AGPL-3.0-or-later
//! Export hashes of module rows authenticated by a supplied parent root.
use aptos_crypto::HashValue;
use ranvier_aptos_executor::authenticated_state::WitnessState;
fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let root = HashValue::from_hex(
        args.next()
            .ok_or_else(|| anyhow::anyhow!("ROOT VERSION WITNESS"))?,
    )?;
    let version: u64 = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing version"))?
        .parse()?;
    let bytes = std::fs::read(
        args.next()
            .ok_or_else(|| anyhow::anyhow!("missing witness"))?,
    )?;
    let witness = WitnessState::new(root, version, &bytes)?;
    for (id, hash) in witness.authenticated_module_rows() {
        println!("{} {}", id, HashValue::new(hash).to_hex());
    }
    Ok(())
}
