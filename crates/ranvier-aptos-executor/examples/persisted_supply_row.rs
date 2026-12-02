//! Native pre/post proofs for the actual V1 supply table row selected by CoinInfo.
#[allow(dead_code)]
#[path = "read_witness/lookup.rs"]
mod lookup;
use anyhow::{ensure, Context, Result};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_types::{
    account_config::CoinInfoResource,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
    write_set::TransactionWrite,
    AptosCoinType,
};
use move_core_types::account_address::AccountAddress;
use ranvier_aptos_executor::{
    apply_outputs,
    wire::{decode_snapshot, encode_batch, encode_parent, execute_native},
    StateSnapshot,
};
use ranvier_core::Mode;
use std::{env, fs, path::Path};

fn export(dir: &Path, label: &str, parent: &str, root: &str, key: &StateKey) -> Result<StateValue> {
    let (v, proof) = lookup::lookup(parent, root, key.clone())?;
    let v = v.context("expected included table row")?;
    let root = HashValue::from_hex(root)?;
    let canonical = bcs::to_bytes(&v)?;
    fs::write(dir.join(format!("{label}.root")), root.as_ref())?;
    fs::write(
        dir.join(format!("{label}.witness")),
        bcs::to_bytes(&(&canonical, &proof))?,
    )?;
    fs::write(
        dir.join(format!("{label}.public")),
        bcs::to_bytes(&(
            b"RVSTBL01",
            *root.as_ref(),
            key.encoded(),
            key.hash(),
            v.hash(),
            &v,
        ))?,
    )?;
    println!(
        "{label}: root={root:x} key_hash={:x} value_hash={:x} persisted_bcs={} metadata={:?}",
        key.hash(),
        v.hash(),
        ranvier_core::sha256::hex(&canonical),
        v.metadata()
    );
    Ok(v)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [parent, root, signed, out] = args.as_slice() else {
        anyhow::bail!("usage: persisted_supply_row AFTER_A ROOT SIGNED_B_ALT NEW_DIRECTORY")
    };
    let dir = Path::new(out);
    fs::create_dir(dir)?;
    let parent_bytes = fs::read(parent)?;
    let rows = decode_snapshot(&parent_bytes)?;
    ensure!(
        rows.version == 9 && rows.chain_id == 4 && rows.root == *root,
        "wrong local fixture"
    );
    let tx: SignedTransaction = bcs::from_bytes(&fs::read(signed)?)?;
    tx.verify_signature()?;
    let mut values = StateSnapshot::new();
    for (k, v) in rows.entries {
        values.insert(bcs::from_bytes(&k)?, bcs::from_bytes(&v)?);
    }
    let info: CoinInfoResource<AptosCoinType> = bcs::from_bytes(
        values[&StateKey::resource_typed::<CoinInfoResource<AptosCoinType>>(&AccountAddress::ONE)?]
            .bytes(),
    )?;
    let key = info.supply_aggregator_state_key();
    let StateKeyInner::TableItem {
        handle,
        key: raw_key,
    } = key.inner()
    else {
        anyhow::bail!("supply is not a table row")
    };
    fs::write(dir.join("handle.bcs"), bcs::to_bytes(handle)?)?;
    fs::write(dir.join("key.bin"), raw_key)?;
    export(dir, "before", parent, root, &key)?;
    let batch = encode_batch(
        rows.version,
        HashValue::from_hex(root)?,
        rows.chain_id,
        &[tx],
    )?;
    let full = execute_native(&parent_bytes, &batch, Mode::SequentialOnly, 1)?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&full.outputs_bcs)?;
    ensure!(
        outputs.len() == 1
            && outputs[0].status() == &TransactionStatus::Keep(ExecutionStatus::Success)
    );
    let op = outputs[0]
        .write_set()
        .as_v0()
        .get(&key)
        .context("missing native supply write")?;
    let after = op.as_state_value().context("deleted supply")?;
    fs::write(dir.join("native-output.bcs"), full.outputs_bcs)?;
    apply_outputs(&mut values, &outputs);
    let path = dir.join("after.bcs");
    fs::write(&path, encode_parent(rows.version + 1, values)?)?;
    ensure!(
        export(
            dir,
            "after",
            path.to_str().context("path")?,
            &full.final_root,
            &key
        )? == after
    );
    Ok(())
}
