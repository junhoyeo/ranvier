// SPDX-License-Identifier: AGPL-3.0-or-later
//! Reconstruct the local #252 full-state diagnostic by applying frozen VM outputs.
//! File pins are integrity locks, not externally authenticated chain commitments.
//! This does not independently re-execute transactions or establish chain admission.
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_transaction_simulation::{InMemoryStateStore, SimulationStateStore};
use aptos_types::{
    on_chain_config::{FeatureFlag, Features},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
    write_set::TransactionWrite,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::StructTag,
};
use ranvier_aptos_executor::{
    state_commitment,
    wire::{decode_snapshot, encode_parent},
};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

fn read_pin(dir: &Path, name: &str, digest: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(dir.join(name))?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&bytes)) == digest,
        "{name} pin mismatch"
    );
    Ok(bytes)
}
fn txs(dir: &Path, name: &str, pin: &str) -> Result<Vec<SignedTransaction>> {
    let bytes = read_pin(dir, name, pin)?;
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&bytes)?;
    for tx in &txs {
        tx.clone().check_signature()?;
        ensure!(tx.chain_id().id() == 4, "wrong chain");
    }
    Ok(txs)
}
fn outputs(dir: &Path, name: &str, pin: &str) -> Result<Vec<TransactionOutput>> {
    let bytes = read_pin(dir, name, pin)?;
    let outputs: Vec<TransactionOutput> = bcs::from_bytes(&bytes)?;
    for output in &outputs {
        ensure!(
            output.status() == &TransactionStatus::Keep(ExecutionStatus::Success),
            "unsuccessful output"
        );
    }
    Ok(outputs)
}
fn apply(state: &InMemoryStateStore, outputs: &[TransactionOutput], roots: &[&str]) -> Result<()> {
    ensure!(outputs.len() == roots.len(), "root count mismatch");
    for (out, root) in outputs.iter().zip(roots) {
        state.apply_write_set(out.write_set())?;
        ensure!(
            format!("{:x}", state_commitment(&state.to_btree_map())?) == *root,
            "intermediate root mismatch"
        );
    }
    Ok(())
}
fn entry<'a>(
    tx: &'a SignedTransaction,
    address: AccountAddress,
    module: &str,
    function: &str,
    seq: u64,
) -> Result<&'a aptos_types::transaction::EntryFunction> {
    ensure!(
        tx.sender() == address && tx.sequence_number() == seq,
        "wrong sender/sequence"
    );
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        anyhow::bail!("not an entry function");
    };
    ensure!(
        entry.module().name().as_str() == module && entry.function().as_str() == function,
        "wrong entry function"
    );
    Ok(entry)
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 2,
        "usage: minimal_amm_independent <export-dir> <new-observation-file>"
    );
    let dir = Path::new(&args[0]);
    let setup = read_pin(
        dir,
        "setup-parent.bcs",
        "3e18e5f5c462c7e5bd3b8f1ba66a84bd5c3c9f7116fb40b0754b6db46134fc9d",
    )?;
    let funded = read_pin(
        dir,
        "funded-parent.bcs",
        "1c2e7e9dee1393a6f502688f686af35050a9aa43daa95501f830203f85a6f4da",
    )?;
    let parent = read_pin(
        dir,
        "parent.bcs",
        "122b7f2d456c95da519c8e175546e3d76e33e34b3c35a7226054401c0a1f316b",
    )?;
    let final_parent = read_pin(
        dir,
        "final-parent.bcs",
        "8ca18b6a9774a6309cb39f31ba7122580a0bcfddd088cfef9fb726a73325b643",
    )?;
    let features = read_pin(
        dir,
        "features.bcs",
        "20573a13d25d9d4c14a5123bc441a26d0601c645220abe422000a555c0d6b316",
    )?;
    let setup_txs = txs(
        dir,
        "setup-transactions.bcs",
        "72477e64d286c36311eba6cf2b74b6c27c84609cfe85727d3bde4f0f8253be67",
    )?;
    let setup_outs = outputs(
        dir,
        "setup-outputs.bcs",
        "8ea81e75630dfa432381d61f4ba52aa58bb8f463d54fae7c77e5b78a31e70253",
    )?;
    let prefix_txs = txs(
        dir,
        "prerequisite-transactions.bcs",
        "73ca8c3d364ef736f665ab7196e5c20ee11838778b5a1ed51c3b64ebf9df45b2",
    )?;
    let prefix_outs = outputs(
        dir,
        "prerequisite-outputs.bcs",
        "70e200594f04ea5bcc3f094a01eac244f081ce243e8fbdb3d391fbe80d0776ca",
    )?;
    let txs = txs(
        dir,
        "transactions.bcs",
        "9f3def65a481abef4b756da6318809ae45cdd15dd106378a8c8e6b8fd071fc0c",
    )?;
    let outs = outputs(
        dir,
        "outputs.bcs",
        "4c415e42f9f3428500de46954683c6972c236ab6b8e5040d477b2b9940667684",
    )?;
    ensure!(
        setup_txs.len() == 2 && prefix_txs.len() == 7 && txs.len() == 2 && outs.len() == 2,
        "wrong transaction counts"
    );
    let publisher: AccountAddress =
        "0xad8a90ea7bbda704b0c9e2c8a69d727f9e711d93b9a98968d91cc433f5984042".parse()?;
    let caller: AccountAddress =
        "0xbc32ee337dfdad33665506717850c880865de9d97261bfbe0aea08c2b75c2718".parse()?;
    let faucet: AccountAddress = "0xa11ce".parse()?;
    for (i, recipient) in [publisher, caller].iter().enumerate() {
        let e = entry(&setup_txs[i], faucet, "aptos_account", "transfer", i as u64)?;
        ensure!(
            *e.module().address() == AccountAddress::ONE
                && e.args().len() == 2
                && bcs::from_bytes::<AccountAddress>(&e.args()[0])? == *recipient
                && bcs::from_bytes::<u64>(&e.args()[1])? == 1_000_000_000,
            "wrong funding transfer"
        );
    }
    for (i, tx) in prefix_txs.iter().enumerate() {
        let (module, function, address) = if i < 2 {
            ("code", "publish_package_txn", AccountAddress::ONE)
        } else {
            ("large_packages", "stage_code_chunk", publisher)
        };
        ensure!(
            *entry(tx, publisher, module, function, i as u64)?
                .module()
                .address()
                == address,
            "wrong prerequisite module address"
        );
    }
    ensure!(
        *entry(
            &txs[0],
            publisher,
            "large_packages",
            "stage_code_chunk_and_publish_to_account",
            7
        )?
        .module()
        .address()
            == publisher,
        "wrong publish module"
    );
    ensure!(
        *entry(&txs[1], caller, "pool", "record_tick_zero", 0)?
            .module()
            .address()
            == publisher,
        "wrong caller module"
    );
    let initial = decode_snapshot(&setup)?;
    ensure!(
        initial.version == 0 && initial.chain_id == 4,
        "wrong setup parent"
    );
    println!("derived_setup_parent_root={}", initial.root);
    let rows: BTreeMap<StateKey, StateValue> = initial
        .entries
        .into_iter()
        .map(|(k, v)| Ok((bcs::from_bytes(&k)?, bcs::from_bytes(&v)?)))
        .collect::<Result<_>>()?;
    let features_key = StateKey::on_chain_config::<Features>()?;
    ensure!(
        rows.get(&features_key)
            .context("missing features")?
            .bytes()
            .as_ref()
            == features.as_slice(),
        "feature mismatch"
    );
    let profile: Features = bcs::from_bytes(&features)?;
    ensure!(
        !profile.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
            && profile.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET),
        "wrong feature profile"
    );
    let state = InMemoryStateStore::new_with_state_values(rows);
    apply(
        &state,
        &setup_outs,
        &[
            "841082dfeefa198be16cc8d25218718ae31a00ac40e1d978214f123d41ce6ab4",
            "19fe833bf3a51d590fc1b599a280fcc366560743f442ff1e20d25a25a5f817e9",
        ],
    )?;
    ensure!(
        encode_parent(2, state.to_btree_map())? == funded,
        "funded snapshot mismatch"
    );
    apply(
        &state,
        &prefix_outs,
        &[
            "f23770eb9cb90b7fee346a076cee9bf123687c2ac676ddd0563126982c0eda6e",
            "1534133d9568e219b8e0b4936b781a6c5f41219595f38b4152600a4a8da959f7",
            "1dd9c193fd822acc7d904781c28dba22c26c7598ab40591347c9dc63884c0398",
            "b95cd5574d74767c525a52380857c2c3ec5b171b987dfb7c75517ddc6786680d",
            "6fa4725cf7f7abba6773e303ae8669bf5317557c432d94783376a4edd4508f2c",
            "30b9355faa7c2a61323cd94e3a7ac0dc39d14726fbdcdf467d4fea9507446ad5",
            "e02732facb80ae76b71db22689fdb4e35a5633d112e24d4204941ec7f0806c67",
        ],
    )?;
    ensure!(
        encode_parent(9, state.to_btree_map())? == parent,
        "staged snapshot mismatch"
    );
    let names = [
        "bit_math",
        "caster",
        "comparator",
        "constants",
        "full_math_u128",
        "full_math_u64",
        "i128",
        "i32",
        "i64",
        "liquidity_math",
        "math_u256",
        "oracle",
        "pool",
        "position_accounting",
        "router",
        "sqrt_price_math",
        "swap_math",
        "tick",
        "tick_bitmap",
        "tick_math",
    ];
    let staged = state.to_btree_map();
    for name in names {
        ensure!(
            !staged.contains_key(&StateKey::module(&publisher, &Identifier::new(name)?)),
            "CLMM module {name} preexists"
        );
    }
    let pool_key = StateKey::module(&publisher, &Identifier::new("pool")?);
    let tag: StructTag = format!("{}::pool::TickDiagnostic", publisher.to_hex_literal()).parse()?;
    let result_key = StateKey::resource(&caller, &tag)?;
    ensure!(!staged.contains_key(&result_key), "result preexists");
    ensure!(
        outs[0]
            .write_set()
            .write_op_iter()
            .any(|(k, op)| k == &pool_key && op.is_creation()),
        "pool creation missing"
    );
    apply(
        &state,
        &outs[..1],
        &["710374fd3a170799d7787716e80f518e05ad4097c05e88677d5674adecf2be07"],
    )?;
    let published = state.to_btree_map();
    let pool = published.get(&pool_key).context("pool missing")?;
    let pool_hash = HashValue::sha3_256_of(pool.bytes());
    ensure!(
        format!("{pool_hash:x}")
            == "b73c53dc5d6cd735a436ccae5b6d576bcdf28dc2d2705248ad8fa2b244c21aee",
        "pool bytes mismatch"
    );
    ensure!(!published.contains_key(&result_key), "premature result");
    ensure!(
        outs[1]
            .write_set()
            .write_op_iter()
            .any(|(k, op)| k == &result_key && op.is_creation()),
        "result creation missing"
    );
    apply(
        &state,
        &outs[1..],
        &["4d4560e048f7c3916ee70fcab80c2a9cbfb0e51032021ed54a09a270cc241432"],
    )?;
    let final_rows = state.to_btree_map();
    ensure!(
        encode_parent(11, final_rows.clone())? == final_parent,
        "final snapshot mismatch"
    );
    let result = final_rows.get(&result_key).context("result missing")?;
    let value: u128 = bcs::from_bytes(result.bytes())?;
    ensure!(value == (1u128 << 64), "wrong TickDiagnostic");
    ensure!(
        HashValue::sha3_256_of(final_rows.get(&pool_key).context("pool removed")?.bytes())
            == pool_hash,
        "pool changed"
    );
    let observation = bcs::to_bytes(&(pool_hash.as_ref().to_vec(), bcs::to_bytes(result)?))?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(&args[1]))?
        .write_all(&observation)?;
    println!(
        "observation_bytes={} sha3={:x} tick={value} pool_sha3={pool_hash:x}",
        observation.len(),
        HashValue::sha3_256_of(&observation)
    );
    Ok(())
}
