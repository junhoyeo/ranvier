//! Local chain184 signed-block sparse witness experiment, not a proof or admission.
//! Usage: chain184_sparse_signed PARENT SIGNED OUTPUTS POST NEW_WITNESS
#[allow(dead_code)]
#[path = "chain83_deposit_state_witness.rs"]
mod exporter;
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{ExecutionStatus, SignedTransaction, TransactionOutput, TransactionStatus},
};
use ranvier_aptos_executor::{
    apply_outputs, authenticated_state::WitnessState, state_commitment,
    storage_principal::storage_principal, AptosExecutor, ExecutionSettings, StateSnapshot,
};
use ranvier_core::Mode;
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write,
    sync::Mutex,
};
#[derive(serde::Serialize, serde::Deserialize)]
struct Parent {
    tag: [u8; 8],
    version: u64,
    values: StateSnapshot,
}
struct RecordingView<'a> {
    parent: &'a Parent,
    reads: Mutex<BTreeSet<StateKey>>,
}
impl TStateView for RecordingView<'_> {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.parent.version + 1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.reads
            .lock()
            .map_err(|_| {
                aptos_types::state_store::errors::StateViewError::Other("poisoned reads".into())
            })?
            .insert(key.clone());
        Ok(StateSlot::from_db_get(
            self.parent
                .values
                .get(key)
                .cloned()
                .map(|v| (self.parent.version, v)),
        ))
    }
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [parent_file, signed_file, expected_file, post_file, output_file] = args.as_slice() else {
        anyhow::bail!("usage: chain184_sparse_signed PARENT SIGNED OUTPUTS POST NEW_WITNESS")
    };
    let bytes = fs::read(parent_file)?;
    let parent: Parent = bcs::from_bytes(&bytes)?;
    ensure!(
        parent.tag == *b"RVAPAR01" && parent.version == 7 && bcs::to_bytes(&parent)? == bytes,
        "invalid parent"
    );
    let root = state_commitment(&parent.values)?;
    ensure!(
        format!("{root:x}") == "9b6b22ed7cb0a9b4e423a27b9638139062747834ce159d64df923ffbbaf85917",
        "unexpected root"
    );
    let signed = fs::read(signed_file)?;
    ensure!(
        format!("{:x}", HashValue::sha3_256_of(&signed))
            == "6991b647291b5f9ea6718eb83dc2c71ba6ab9a761d4cb544afead8cfa82fb872",
        "wrong input"
    );
    let txs: Vec<SignedTransaction> = bcs::from_bytes(&signed)?;
    ensure!(
        txs.len() == 2
            && bcs::to_bytes(&txs)? == signed
            && txs.iter().all(|t| t.chain_id().id() == 184),
        "invalid signed inputs"
    );
    let expected_bytes = fs::read(expected_file)?;
    let expected: Vec<TransactionOutput> = bcs::from_bytes(&expected_bytes)?;
    ensure!(
        expected.len() == 2 && bcs::to_bytes(&expected)? == expected_bytes,
        "invalid output vector"
    );
    let recording = RecordingView {
        parent: &parent,
        reads: Mutex::new(BTreeSet::new()),
    };
    let features = Features::fetch_config(&recording).context("missing features")?;
    ensure!(
        !features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "feature 36 enabled"
    );
    let executor = AptosExecutor::new(ExecutionSettings {
        concurrency_level: 1,
        ..Default::default()
    })?;
    let full = executor.execute(&recording, txs.clone(), Mode::SequentialOnly)?;
    ensure!(
        full == expected,
        "full signed block differs from retained outputs"
    );
    ensure!(
        matches!(
            full[0].status(),
            TransactionStatus::Keep(ExecutionStatus::Success)
        ) && matches!(
            full[1].status(),
            TransactionStatus::Keep(ExecutionStatus::MoveAbort { code: 204, .. })
        ),
        "unexpected fixture statuses"
    );
    let mut keys = recording
        .reads
        .into_inner()
        .map_err(|_| anyhow::anyhow!("poisoned reads"))?;
    let read_count = keys.len();
    for out in &full {
        keys.extend(out.write_set().write_op_iter().map(|(k, _)| k.clone()));
    }
    let sorted = exporter::leaves(&parent.values)?;
    let rows = keys
        .iter()
        .cloned()
        .map(|key| exporter::opening(&parent.values, &sorted, root, key))
        .collect::<Result<Vec<_>>>()?;
    let witness = bcs::to_bytes(&rows)?;
    let sparse = WitnessState::new(root, parent.version, &witness)?;
    let sparse_features = Features::fetch_config(&sparse).context("missing sparse features")?;
    ensure!(
        !sparse_features.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS),
        "sparse feature 36 enabled"
    );
    let sparse_outputs = executor.execute(&sparse, txs.clone(), Mode::SequentialOnly)?;
    ensure!(sparse_outputs == full, "sparse VM outputs differ");
    let roots = sparse.roots_after(&sparse_outputs)?;
    // Only the write-key metadata is needed to independently reproduce the
    // principal observer; unchanged rows were already authenticated.
    let mut sparse_before = StateSnapshot::new();
    let write_keys: BTreeSet<StateKey> = full
        .iter()
        .flat_map(|out| out.write_set().write_op_iter().map(|(key, _)| key.clone()))
        .collect();
    for key in &write_keys {
        if let Some(value) = sparse.get_state_value(key)? {
            sparse_before.insert(key.clone(), value);
        }
    }
    let mut full_before = parent.values.clone();
    for (i, out) in full.iter().enumerate() {
        let fee = out
            .try_extract_fee_statement()?
            .context("fee statement missing")?;
        ensure!(fee.gas_used() == out.gas_used(), "gas mismatch");
        let principal = storage_principal(&full_before, out);
        ensure!(
            principal == storage_principal(&sparse_before, out),
            "principal mismatch"
        );
        apply_outputs(&mut sparse_before, std::slice::from_ref(out));
        apply_outputs(&mut full_before, std::slice::from_ref(out));
        ensure!(
            roots[i] == state_commitment(&full_before)?,
            "intermediate root mismatch"
        );
        println!("tx={i} status={:?} gas={} storage={} refund={} principal_slot={} principal_bytes={} root={:x}", out.status(), fee.gas_used(), fee.storage_fee_used(), fee.storage_fee_refund(), principal.slot.added_rao, principal.bytes.added_rao, roots[i]);
    }
    sparse.ensure_no_extra()?;
    ensure!(
        WitnessState::new(
            HashValue::sha3_256_of(b"wrong root"),
            parent.version,
            &witness
        )
        .is_err(),
        "wrong root accepted"
    );
    let mut corrupt = rows.clone();
    corrupt
        .iter_mut()
        .find(|r| r.value.is_some())
        .context("no inclusion row")?
        .value = None;
    ensure!(
        WitnessState::new(root, parent.version, &bcs::to_bytes(&corrupt)?).is_err(),
        "altered opening accepted"
    );
    let removed = StateKey::module(
        &move_core_types::account_address::AccountAddress::ONE,
        move_core_types::ident_str!("coin"),
    );
    ensure!(
        keys.contains(&removed),
        "coin module was not read in full VM execution"
    );
    let mut missing = rows.clone();
    missing.retain(|r| r.key != removed);
    let missing_view = WitnessState::new(root, parent.version, &bcs::to_bytes(&missing)?)?;
    let attempted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.execute(&missing_view, txs.clone(), Mode::SequentialOnly)
    }));
    ensure!(
        match attempted {
            Ok(Ok(output)) if output == full => missing_view.ensure_no_extra().is_err(),
            _ => true,
        },
        "missing VM module opening accepted"
    );
    let extra_key = StateKey::module(
        &move_core_types::account_address::AccountAddress::ONE,
        move_core_types::ident_str!("irrelevant_184_sparse_control"),
    );
    ensure!(!keys.contains(&extra_key), "extra control key was read");
    let mut extra = rows.clone();
    extra.push(exporter::opening(&parent.values, &sorted, root, extra_key)?);
    let extra_view = WitnessState::new(root, parent.version, &bcs::to_bytes(&extra)?)?;
    let _ = Features::fetch_config(&extra_view).context("extra control features")?;
    let extra_outputs = executor.execute(&extra_view, txs.clone(), Mode::SequentialOnly)?;
    ensure!(extra_outputs == full, "extra control VM outputs differ");
    let _ = extra_view.roots_after(&extra_outputs)?;
    ensure!(
        extra_view.ensure_no_extra().is_err(),
        "unused opening accepted"
    );
    let post: Parent = bcs::from_bytes(&fs::read(post_file)?)?;
    ensure!(
        post.tag == parent.tag && post.version == 9 && post.values == full_before,
        "final snapshot differs from retained poststate"
    );
    let absent = rows.iter().filter(|row| row.value.is_none()).count();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output_file)?;
    file.write_all(&witness)?;
    println!("reads={read_count} opened={} present={} absent={} writes={} witness_bytes={} ordered outputs/roots matched; wrong root, altered, missing and extra openings rejected", rows.len(), rows.len()-absent, absent, write_keys.len(), witness.len());
    Ok(())
}
