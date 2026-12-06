// SPDX-License-Identifier: AGPL-3.0-or-later
//! Test-only minimal CLMM fixture capture; local diagnostic, not proof admission.
use super::diagnostic_capture::{
    capture, pinned_full, publish_bundle, publish_replay_bundle, verify_bundle,
    verify_replay_bundle, write_new, FullOverlay,
};
use crate::{
    apply_outputs,
    authenticated_state::{strict_module_id, CumulativeOverlay, WitnessState},
    lab_minimal_amm_observation::observe,
    lab_publish_batch::{
        execute_on_assumed_full, execute_on_assumed_witness, LabBatchContext, StrictOverridePins,
    },
    sparse_openings::CaptureLimits,
    state_commitment, wire, AptosExecutor, ExecutionSettings,
};
use anyhow::{ensure, Context, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{
        ExecutionStatus, SignedTransaction, TransactionOutput, TransactionPayload,
        TransactionStatus,
    },
};
use move_core_types::{account_address::AccountAddress, ident_str, language_storage::StructTag};
use ranvier_core::Mode;
use std::{collections::BTreeSet, env, fs, path::Path};

enum Run {
    Candidate,
    Pinned,
    BlobCandidate,
    BlobPinned,
}

fn read_pinned(dir: &Path, name: &str, pin: &str) -> Result<Vec<u8>> {
    let bytes = fs::read(dir.join(name))?;
    ensure!(
        HashValue::sha3_256_of(&bytes) == HashValue::from_hex(&env::var(pin)?)?,
        "artifact pin mismatch: {name}"
    );
    Ok(bytes)
}
fn transactions(bytes: &[u8], chain: u8, count: usize) -> Result<Vec<SignedTransaction>> {
    let txs: Vec<SignedTransaction> = bcs::from_bytes(bytes)?;
    ensure!(
        txs.len() == count && bcs::to_bytes(&txs)? == bytes,
        "noncanonical transaction corpus"
    );
    for tx in &txs {
        ensure!(
            tx.chain_id().id() == chain,
            "wrong signed transaction chain"
        );
        tx.clone().check_signature()?;
    }
    Ok(txs)
}
fn check_entry(
    tx: &SignedTransaction,
    sender: AccountAddress,
    module: &str,
    function: &str,
) -> Result<()> {
    let TransactionPayload::EntryFunction(entry) = tx.payload() else {
        anyhow::bail!("expected entry function");
    };
    ensure!(
        tx.sender() == sender
            && entry.module().name().as_str() == module
            && entry.function().as_str() == function
            && entry.ty_args().is_empty(),
        "wrong minimal entry"
    );
    Ok(())
}

/// Validate independently pinned funding and package staging structure. The
/// inventory is supplied by the operator from separately reviewed artifacts.
fn check_prerequisite_shape(
    setup: &[SignedTransaction],
    prereq: &[SignedTransaction],
    final_publish: &SignedTransaction,
    publisher: AccountAddress,
    caller: AccountAddress,
    inventory: &[(move_core_types::language_storage::ModuleId, [u8; 32])],
    assets_metadata: HashValue,
    staging_metadata: HashValue,
    clmm_metadata: HashValue,
    blob_size: Option<u64>,
    blob_module_hash: Option<HashValue>,
) -> Result<()> {
    use aptos_types::transaction::EntryFunction;
    use move_binary_format::CompiledModule;
    use move_core_types::language_storage::ModuleId;
    use std::collections::BTreeMap;
    fn entry(tx: &SignedTransaction) -> Result<&EntryFunction> {
        match tx.payload() {
            TransactionPayload::EntryFunction(entry) => Ok(entry),
            _ => anyhow::bail!("expected entry function"),
        }
    }
    let faucet = AccountAddress::from_hex_literal("0xa11ce")?;
    let shift = usize::from(blob_size.is_some());
    ensure!(
        setup.len() == 2 && prereq.len() == 7 + shift && !inventory.is_empty(),
        "wrong prerequisite shape"
    );
    for (index, (tx, recipient)) in setup.iter().zip([publisher, caller]).enumerate() {
        let e = entry(tx)?;
        ensure!(
            tx.sender() == faucet
                && tx.sequence_number() == index as u64
                && *e.module().address() == AccountAddress::ONE
                && e.module().name().as_str() == "aptos_account"
                && e.function().as_str() == "transfer"
                && e.ty_args().is_empty()
                && e.args().len() == 2,
            "wrong signed funding shape"
        );
        ensure!(
            bcs::from_bytes::<AccountAddress>(&e.args()[0])? == recipient
                && bcs::from_bytes::<u64>(&e.args()[1])? == 1_000_000_000,
            "wrong signed funding recipient or amount"
        );
    }
    for (index, expected_name, metadata_pin) in [
        (0, "assets", assets_metadata),
        (1 + shift, "large_packages", staging_metadata),
    ] {
        let tx = &prereq[index];
        let e = entry(tx)?;
        ensure!(
            tx.sender() == publisher
                && tx.sequence_number() == index as u64
                && *e.module().address() == AccountAddress::ONE
                && e.module().name().as_str() == "code"
                && e.function().as_str() == "publish_package_txn"
                && e.ty_args().is_empty()
                && e.args().len() == 2,
            "wrong prerequisite package publish"
        );
        let metadata: Vec<u8> = bcs::from_bytes(&e.args()[0])?;
        let modules: Vec<Vec<u8>> = bcs::from_bytes(&e.args()[1])?;
        ensure!(
            HashValue::sha3_256_of(&metadata) == metadata_pin && !modules.is_empty(),
            "package metadata mismatch"
        );
        let ids = modules
            .iter()
            .map(|bytes| Ok(CompiledModule::deserialize(bytes)?.self_id()))
            .collect::<Result<Vec<_>>>()?;
        if index == 0 {
            if let Some(expected) = blob_module_hash {
                let matches = ids.iter().zip(&modules).filter(|(id, bytes)| {
                    id.name().as_str() == "read_probe" && HashValue::sha3_256_of(bytes) == expected
                }).count();
                ensure!(matches == 1, "read probe module differs from independent pin");
            }
        }
        ensure!(
            ids.iter().all(|id| *id.address() == publisher)
                && ids.iter().any(|id| id.name().as_str() == expected_name)
                && (blob_size.is_none() || index != 0
                    || ids.iter().any(|id| id.name().as_str() == "read_probe")),
            "wrong prerequisite package modules"
        );
    }
    if let Some(size) = blob_size {
        let tx = &prereq[1];
        let e = entry(tx)?;
        ensure!(tx.sender() == publisher && tx.sequence_number() == 1
            && *e.module().address() == publisher && e.module().name().as_str() == "read_probe"
            && e.function().as_str() == "seed" && e.ty_args().is_empty() && e.args().len() == 1
            && size > 0 && bcs::from_bytes::<u64>(&e.args()[0])? == size,
            "wrong signed blob seed");
    }
    let metadata_tx = &prereq[2 + shift];
    let e = entry(metadata_tx)?;
    ensure!(
        metadata_tx.sender() == publisher
            && metadata_tx.sequence_number() == (2 + shift) as u64
            && *e.module().address() == publisher
            && e.module().name().as_str() == "large_packages"
            && e.function().as_str() == "stage_code_chunk"
            && e.ty_args().is_empty()
            && e.args().len() == 3,
        "wrong metadata staging call"
    );
    let metadata: Vec<u8> = bcs::from_bytes(&e.args()[0])?;
    let indices: Vec<u16> = bcs::from_bytes(&e.args()[1])?;
    let chunks: Vec<Vec<u8>> = bcs::from_bytes(&e.args()[2])?;
    ensure!(
        HashValue::sha3_256_of(&metadata) == clmm_metadata
            && indices.is_empty()
            && chunks.is_empty(),
        "wrong staged CLMM metadata"
    );
    let mut staged: BTreeMap<u16, (ModuleId, [u8; 32])> = BTreeMap::new();
    for (index, tx) in prereq
        .iter()
        .enumerate()
        .skip(3 + shift)
        .chain(std::iter::once((7 + shift, final_publish)))
    {
        let e = entry(tx)?;
        let function = if index == 7 + shift {
            "stage_code_chunk_and_publish_to_account"
        } else {
            "stage_code_chunk"
        };
        ensure!(
            tx.sender() == publisher
                && tx.sequence_number() == index as u64
                && *e.module().address() == publisher
                && e.module().name().as_str() == "large_packages"
                && e.function().as_str() == function
                && e.ty_args().is_empty()
                && e.args().len() == 3,
            "wrong staged CLMM chunk call"
        );
        let metadata: Vec<u8> = bcs::from_bytes(&e.args()[0])?;
        let indices: Vec<u16> = bcs::from_bytes(&e.args()[1])?;
        let chunks: Vec<Vec<u8>> = bcs::from_bytes(&e.args()[2])?;
        ensure!(
            metadata.is_empty() && !indices.is_empty() && indices.len() == chunks.len(),
            "invalid chunk group"
        );
        for (index, bytes) in indices.into_iter().zip(chunks) {
            let id = CompiledModule::deserialize(&bytes)?.self_id();
            ensure!(
                *id.address() == publisher
                    && staged
                        .insert(index, (id, *HashValue::sha3_256_of(&bytes).as_ref()))
                        .is_none(),
                "duplicate or wrong-address staged module"
            );
        }
    }
    ensure!(
        staged
            .keys()
            .copied()
            .enumerate()
            .all(|(i, value)| usize::from(value) == i),
        "noncontiguous staged indices"
    );
    let mut actual: Vec<_> = staged.into_values().collect();
    actual.sort_by(|a, b| a.0.cmp(&b.0));
    ensure!(
        actual == inventory,
        "staged CLMM differs from externally pinned module inventory"
    );
    Ok(())
}

/// Replay pinned setup/prerequisite outputs and compare complete cold VM results.
/// The starting root is an external local-lab assumption, not accepted genesis.
fn cold_prefix(
    parent: &[u8],
    root: HashValue,
    version: u64,
    txs: Vec<SignedTransaction>,
    expected_outputs: &[u8],
    expected_roots: &[String],
    gas: u64,
) -> Result<Vec<u8>> {
    let full = pinned_full(parent, root, version)?;
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: gas,
    })?;
    let outputs = vm.execute(&full, txs, Mode::SequentialOnly)?;
    ensure!(
        outputs.len() == expected_roots.len() && bcs::to_bytes(&outputs)? == expected_outputs,
        "cold prerequisite outputs differ from pin"
    );
    let mut state = full.snapshot().clone();
    for (output, expected) in outputs.iter().zip(expected_roots) {
        ensure!(
            matches!(
                output.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            ),
            "prerequisite failed"
        );
        apply_outputs(&mut state, std::slice::from_ref(output));
        ensure!(
            format!("{:x}", state_commitment(&state)?) == *expected,
            "prerequisite root mismatch"
        );
    }
    wire::encode_parent(
        version
            .checked_add(outputs.len().try_into()?)
            .context("version overflow")?,
        state,
    )
}

#[test]
#[ignore = "requires independently pinned minimal CLMM corpus and scoped publish gate"]
fn minimal_observation_candidate() -> Result<()> {
    run(Run::Candidate)
}
#[test]
#[ignore = "requires independently reviewed observation pin and scoped publish gate"]
fn minimal_amm_pinned_capture() -> Result<()> {
    run(Run::Pinned)
}

#[test]
#[ignore = "requires separately pinned witness-size research fixture"]
fn witness_size_observation_candidate() -> Result<()> {
    run(Run::BlobCandidate)
}

#[test]
#[ignore = "requires independently pinned witness-size research fixture"]
fn witness_size_pinned_capture() -> Result<()> {
    run(Run::BlobPinned)
}

#[test]
#[ignore = "requires independently pinned witness-size research fixture"]
fn witness_size_replay_only_capture() -> Result<()> {
    replay_only_capture()
}

// Research calibration uses local fixture outputs for parity, not as a trust anchor.
fn replay_only_capture() -> Result<()> {
    let dir = std::path::PathBuf::from(env::var("RANVIER_MIN_FIXTURE")?);
    let size: u64 = env::var("RANVIER_MIN_BLOB_BYTES")?.parse()?;
    ensure!(size > 0, "blob size must be positive");
    let parent = fs::read(dir.join("parent.bcs"))?;
    let signed = fs::read(dir.join("transactions.bcs"))?;
    let expected_outputs = fs::read(dir.join("outputs.bcs"))?;
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)?;
    ensure!(
        manifest["scope"] == "witness-size-calibration-no-delayed-fields-lab"
            && manifest["blob"]["requested_bytes"].as_u64() == Some(size),
        "wrong blob fixture"
    );
    let snapshot = wire::decode_snapshot(&parent)?;
    let root = HashValue::from_hex(&snapshot.root)?;
    let version = snapshot.version;
    ensure!(
        version == 10 && snapshot.chain_id == 4,
        "wrong local fixture profile"
    );
    let publisher: AccountAddress = manifest["publisher"]
        .as_str()
        .context("missing publisher")?
        .parse()?;
    let caller: AccountAddress = manifest["caller"]
        .as_str()
        .context("missing caller")?
        .parse()?;
    ensure!(
        publisher != caller && publisher > AccountAddress::TEN,
        "wrong accounts"
    );
    let txs = transactions(&signed, snapshot.chain_id, 2)?;
    check_entry(
        &txs[0],
        publisher,
        "large_packages",
        "stage_code_chunk_and_publish_to_account",
    )?;
    let TransactionPayload::EntryFunction(publish) = txs[0].payload() else {
        unreachable!()
    };
    ensure!(*publish.module().address() == publisher, "wrong publish target");
    check_entry(&txs[1], caller, "pool", "record_tick_zero")?;
    let TransactionPayload::EntryFunction(entry) = txs[1].payload() else {
        unreachable!()
    };
    ensure!(
        *entry.module().address() == publisher && entry.args().is_empty(),
        "wrong caller target"
    );
    let context = LabBatchContext {
        expected_chain_id: snapshot.chain_id,
        fixed_features_bcs: fs::read(dir.join("features.bcs"))?,
        fixed_gas_v1_bcs: None,
        fixed_gas_v2_bcs: fs::read(dir.join("gas-v2.bcs"))?,
        override_pins: StrictOverridePins {
            enable_enum_option: true,
            enable_framework_for_option: true,
            option_builtin_hash: *HashValue::from_hex(
                "4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae",
            )?
            .as_ref(),
            mem_builtin_hash: *HashValue::from_hex(
                "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea",
            )?
            .as_ref(),
        },
        max_transactions: 2,
        max_signed_bytes: signed.len(),
        max_gas_per_block: 100_000_000,
    };
    let cold = pinned_full(&parent, root, version)?;
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: context.max_gas_per_block,
    })?;
    let cold_outputs = vm.execute(&cold, txs, Mode::SequentialOnly)?;
    ensure!(
        bcs::to_bytes(&cold_outputs)? == expected_outputs
            && cold_outputs.iter().all(|out| matches!(
                out.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            )),
        "cold output differs or aborts"
    );
    let tag: StructTag = format!("{}::read_probe::Blob", publisher.to_hex_literal()).parse()?;
    let blob = StateKey::resource(&publisher, &tag)?;
    let value = cold.snapshot().get(&blob).context("missing blob")?;
    let bytes: Vec<u8> = bcs::from_bytes(value.bytes())?;
    ensure!(
        bytes.len() == usize::try_from(size)? && bytes.iter().all(|byte| *byte == 7),
        "wrong blob value"
    );
    let mut hints = cold.accessed_keys()?;
    ensure!(hints.contains(&blob), "full execution did not read blob");
    for output in &cold_outputs {
        hints.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
    }
    let mut absent = BTreeSet::new();
    for key in hints {
        if !cold.snapshot().contains_key(&key) {
            if let Some(id) = strict_module_id(&key)? {
                absent.insert(id);
            }
        }
    }
    let limits = CaptureLimits {
        max_rows: crate::authenticated_state::MAX_WITNESS_ROWS,
        max_bytes: crate::authenticated_state::MAX_WITNESS_BYTES,
    };
    let captured = capture(&parent, root, version, limits, |view| {
        let full = execute_on_assumed_full(
            &context,
            root,
            version,
            view,
            absent.into_iter().collect(),
            &signed,
        )?;
        ensure!(full.post_version == version + 2, "wrong full post version");
        Ok((full.outputs, full.roots))
    })?;
    let expected_roots: Vec<String> = serde_json::from_value(manifest["roots_after"].clone())?;
    ensure!(
        bcs::to_bytes(&captured.outputs)? == expected_outputs
            && captured
                .roots
                .iter()
                .map(|root| format!("{root:x}"))
                .collect::<Vec<_>>()
                == expected_roots,
        "full output or roots differ from local fixture"
    );
    let witness = WitnessState::new(root, version, &captured.witness)?;
    let sparse = execute_on_assumed_witness(&context, root, version, &witness, &signed)?;
    ensure!(
        sparse.post_version == version + 2
            && sparse.roots == captured.roots
            && bcs::to_bytes(&sparse.outputs)? == expected_outputs,
        "sparse replay differs"
    );
    ensure!(
        sparse.witness.accessed_keys()?.contains(&blob),
        "sparse execution did not read blob"
    );
    sparse.witness.ensure_no_extra()?;
    let out = std::path::PathBuf::from(env::var("RANVIER_MIN_BUNDLE_OUT")?);
    let empty_hash = HashValue::sha3_256_of(&[]);
    publish_replay_bundle(
        &out,
        root,
        version,
        &signed,
        &captured.witness,
        &[],
        empty_hash,
    )?;
    verify_replay_bundle(&out, root, version, &signed, empty_hash)?;
    eprintln!(
        "local replay-only capture root={root:x} version={version} witness_sha3={:x}",
        HashValue::sha3_256_of(&captured.witness)
    );
    Ok(())
}

fn run(run: Run) -> Result<()> {
    let blob_size: Option<u64> = if matches!(&run, Run::BlobCandidate | Run::BlobPinned) {
        let size = env::var("RANVIER_MIN_BLOB_BYTES")?.parse()?;
        ensure!(size > 0, "blob size must be positive");
        Some(size)
    } else {
        None
    };
    let blob_module_hash = if blob_size.is_some() {
        Some(HashValue::from_hex(&env::var("RANVIER_MIN_BLOB_MODULE_SHA3")?)?)
    } else {
        None
    };
    let dir = std::path::PathBuf::from(env::var("RANVIER_MIN_FIXTURE")?);
    let root = HashValue::from_hex(&env::var("RANVIER_MIN_PARENT_ROOT")?)?;
    let setup_root = HashValue::from_hex(&env::var("RANVIER_MIN_SETUP_ROOT")?)?;
    let funded_root = HashValue::from_hex(&env::var("RANVIER_MIN_FUNDED_ROOT")?)?;
    let final_root = HashValue::from_hex(&env::var("RANVIER_MIN_FINAL_ROOT")?)?;
    let publisher: AccountAddress = env::var("RANVIER_MIN_PUBLISHER")?.parse()?;
    let caller: AccountAddress = env::var("RANVIER_MIN_CALLER")?.parse()?;
    ensure!(
        publisher != caller && publisher > AccountAddress::TEN,
        "publisher/caller scope mismatch"
    );
    let version: u64 = env::var("RANVIER_MIN_PARENT_VERSION")?.parse()?;
    let chain: u8 = env::var("RANVIER_MIN_CHAIN_ID")?.parse()?;
    let gas: u64 = env::var("RANVIER_MIN_BLOCK_GAS")?.parse()?;
    let max_signed_bytes: usize = env::var("RANVIER_MIN_MAX_SIGNED_BYTES")?.parse()?;
    let pool_sha = HashValue::from_hex(&env::var("RANVIER_MIN_POOL_SHA3")?)?;
    let setup_parent = read_pinned(&dir, "setup-parent.bcs", "RANVIER_MIN_SETUP_PARENT_SHA3")?;
    let setup_tx_bytes = read_pinned(&dir, "setup-transactions.bcs", "RANVIER_MIN_SETUP_TX_SHA3")?;
    let setup_out = read_pinned(&dir, "setup-outputs.bcs", "RANVIER_MIN_SETUP_OUTPUT_SHA3")?;
    let funded = read_pinned(&dir, "funded-parent.bcs", "RANVIER_MIN_FUNDED_PARENT_SHA3")?;
    let prereq_tx_bytes = read_pinned(
        &dir,
        "prerequisite-transactions.bcs",
        "RANVIER_MIN_PREREQ_TX_SHA3",
    )?;
    let prereq_out = read_pinned(
        &dir,
        "prerequisite-outputs.bcs",
        "RANVIER_MIN_PREREQ_OUTPUT_SHA3",
    )?;
    let prereq_roots_bytes = read_pinned(
        &dir,
        "prerequisite-roots.json",
        "RANVIER_MIN_PREREQ_ROOTS_SHA3",
    )?;
    let parent = read_pinned(&dir, "parent.bcs", "RANVIER_MIN_PARENT_SHA3")?;
    let signed = read_pinned(&dir, "transactions.bcs", "RANVIER_MIN_TX_SHA3")?;
    let expected_outputs = read_pinned(&dir, "outputs.bcs", "RANVIER_MIN_OUTPUT_SHA3")?;
    let manifest = read_pinned(&dir, "manifest.json", "RANVIER_MIN_MANIFEST_SHA3")?;
    let final_parent = read_pinned(&dir, "final-parent.bcs", "RANVIER_MIN_FINAL_PARENT_SHA3")?;
    let features = read_pinned(&dir, "features.bcs", "RANVIER_MIN_FEATURES_SHA3")?;
    let gas_v2 = read_pinned(&dir, "gas-v2.bcs", "RANVIER_MIN_GAS_V2_SHA3")?;
    ensure!(
        env::var("RANVIER_MIN_GAS_V1")? == "absent",
        "gas v1 absence must be pinned"
    );
    ensure!(signed.len() <= max_signed_bytes, "signed byte limit");
    let meta: serde_json::Value = serde_json::from_slice(&manifest)?;
    let setup_roots: Vec<String> = serde_json::from_value(meta["setup_roots"].clone())?;
    let prereq_roots: Vec<String> = serde_json::from_slice(&prereq_roots_bytes)?;
    let oracle_roots: Vec<String> = serde_json::from_value(meta["roots_after"].clone())?;
    let prereq_count = if blob_size.is_some() { 8 } else { 7 };
    ensure!(
        setup_roots.len() == 2
            && prereq_roots.len() == prereq_count
            && oracle_roots.len() == 2
            && version == 2 + prereq_count as u64,
        "wrong pinned local corpus shape"
    );
    if let Some(size) = blob_size {
        ensure!(meta["scope"] == "witness-size-calibration-no-delayed-fields-lab"
            && meta["blob"]["requested_bytes"].as_u64() == Some(size),
            "wrong independently pinned blob profile");
    }
    // The inventory comes from a separately reviewed artifact, not the
    // witness, transaction bytes or fixture manifest.
    let inventory_bytes = fs::read(env::var("RANVIER_MIN_MODULE_INVENTORY_PATH")?)?;
    ensure!(
        HashValue::sha3_256_of(&inventory_bytes)
            == HashValue::from_hex(&env::var("RANVIER_MIN_MODULE_INVENTORY_SHA3")?)?,
        "module inventory pin mismatch"
    );
    let inventory: Vec<(move_core_types::language_storage::ModuleId, [u8; 32])> =
        bcs::from_bytes(&inventory_bytes)?;
    ensure!(
        !inventory.is_empty()
            && inventory.len() <= 512
            && bcs::to_bytes(&inventory)? == inventory_bytes
            && inventory.windows(2).all(|pair| pair[0].0 < pair[1].0)
            && inventory.iter().all(|(id, _)| *id.address() == publisher),
        "invalid canonical module inventory"
    );
    let pool_id =
        move_core_types::language_storage::ModuleId::new(publisher, ident_str!("pool").to_owned());
    ensure!(
        inventory
            .iter()
            .any(|(id, hash)| id == &pool_id && hash == pool_sha.as_ref()),
        "pool inventory pin mismatch"
    );
    let setup_txs = transactions(&setup_tx_bytes, chain, 2)?;
    let prereq_txs = transactions(&prereq_tx_bytes, chain, prereq_count)?;
    let txs = transactions(&signed, chain, 2)?;
    check_prerequisite_shape(
        &setup_txs,
        &prereq_txs,
        &txs[0],
        publisher,
        caller,
        &inventory,
        HashValue::from_hex(&env::var("RANVIER_MIN_ASSETS_METADATA_SHA3")?)?,
        HashValue::from_hex(&env::var("RANVIER_MIN_STAGING_METADATA_SHA3")?)?,
        HashValue::from_hex(&env::var("RANVIER_MIN_CLMM_METADATA_SHA3")?)?,
        blob_size,
        blob_module_hash,
    )?;
    let recomputed_funded = cold_prefix(
        &setup_parent,
        setup_root,
        0,
        setup_txs.clone(),
        &setup_out,
        &setup_roots,
        gas,
    )?;
    ensure!(
        recomputed_funded == funded
            && wire::decode_snapshot(&funded)?.root == format!("{funded_root:x}"),
        "funded parent mismatch"
    );
    let recomputed_parent = cold_prefix(
        &funded,
        funded_root,
        2,
        prereq_txs.clone(),
        &prereq_out,
        &prereq_roots,
        gas,
    )?;
    ensure!(
        recomputed_parent == parent && wire::decode_snapshot(&parent)?.root == format!("{root:x}"),
        "candidate parent mismatch"
    );
    ensure!(
        txs[0].sequence_number() == prereq_count as u64 && txs[1].sequence_number() == 0,
        "wrong signed account sequences"
    );
    check_entry(
        &txs[0],
        publisher,
        "large_packages",
        "stage_code_chunk_and_publish_to_account",
    )?;
    check_entry(&txs[1], caller, "pool", "record_tick_zero")?;
    let TransactionPayload::EntryFunction(entry0) = txs[0].payload() else {
        unreachable!()
    };
    let TransactionPayload::EntryFunction(entry1) = txs[1].payload() else {
        unreachable!()
    };
    ensure!(
        *entry0.module().address() == publisher
            && *entry1.module().address() == publisher
            && entry1.args().is_empty(),
        "wrong publisher package or caller args"
    );
    let context = LabBatchContext {
        expected_chain_id: chain,
        fixed_features_bcs: features,
        fixed_gas_v1_bcs: None,
        fixed_gas_v2_bcs: gas_v2,
        override_pins: StrictOverridePins {
            enable_enum_option: true,
            enable_framework_for_option: true,
            option_builtin_hash: *HashValue::from_hex(
                "4ce5980ecbbb1c3e6e791609dac6d37f4cca1dbe2d9a1b00b517dcd095a12aae",
            )?
            .as_ref(),
            mem_builtin_hash: *HashValue::from_hex(
                "2bfb709b92928d7749b65e6f62e2203f51599bb51fdc97340907d9c3a18be2ea",
            )?
            .as_ref(),
        },
        max_transactions: 2,
        max_signed_bytes,
        max_gas_per_block: gas,
    };
    let cold = pinned_full(&parent, root, version)?;
    let vm = AptosExecutor::new_local_sparse_qualification(ExecutionSettings {
        concurrency_level: 1,
        max_gas_per_block: gas,
    })?;
    let cold_outputs = vm.execute(&cold, txs, Mode::SequentialOnly)?;
    ensure!(
        bcs::to_bytes(&cold_outputs)? == expected_outputs,
        "cold candidate differs from oracle"
    );
    // Every staged CLMM ID must be absent in the owned authenticated parent;
    // the actual first output must create exactly the pinned module inventory.
    use aptos_types::write_set::TransactionWrite;
    for (id, _) in &inventory {
        ensure!(
            !cold.snapshot().contains_key(&StateKey::module_id(id)),
            "CLMM module already present in parent"
        );
    }
    let mut installed = std::collections::BTreeMap::new();
    for (key, op) in cold_outputs[0].write_set().write_op_iter() {
        if let Some(id) = strict_module_id(key)? {
            let value = op
                .as_state_value()
                .context("published module has no value")?;
            ensure!(
                op.is_creation()
                    && installed
                        .insert(id, *HashValue::sha3_256_of(value.bytes()).as_ref())
                        .is_none(),
                "invalid module creation output"
            );
        }
    }
    ensure!(
        installed.into_iter().collect::<Vec<_>>() == inventory,
        "published modules differ from pinned inventory"
    );
    let mut hints = cold.accessed_keys()?;
    let blob_key = if let Some(size) = blob_size {
        let tag: StructTag = format!("{}::read_probe::Blob", publisher.to_hex_literal()).parse()?;
        let key = StateKey::resource(&publisher, &tag)?;
        let value = cold.snapshot().get(&key).context("pinned parent lacks blob")?;
        let data: Vec<u8> = bcs::from_bytes(value.bytes())?;
        ensure!(data.len() == usize::try_from(size)? && data.iter().all(|byte| *byte == 7),
            "pinned parent blob differs from setup");
        ensure!(hints.contains(&key), "full execution did not read blob");
        Some(key)
    } else {
        None
    };
    for output in &cold_outputs {
        hints.extend(
            output
                .write_set()
                .write_op_iter()
                .map(|(key, _)| key.clone()),
        );
    }
    let mut absent = BTreeSet::new();
    for key in hints {
        if !cold.snapshot().contains_key(&key) {
            if let Some(id) = strict_module_id(&key)? {
                absent.insert(id);
            }
        }
    }
    let absent: Vec<_> = absent.into_iter().collect();
    let limits = CaptureLimits {
        max_rows: crate::authenticated_state::MAX_WITNESS_ROWS,
        max_bytes: crate::authenticated_state::MAX_WITNESS_BYTES,
    };
    let mut full_observation = None;
    let captured = capture(&parent, root, version, limits, |view| {
        let gated = execute_on_assumed_full(&context, root, version, view, absent, &signed)?;
        ensure!(
            gated.post_version == version.checked_add(2).context("version overflow")?,
            "full post version mismatch"
        );
        ensure!(
            bcs::to_bytes(&gated.outputs)? == expected_outputs,
            "full outputs differ"
        );
        let mut overlay = FullOverlay {
            base: view,
            writes: Default::default(),
        };
        full_observation = Some(observe(
            &mut overlay,
            &gated.outputs,
            publisher,
            caller,
            pool_sha,
            |overlay, output| {
                overlay.apply(output);
                Ok(())
            },
        )?);
        Ok((gated.outputs, gated.roots))
    })?;
    ensure!(
        captured
            .roots
            .iter()
            .map(|r| format!("{r:x}"))
            .collect::<Vec<_>>()
            == oracle_roots,
        "full roots differ from oracle"
    );
    ensure!(
        captured.roots.last() == Some(&final_root),
        "final root pin mismatch"
    );
    let final_rows = wire::decode_snapshot(&final_parent)?;
    ensure!(
        final_rows.version == version + 2 && final_rows.root == format!("{final_root:x}"),
        "final parent mismatch"
    );
    let resource_tag: StructTag =
        format!("{}::pool::TickDiagnostic", publisher.to_hex_literal()).parse()?;
    let resource = StateKey::resource(&caller, &resource_tag)?;
    let resource_key = bcs::to_bytes(&resource)?;
    let final_resource: StateValue = bcs::from_bytes(
        &final_rows
            .entries
            .iter()
            .find(|(key, _)| key == &resource_key)
            .context("missing final tick resource")?
            .1,
    )?;
    let input = WitnessState::new(root, version, &captured.witness)?;
    let replay = execute_on_assumed_witness(&context, root, version, &input, &signed)?;
    ensure!(
        replay.post_version == version + 2
            && replay.roots == captured.roots
            && bcs::to_bytes(&replay.outputs)? == expected_outputs,
        "sparse replay differs"
    );
    if let Some(key) = &blob_key {
        ensure!(replay.witness.accessed_keys()?.contains(key),
            "sparse execution did not read blob");
    }
    let mut overlay = CumulativeOverlay::new(&replay.witness);
    let sparse_observation = observe(
        &mut overlay,
        &replay.outputs,
        publisher,
        caller,
        pool_sha,
        |overlay, output| overlay.apply(output),
    )?;
    ensure!(
        full_observation.context("missing full observations")? == sparse_observation,
        "full/sparse observations differ"
    );
    ensure!(
        sparse_observation.1 == bcs::to_bytes(&final_resource)?,
        "tick resource differs from pinned final state"
    );
    replay.witness.ensure_no_extra()?;
    let observation_bytes = bcs::to_bytes(&sparse_observation)?;
    match run {
        Run::Candidate | Run::BlobCandidate => {
            let path = std::path::PathBuf::from(env::var("RANVIER_MIN_OBSERVATION_CANDIDATE_OUT")?);
            write_new(&path, &observation_bytes)?;
            eprintln!(
                "non-authoritative minimal observation candidate SHA3: {:x}",
                HashValue::sha3_256_of(&observation_bytes)
            );
        }
        Run::Pinned | Run::BlobPinned => {
            let expected = HashValue::from_hex(&env::var("RANVIER_MIN_OBSERVATIONS_SHA3")?)?;
            let path = std::path::PathBuf::from(env::var("RANVIER_MIN_BUNDLE_OUT")?);
            publish_bundle(&path, root, version, &signed, &captured.witness, &observation_bytes, expected)?;
            verify_bundle(&path, root, version, &signed, expected)?;
        }
    }
    Ok(())
}

#[test]
fn minimal_observer_requires_publication_and_caller_resource() -> Result<()> {
    use aptos_types::{
        state_store::state_value::StateValue,
        write_set::{WriteOp, WriteSetMut},
    };
    let publisher: AccountAddress = "0xa11ce".parse()?;
    let caller: AccountAddress = "0xb0b".parse()?;
    let pool = StateKey::module(&publisher, ident_str!("pool"));
    let tag: StructTag = format!("{}::pool::TickDiagnostic", publisher.to_hex_literal()).parse()?;
    let key = StateKey::resource(&caller, &tag)?;
    let state = crate::StateSnapshot::new();
    let root = state_commitment(&state)?;
    let parent = wire::encode_parent(9, state)?;
    let full = pinned_full(&parent, root, 9)?;
    let module = vec![7, 8, 9];
    let publish = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(
            pool.clone(),
            WriteOp::legacy_creation(module.clone().into()),
        )])
        .freeze()?,
    );
    let call = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(
            key.clone(),
            WriteOp::legacy_creation(bcs::to_bytes(&(1u128 << 64))?.into()),
        )])
        .freeze()?,
    );
    let outputs = vec![publish, call];
    let mut overlay = FullOverlay {
        base: &full,
        writes: Default::default(),
    };
    let result = observe(
        &mut overlay,
        &outputs,
        publisher,
        caller,
        HashValue::sha3_256_of(&module),
        |overlay, output| {
            overlay.apply(output);
            Ok(())
        },
    )?;
    let expected = StateValue::new_legacy(bcs::to_bytes(&(1u128 << 64))?.into());
    assert_eq!(result.1, bcs::to_bytes(&expected)?);
    let mut bad = FullOverlay {
        base: &full,
        writes: Default::default(),
    };
    assert!(observe(
        &mut bad,
        &outputs,
        publisher,
        caller,
        HashValue::zero(),
        |overlay, output| {
            overlay.apply(output);
            Ok(())
        }
    )
    .is_err());
    let empty = TransactionOutput::new_success_with_write_set(WriteSetMut::new(vec![]).freeze()?);
    let wrong_call = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(
            key.clone(),
            WriteOp::legacy_creation(bcs::to_bytes(&1u128)?.into()),
        )])
        .freeze()?,
    );
    for candidate in [
        vec![empty.clone(), outputs[1].clone()],
        vec![outputs[0].clone(), empty],
        vec![outputs[0].clone(), wrong_call],
    ] {
        let mut overlay = FullOverlay {
            base: &full,
            writes: Default::default(),
        };
        assert!(observe(
            &mut overlay,
            &candidate,
            publisher,
            caller,
            HashValue::sha3_256_of(&module),
            |overlay, out| {
                overlay.apply(out);
                Ok(())
            }
        )
        .is_err());
    }
    let occupied: crate::StateSnapshot = [(key, expected)].into_iter().collect();
    let occupied_root = state_commitment(&occupied)?;
    let occupied_parent = wire::encode_parent(9, occupied)?;
    let occupied_view = pinned_full(&occupied_parent, occupied_root, 9)?;
    let mut occupied_overlay = FullOverlay {
        base: &occupied_view,
        writes: Default::default(),
    };
    assert!(observe(
        &mut occupied_overlay,
        &outputs,
        publisher,
        caller,
        HashValue::sha3_256_of(&module),
        |overlay, out| {
            overlay.apply(out);
            Ok(())
        }
    )
    .is_err());
    Ok(())
}
