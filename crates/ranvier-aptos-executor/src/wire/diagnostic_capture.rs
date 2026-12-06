// SPDX-License-Identifier: AGPL-3.0-or-later
//! Full-parent trace and sparse opening preparation for local diagnostics.
//! No execution policy, accepted-head authentication or proof admission lives here.
use super::{Parent, PARENT_V1};
use crate::{
    apply_outputs,
    sparse_openings::{export, CaptureLimits, RecordingView},
    state_commitment,
};
use anyhow::{ensure, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        StateViewResult, TStateView,
    },
    transaction::{TransactionOutput, TransactionStatus},
};

/// Complete snapshot pinned by the diagnostic caller. The root must come from
/// an independently trusted input, not from the exported fixture manifest.
pub struct DiagnosticParentView(Parent);
impl TStateView for DiagnosticParentView {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        self.0.next_version()
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.0.get_usage()
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        self.0.get_state_slot(key)
    }
}

pub struct CapturedDiagnostic {
    pub witness: Vec<u8>,
    pub outputs: Vec<TransactionOutput>,
    pub roots: Vec<HashValue>,
}

/// Run the caller's shared execution and postchecks over a recording view.
/// The closure must include all preflight/config/VM/observation reads that the
/// sparse replay performs. Writes are opened against the original parent.
/// Callers must replay through that same entry, compare outputs and roots, and
/// check witness closure *after* every replay postcheck; this does not do so.
pub fn capture<F>(
    parent_bytes: &[u8],
    expected_root: HashValue,
    expected_version: u64,
    limits: CaptureLimits,
    run_and_postcheck: F,
) -> Result<CapturedDiagnostic>
where
    F: FnOnce(
        &RecordingView<'_, DiagnosticParentView>,
        Vec<(move_core_types::language_storage::ModuleId, [u8; 32])>,
    ) -> Result<Vec<TransactionOutput>>,
{
    ensure!(parent_bytes.starts_with(&PARENT_V1), "not a native parent");
    let parent: Parent = bcs::from_bytes(parent_bytes)?;
    ensure!(
        bcs::to_bytes(&parent)? == parent_bytes
            && parent.version == expected_version
            && parent.version < u64::MAX,
        "invalid parent bytes or version"
    );
    ensure!(
        state_commitment(&parent.values)? == expected_root,
        "parent root mismatch"
    );
    let full = DiagnosticParentView(parent);
    // This inventory is authenticated by the full parent root, but the root
    // does not establish prior bytecode verification under the assumed config.
    let inventory = full
        .0
        .values
        .iter()
        .filter_map(|(key, value)| {
            use aptos_types::state_store::state_key::inner::StateKeyInner;
            match key.inner() {
                StateKeyInner::AccessPath(path) => path
                    .try_get_module_id()
                    .map(|id| (id, *HashValue::sha3_256_of(value.bytes()).as_ref())),
                _ => None,
            }
        })
        .collect();
    let trace = RecordingView::new(&full);
    let outputs = run_and_postcheck(&trace, inventory)?;
    ensure!(!outputs.is_empty(), "empty diagnostic outputs");
    let mut state = full.0.values.clone();
    let mut roots = Vec::with_capacity(outputs.len());
    for output in &outputs {
        ensure!(
            matches!(output.status(), TransactionStatus::Keep(_)) && !output.has_new_epoch_event(),
            "unsupported diagnostic output"
        );
        apply_outputs(&mut state, std::slice::from_ref(output));
        roots.push(state_commitment(&state)?);
    }
    let witness = export(
        &full.0.values,
        expected_root,
        trace.accessed_keys()?,
        &outputs,
        limits,
    )?;
    Ok(CapturedDiagnostic {
        witness,
        outputs,
        roots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authenticated_state::WitnessState,
        lab_amm_observation::{check_swap, observe, AMM_FIXTURE_VIEW_GAS},
        wire::encode_parent,
        StateSnapshot,
    };
    use aptos_types::{
        state_store::state_value::StateValue,
        write_set::{WriteOp, WriteSetMut},
    };
    use move_core_types::{account_address::AccountAddress, ident_str};

    // Full-state observation overlay records every base read through the same
    // tracing view used by execution. Sparse postchecks use CumulativeOverlay.
    struct FullOverlay<'a, V> {
        base: &'a V,
        writes: std::collections::BTreeMap<StateKey, Option<StateValue>>,
    }
    impl<V: TStateView<Key = StateKey>> TStateView for FullOverlay<'_, V> {
        type Key = StateKey;
        fn next_version(&self) -> u64 {
            self.base.next_version()
        }
        fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
            self.base.get_usage()
        }
        fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
            match self.writes.get(key) {
                Some(value) => Ok(StateSlot::from_db_get(
                    value.clone().map(|v| (self.base.next_version() - 1, v)),
                )),
                None => self.base.get_state_slot(key),
            }
        }
    }
    impl<V> FullOverlay<'_, V> {
        fn apply(&mut self, out: &TransactionOutput) {
            use aptos_types::write_set::TransactionWrite;
            for (key, op) in out.write_set().write_op_iter() {
                self.writes.insert(key.clone(), op.as_state_value());
            }
        }
    }
    fn check_amm_corpus(
        signed: &[u8],
        outputs: &[u8],
        count: usize,
        publisher: AccountAddress,
        caller: AccountAddress,
    ) -> Result<([usize; 2], [usize; 2])> {
        use anyhow::{ensure, Context};
        use aptos_types::{
            state_store::state_key::inner::StateKeyInner,
            transaction::{
                ExecutionStatus, SignedTransaction, TransactionPayload, TransactionStatus,
            },
            write_set::TransactionWrite,
        };
        let txns: Vec<SignedTransaction> = bcs::from_bytes(signed)?;
        let outs: Vec<TransactionOutput> = bcs::from_bytes(outputs)?;
        ensure!(
            publisher != caller
                && txns.len() == count
                && outs.len() == count
                && bcs::to_bytes(&txns)? == signed
                && bcs::to_bytes(&outs)? == outputs,
            "invalid pinned AMM corpus"
        );
        ensure!(
            outs.iter().all(|out| matches!(
                out.status(),
                TransactionStatus::Keep(ExecutionStatus::Success)
            )),
            "AMM corpus contains a non-success output"
        );
        let (mut initial, mut stages, mut swaps, mut versions) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for (i, tx) in txns.iter().enumerate() {
            let TransactionPayload::EntryFunction(entry) = tx.payload() else {
                continue;
            };
            let module = entry.module();
            let function = entry.function().as_str();
            if tx.sender() == publisher
                && *module.address() == AccountAddress::ONE
                && module.name().as_str() == "code"
                && function == "publish_package_txn"
            {
                initial.push(i);
            }
            if tx.sender() == publisher
                && *module.address() == publisher
                && module.name().as_str() == "large_packages"
                && function == "stage_code_chunk_and_publish_to_account"
            {
                stages.push(i);
            }
            if tx.sender() == caller
                && *module.address() == publisher
                && module.name().as_str() == "fixture"
            {
                if function == "swap" {
                    swaps.push(i);
                }
                if function == "assert_pool_version" {
                    ensure!(
                        entry.ty_args().is_empty() && entry.args().len() == 1,
                        "invalid version call"
                    );
                    versions.push((i, bcs::from_bytes::<u64>(&entry.args()[0])?));
                }
            }
        }
        ensure!(swaps.len() == 2, "expected two caller swaps");
        ensure!(
            versions.len() == 2 && versions[0].1 == 1 && versions[1].1 == 2,
            "expected signed caller version assertions 1 then 2"
        );
        let initial = *initial.first().context("missing publisher publication")?;
        let first_stage = *stages
            .iter()
            .find(|&&i| initial < i && i < swaps[0])
            .context("missing initial staged publication")?;
        let upgrade = *stages
            .iter()
            .find(|&&i| swaps[0] < i && i < swaps[1])
            .context("missing staged upgrade")?;
        ensure!(
            swaps[0] < versions[0].0
                && versions[0].0 < upgrade
                && upgrade < versions[1].0
                && versions[1].0 < swaps[1],
            "version call order mismatch"
        );
        let has_published_module = |out: &TransactionOutput| {
            out.write_set().write_op_iter().any(|(key, op)| {
            matches!(key.inner(), StateKeyInner::AccessPath(path) if path.try_get_module_id().is_some_and(|id| *id.address() == publisher))
                && op.as_state_value().is_some()
        })
        };
        ensure!(
            has_published_module(&outs[initial]) && has_published_module(&outs[first_stage]),
            "initial publication missing module writes"
        );
        let pool_module = StateKey::module(&publisher, ident_str!("pool"));
        ensure!(
            outs[first_stage]
                .write_set()
                .write_op_iter()
                .any(|(key, op)| key == &pool_module && op.is_creation()),
            "initial staged publish did not create the CLMM pool module"
        );
        ensure!(
            outs[upgrade]
                .write_set()
                .write_op_iter()
                .any(|(key, op)| key == &pool_module && op.is_modification()),
            "staged upgrade did not update the same CLMM pool module"
        );
        let probe = StateKey::module(&publisher, ident_str!("upgrade_probe"));
        ensure!(
            outs[upgrade]
                .write_set()
                .write_op_iter()
                .any(|(key, op)| key == &probe && op.as_state_value().is_some()),
            "upgrade probe missing from staged publication"
        );
        Ok(([swaps[0], swaps[1]], [versions[0].0, versions[1].0]))
    }

    enum DiagnosticRun {
        Candidate,
        Pinned,
    }

    // Completion receipts are local integrity metadata, never an attestation.
    // A consumer must check the root, signed input and observation pins from
    // independent sources and verify the witness against the expected root.
    fn bundle_receipt(
        root: HashValue,
        version: u64,
        signed: &[u8],
        witness: &[u8],
        observations: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&(
            b"ranvier/amm-diagnostic-bundle/v1".to_vec(),
            root.as_ref().to_vec(),
            version,
            HashValue::sha3_256_of(signed).as_ref().to_vec(),
            HashValue::sha3_256_of(witness).as_ref().to_vec(),
            HashValue::sha3_256_of(observations).as_ref().to_vec(),
        ))?)
    }
    fn write_new(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }
    fn publish_bundle(
        dir: &std::path::Path,
        root: HashValue,
        version: u64,
        signed: &[u8],
        witness: &[u8],
        observations: &[u8],
        expected_observations: HashValue,
    ) -> Result<()> {
        ensure!(
            HashValue::sha3_256_of(observations) == expected_observations,
            "observation pin mismatch"
        );
        // The directory is new and unique. Partial bundles have no receipt and
        // must be discarded by readers; retries choose a new directory.
        std::fs::create_dir(dir)?;
        write_new(&dir.join("witness.bcs"), witness)?;
        write_new(&dir.join("observations.bcs"), observations)?;
        let receipt = bundle_receipt(root, version, signed, witness, observations)?;
        write_new(&dir.join("receipt.pending"), &receipt)?;
        // The target cannot preexist in this newly created private directory.
        std::fs::rename(dir.join("receipt.pending"), dir.join("receipt.bcs"))?;
        Ok(())
    }
    fn verify_bundle(
        dir: &std::path::Path,
        root: HashValue,
        version: u64,
        signed: &[u8],
        expected_observations: HashValue,
    ) -> Result<()> {
        let witness = std::fs::read(dir.join("witness.bcs"))?;
        // Reauthenticate openings against the externally pinned parent. This
        // does not replace replay or witness-closure checks by the consumer.
        WitnessState::new(root, version, &witness)?;
        let observations = std::fs::read(dir.join("observations.bcs"))?;
        ensure!(
            HashValue::sha3_256_of(&observations) == expected_observations,
            "observation pin mismatch"
        );
        let receipt = std::fs::read(dir.join("receipt.bcs"))?;
        ensure!(
            receipt == bundle_receipt(root, version, signed, &witness, &observations)?,
            "missing or inconsistent diagnostic receipt"
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires trusted AMM diagnostic artifacts and the scoped publish gate"]
    fn amm_observation_candidate() -> Result<()> {
        run_amm_diagnostic(DiagnosticRun::Candidate)
    }

    #[test]
    #[ignore = "requires reviewed observation pin and the scoped publish gate"]
    fn amm_fixture_captures_and_replays_through_shared_lab_core() -> Result<()> {
        run_amm_diagnostic(DiagnosticRun::Pinned)
    }

    /// Explicitly pinned inputs are supplied by the diagnostic operator. The
    /// fixture manifest is used only to compare the oracle's per-tx roots.
    fn run_amm_diagnostic(run: DiagnosticRun) -> Result<()> {
        use crate::lab_publish_batch::{
            execute_on_assumed_parent, execute_on_assumed_witness, LabBatchContext,
        };
        use anyhow::{ensure, Context};
        use std::{env, fs, path::PathBuf};

        let dir = PathBuf::from(env::var("RANVIER_AMM_FIXTURE")?);
        let root = HashValue::from_hex(&env::var("RANVIER_AMM_PARENT_ROOT")?)?;
        let version: u64 = env::var("RANVIER_AMM_PARENT_VERSION")?.parse()?;
        let chain: u8 = env::var("RANVIER_AMM_CHAIN_ID")?.parse()?;
        let max_gas: u64 = env::var("RANVIER_AMM_BLOCK_GAS")?.parse()?;
        let view_gas = AMM_FIXTURE_VIEW_GAS;
        let max_transactions: usize = env::var("RANVIER_AMM_MAX_TRANSACTIONS")?.parse()?;
        let count: usize = env::var("RANVIER_AMM_TRANSACTION_COUNT")?.parse()?;
        let publisher: AccountAddress = env::var("RANVIER_AMM_PUBLISHER")?.parse()?;
        let caller: AccountAddress = env::var("RANVIER_AMM_CALLER")?.parse()?;
        ensure!(
            count > 0 && count <= max_transactions,
            "invalid corpus count"
        );
        let features_bytes = fs::read(dir.join("features.bcs"))?;
        let gas_bytes = fs::read(dir.join("gas-v2.bcs"))?;
        ensure!(
            HashValue::sha3_256_of(&features_bytes)
                == HashValue::from_hex(&env::var("RANVIER_AMM_FEATURES_SHA3")?)?,
            "feature pin mismatch"
        );
        ensure!(
            HashValue::sha3_256_of(&gas_bytes)
                == HashValue::from_hex(&env::var("RANVIER_AMM_GAS_V2_SHA3")?)?,
            "gas pin mismatch"
        );
        let gas_v1_pin = env::var("RANVIER_AMM_GAS_V1_SHA3")?;
        let gas_v1_bytes = if gas_v1_pin == "absent" {
            None
        } else {
            let bytes = fs::read(dir.join("gas-v1.bcs"))?;
            ensure!(
                HashValue::sha3_256_of(&bytes) == HashValue::from_hex(&gas_v1_pin)?,
                "gas v1 pin mismatch"
            );
            Some(bytes)
        };
        let context = LabBatchContext {
            expected_chain_id: chain,
            fixed_features_bcs: features_bytes,
            fixed_gas_v2_bcs: gas_bytes,
            fixed_gas_v1_bcs: gas_v1_bytes,
            max_transactions,
            max_gas_per_block: max_gas,
        };
        let parent = fs::read(dir.join("parent.bcs"))?;
        let read_pinned = |file: &str, env_name: &str| -> Result<Vec<u8>> {
            let bytes = fs::read(dir.join(file))?;
            ensure!(
                HashValue::sha3_256_of(&bytes) == HashValue::from_hex(&env::var(env_name)?)?,
                "diagnostic artifact pin mismatch: {file}"
            );
            Ok(bytes)
        };
        let signed = read_pinned("transactions.bcs", "RANVIER_AMM_TRANSACTIONS_SHA3")?;
        let expected_outputs = read_pinned("outputs.bcs", "RANVIER_AMM_OUTPUTS_SHA3")?;
        let manifest_bytes = read_pinned("manifest.json", "RANVIER_AMM_MANIFEST_SHA3")?;
        let (swaps, version_calls) =
            check_amm_corpus(&signed, &expected_outputs, count, publisher, caller)?;
        let pool_v1 = HashValue::from_hex(&env::var("RANVIER_AMM_POOL_V1_SHA3")?)?;
        let pool_v2 = HashValue::from_hex(&env::var("RANVIER_AMM_POOL_V2_SHA3")?)?;
        ensure!(pool_v1 != pool_v2, "pool upgrade must change module bytes");
        let final_parent = read_pinned("final-parent.bcs", "RANVIER_AMM_FINAL_PARENT_SHA3")?;
        let final_rows = crate::wire::decode_snapshot(&final_parent)?;
        ensure!(
            final_rows.version
                == version
                    .checked_add(count.try_into()?)
                    .context("version overflow")?,
            "oracle final version mismatch"
        );
        let probe_key = StateKey::module(&publisher, ident_str!("upgrade_probe"));
        let probe_bcs = bcs::to_bytes(&probe_key)?;
        let final_probe = final_rows
            .entries
            .iter()
            .find(|(key, _)| key == &probe_bcs)
            .context("oracle missing upgraded probe")?;
        let final_probe: StateValue = bcs::from_bytes(&final_probe.1)?;
        let pool_key = bcs::to_bytes(&StateKey::module(&publisher, ident_str!("pool")))?;
        let final_pool: StateValue = bcs::from_bytes(
            &final_rows
                .entries
                .iter()
                .find(|(key, _)| key == &pool_key)
                .context("oracle missing pool module")?
                .1,
        )?;
        ensure!(
            HashValue::sha3_256_of(final_pool.bytes()) == pool_v2,
            "oracle pool module pin mismatch"
        );
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)?;
        let oracle_roots: Vec<HashValue> = manifest["roots_after"]
            .as_array()
            .context("missing oracle roots")?
            .iter()
            .map(|v| {
                HashValue::from_hex(v.as_str().context("invalid oracle root")?).map_err(Into::into)
            })
            .collect::<Result<_>>()?;
        let limits = CaptureLimits {
            max_rows: crate::authenticated_state::MAX_WITNESS_ROWS,
            max_bytes: crate::authenticated_state::MAX_WITNESS_BYTES,
        };
        let mut full_observations = None;
        let captured = capture(&parent, root, version, limits, |view, inventory| {
            let outputs = execute_on_assumed_parent(&context, view, inventory, &signed)?;
            ensure!(
                bcs::to_bytes(&outputs)? == expected_outputs,
                "full outputs differ from oracle"
            );
            let mut overlay = FullOverlay {
                base: view,
                writes: Default::default(),
            };
            full_observations = Some(observe(
                &mut overlay,
                &outputs,
                swaps,
                version_calls,
                publisher,
                caller,
                view_gas,
                |overlay, out| {
                    overlay.apply(out);
                    Ok(())
                },
            )?);
            Ok(outputs)
        })?;
        ensure!(
            bcs::to_bytes(&captured.outputs)? == expected_outputs,
            "full execution differs from oracle"
        );
        ensure!(
            captured.roots == oracle_roots,
            "full roots differ from oracle"
        );
        let witness = WitnessState::new(root, version, &captured.witness)?;
        let replay = execute_on_assumed_witness(&context, root, version, &witness, &signed)?;
        ensure!(
            bcs::to_bytes(&replay.outputs)? == expected_outputs,
            "sparse outputs differ from oracle"
        );
        ensure!(
            replay.roots == captured.roots,
            "sparse roots differ from full execution"
        );
        ensure!(
            captured.roots.last().map(|root| format!("{root:x}")) == Some(final_rows.root),
            "oracle final state root mismatch"
        );
        let mut sparse_overlay = crate::authenticated_state::CumulativeOverlay::new(&witness);
        let sparse_observations = observe(
            &mut sparse_overlay,
            &replay.outputs,
            swaps,
            version_calls,
            publisher,
            caller,
            view_gas,
            |overlay, out| overlay.apply(out),
        )?;
        let full_observations = full_observations.context("missing full observations")?;
        ensure!(
            full_observations == sparse_observations,
            "sparse AMM observations differ"
        );
        ensure!(
            sparse_observations.0.len() == 2,
            "missing swap observations"
        );
        ensure!(
            sparse_observations.0[0].1 .0[0] == sparse_observations.0[1].0 .0[0],
            "pool identity changed across upgrade"
        );
        for (before, after) in &sparse_observations.0 {
            check_swap(before, after)?;
        }
        ensure!(
            sparse_observations.2 == vec![pool_v1, pool_v2],
            "pool module code differs from independently pinned versions"
        );
        ensure!(
            sparse_observations.1 == Some(final_probe),
            "upgraded module differs from pinned final state"
        );
        // The observation view makes additional reads. Closure must be checked last.
        witness.ensure_no_extra()?;
        let probe = sparse_observations
            .1
            .as_ref()
            .context("missing upgraded probe")?;
        let observation_bytes = bcs::to_bytes(&(
            &sparse_observations.0,
            sparse_observations
                .2
                .iter()
                .map(|hash| hash.as_ref().to_vec())
                .collect::<Vec<_>>(),
            HashValue::sha3_256_of(probe.bytes()).as_ref().to_vec(),
        ))?;
        match run {
            DiagnosticRun::Candidate => {
                let path = PathBuf::from(env::var("RANVIER_AMM_OBSERVATION_CANDIDATE_OUT")?);
                write_new(&path, &observation_bytes)?;
                eprintln!(
                    "non-authoritative observation candidate SHA3: {:x}",
                    HashValue::sha3_256_of(&observation_bytes)
                );
            }
            DiagnosticRun::Pinned => {
                let expected = HashValue::from_hex(&env::var("RANVIER_AMM_OBSERVATIONS_SHA3")?)?;
                let dir = PathBuf::from(env::var("RANVIER_AMM_BUNDLE_OUT")?);
                publish_bundle(
                    &dir,
                    root,
                    version,
                    &signed,
                    &captured.witness,
                    &observation_bytes,
                    expected,
                )?;
                verify_bundle(&dir, root, version, &signed, expected)?;
            }
        }
        Ok(())
    }

    #[test]
    fn bundle_requires_complete_receipt_and_external_pins() -> Result<()> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ranvier-amm-bundle-test-{}-{unique}",
            std::process::id()
        ));
        let key = StateKey::module(&AccountAddress::ONE, ident_str!("example"));
        let state: StateSnapshot = [(key.clone(), StateValue::new_legacy(vec![1].into()))]
            .into_iter()
            .collect();
        let root = state_commitment(&state)?;
        let witness = export(
            &state,
            root,
            [key].into_iter().collect(),
            &[],
            CaptureLimits {
                max_rows: 8,
                max_bytes: 4096,
            },
        )?;
        let obs = b"observation";
        let expected = HashValue::sha3_256_of(obs);
        assert!(
            publish_bundle(&dir, root, 2, b"signed", &witness, obs, HashValue::zero()).is_err()
        );
        assert!(!dir.exists());
        publish_bundle(&dir, root, 2, b"signed", &witness, obs, expected)?;
        verify_bundle(&dir, root, 2, b"signed", expected)?;
        assert!(publish_bundle(&dir, root, 2, b"signed", &witness, obs, expected).is_err());
        assert!(verify_bundle(&dir, HashValue::zero(), 2, b"signed", expected).is_err());
        assert!(verify_bundle(&dir, root, 3, b"signed", expected).is_err());
        assert!(verify_bundle(&dir, root, 2, b"wrong", expected).is_err());
        assert!(verify_bundle(&dir, root, 2, b"signed", HashValue::zero()).is_err());
        // A matching unkeyed receipt cannot turn a canonical but invalid opening
        // into an authenticated witness.
        let mut rows: Vec<crate::authenticated_state::WitnessRow> = bcs::from_bytes(&witness)?;
        rows[0].value = Some(StateValue::new_legacy(vec![2].into()));
        let invalid = bcs::to_bytes(&rows)?;
        let invalid_dir = dir.with_extension("invalid-opening");
        publish_bundle(&invalid_dir, root, 2, b"signed", &invalid, obs, expected)?;
        assert_eq!(
            std::fs::read(invalid_dir.join("receipt.bcs"))?,
            bundle_receipt(root, 2, b"signed", &invalid, obs)?
        );
        assert!(verify_bundle(&invalid_dir, root, 2, b"signed", expected).is_err());
        std::fs::rename(dir.join("receipt.bcs"), dir.join("interrupted-receipt.bcs"))?;
        assert!(verify_bundle(&dir, root, 2, b"signed", expected).is_err());
        Ok(())
    }

    #[test]
    fn diagnostic_receipt_binds_all_bundle_inputs() -> Result<()> {
        let root = HashValue::sha3_256_of(b"root");
        let baseline = bundle_receipt(root, 2, b"signed", b"witness", b"observations")?;
        assert_ne!(
            baseline,
            bundle_receipt(HashValue::zero(), 2, b"signed", b"witness", b"observations")?
        );
        assert_ne!(
            baseline,
            bundle_receipt(root, 2, b"other", b"witness", b"observations")?
        );
        assert_ne!(
            baseline,
            bundle_receipt(root, 2, b"signed", b"other", b"observations")?
        );
        assert_ne!(
            baseline,
            bundle_receipt(root, 2, b"signed", b"witness", b"other")?
        );
        assert_ne!(
            baseline,
            bundle_receipt(root, 3, b"signed", b"witness", b"observations")?
        );
        Ok(())
    }

    #[test]
    fn traces_absent_reads_and_unread_writes_against_pinned_parent() -> Result<()> {
        let present = StateKey::module(&AccountAddress::ONE, ident_str!("present"));
        let absent = StateKey::module(&AccountAddress::ONE, ident_str!("absent"));
        let created = StateKey::module(&AccountAddress::ONE, ident_str!("created"));
        let state: StateSnapshot = [(present.clone(), StateValue::new_legacy(vec![1].into()))]
            .into_iter()
            .collect();
        let root = state_commitment(&state)?;
        let parent = encode_parent(2, state)?;
        let limits = CaptureLimits {
            max_rows: 32,
            max_bytes: 1024 * 1024,
        };
        let output = TransactionOutput::new_success_with_write_set(
            WriteSetMut::new(vec![(created, WriteOp::legacy_creation(vec![4].into()))]).freeze()?,
        );
        let captured = capture(&parent, root, 2, limits, |view, inventory| {
            assert_eq!(inventory.len(), 1);
            assert!(view.get_state_value(&present)?.is_some());
            assert!(view.get_state_value(&absent)?.is_none());
            Ok(vec![output.clone()])
        })?;
        let witness = WitnessState::new(root, 2, &captured.witness)?;
        assert!(witness.get_state_value(&present)?.is_some());
        assert!(witness.get_state_value(&absent)?.is_none());
        assert_eq!(witness.roots_after(&captured.outputs)?, captured.roots);
        witness.ensure_no_extra()?;
        assert!(capture(&parent, HashValue::zero(), 2, limits, |_, _| unreachable!()).is_err());
        assert!(capture(&parent, root, 3, limits, |_, _| unreachable!()).is_err());
        Ok(())
    }
}
