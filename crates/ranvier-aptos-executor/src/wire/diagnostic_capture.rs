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
    use crate::{authenticated_state::WitnessState, wire::encode_parent, StateSnapshot};
    use aptos_types::{
        state_store::state_value::StateValue,
        write_set::{WriteOp, WriteSetMut},
    };
    use move_core_types::{account_address::AccountAddress, ident_str};

    /// Explicitly pinned inputs are supplied by the diagnostic operator. The
    /// fixture manifest is used only to compare the oracle's per-tx roots.
    #[test]
    #[ignore = "requires trusted AMM diagnostic artifacts and the scoped publish gate"]
    fn amm_fixture_captures_and_replays_through_shared_lab_core() -> Result<()> {
        use crate::lab_publish_batch::{
            execute_on_assumed_parent, execute_on_assumed_witness, LabBatchContext,
        };
        use anyhow::{ensure, Context};
        use aptos_types::on_chain_config::{Features, GasScheduleV2};
        use std::{
            env,
            fs::{self, OpenOptions},
            io::Write,
            path::PathBuf,
        };

        let dir = PathBuf::from(env::var("RANVIER_AMM_FIXTURE")?);
        let root = HashValue::from_hex(&env::var("RANVIER_AMM_PARENT_ROOT")?)?;
        let version: u64 = env::var("RANVIER_AMM_PARENT_VERSION")?.parse()?;
        let chain: u8 = env::var("RANVIER_AMM_CHAIN_ID")?.parse()?;
        let max_gas: u64 = env::var("RANVIER_AMM_BLOCK_GAS")?.parse()?;
        let max_transactions: usize = env::var("RANVIER_AMM_MAX_TRANSACTIONS")?.parse()?;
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
        let features: Features = bcs::from_bytes(&features_bytes)?;
        let gas: GasScheduleV2 = bcs::from_bytes(&gas_bytes)?;
        ensure!(
            bcs::to_bytes(&features)? == features_bytes && bcs::to_bytes(&gas)? == gas_bytes,
            "noncanonical config"
        );
        let expected_verifier_identity = move_vm_runtime::VerifierIdentity::new(
            aptos_vm_environment::prod_configs::aptos_prod_verifier_config(
                gas.feature_version,
                &features,
            ),
            aptos_vm_environment::prod_configs::aptos_prod_deserializer_config(&features),
        );
        let context = LabBatchContext {
            expected_chain_id: chain,
            expected_verifier_identity,
            max_transactions,
            max_gas_per_block: max_gas,
        };
        let parent = fs::read(dir.join("parent.bcs"))?;
        let signed = fs::read(dir.join("transactions.bcs"))?;
        let expected_outputs = fs::read(dir.join("outputs.bcs"))?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)?;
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
        let captured = capture(&parent, root, version, limits, |view, inventory| {
            execute_on_assumed_parent(&context, view, inventory, &signed)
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
        witness.ensure_no_extra()?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(env::var("RANVIER_AMM_WITNESS_OUT")?)?;
        output.write_all(&captured.witness)?;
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
