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
