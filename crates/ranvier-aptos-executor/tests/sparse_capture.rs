// SPDX-License-Identifier: AGPL-3.0-or-later
#[path = "../examples/support/sparse_openings.rs"]
mod reference_openings;

use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewResult, TStateView,
    },
    transaction::TransactionOutput,
    write_set::{WriteOp, WriteSetMut},
};
use move_core_types::{account_address::AccountAddress, ident_str};
use ranvier_aptos_executor::{
    apply_outputs,
    authenticated_state::WitnessState,
    sparse_openings::{export, CaptureLimits, RecordingView},
    state_commitment, StateSnapshot,
};

struct View(StateSnapshot);
impl TStateView for View {
    type Key = StateKey;
    fn next_version(&self) -> u64 {
        1
    }
    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }
    fn get_state_slot(&self, key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            self.0.get(key).cloned().map(|v| (0, v)),
        ))
    }
}
fn key(n: u8) -> StateKey {
    let mut address = [0; 32];
    address[31] = n;
    StateKey::module(&AccountAddress::new(address), ident_str!("capture"))
}
#[test]
fn captures_present_absent_and_unread_write_keys() -> Result<()> {
    let view = View(
        (0..12)
            .map(|n| (key(n), StateValue::new_legacy(vec![n].into())))
            .collect(),
    );
    let root = state_commitment(&view.0)?;
    let trace = RecordingView::new(&view);
    assert!(trace.get_state_value(&key(0))?.is_some());
    assert!(trace.get_state_value(&key(20))?.is_none());
    let output = TransactionOutput::new_success_with_write_set(
        WriteSetMut::new(vec![(key(21), WriteOp::legacy_creation(vec![42].into()))]).freeze()?,
    );
    let limits = CaptureLimits {
        max_rows: 4096,
        max_bytes: 8 * 1024 * 1024,
    };
    let bytes = export(
        &view.0,
        root,
        trace.accessed_keys()?,
        std::slice::from_ref(&output),
        limits,
    )?;
    assert!(export(&view.0, root, Default::default(), &[], limits).is_err());
    assert!(export(
        &view.0,
        root,
        trace.accessed_keys()?,
        std::slice::from_ref(&output),
        CaptureLimits {
            max_rows: 2,
            ..limits
        }
    )
    .is_err());
    assert!(export(
        &view.0,
        root,
        trace.accessed_keys()?,
        std::slice::from_ref(&output),
        CaptureLimits {
            max_bytes: bytes.len() - 1,
            ..limits
        }
    )
    .is_err());
    let sparse = WitnessState::new(root, 0, &bytes)?;
    assert!(sparse.get_state_value(&key(0))?.is_some());
    assert!(sparse.get_state_value(&key(20))?.is_none());
    let result = sparse.root_after(&output)?;
    sparse.ensure_no_extra()?;
    let mut post = view.0.clone();
    apply_outputs(&mut post, &[output]);
    assert_eq!(result, state_commitment(&post)?);
    assert!(export(
        &view.0,
        HashValue::zero(),
        trace.accessed_keys()?,
        &[],
        limits
    )
    .is_err());
    assert!(WitnessState::new(HashValue::zero(), 0, &bytes).is_err());
    Ok(())
}

#[test]
fn cached_streaming_export_matches_reference_proofs() -> Result<()> {
    let limits = CaptureLimits {
        max_rows: 4096,
        max_bytes: 8 * 1024 * 1024,
    };
    for size in [0u8, 1, 2, 7, 32, 127] {
        let snapshot: StateSnapshot = (0..size)
            .map(|n| (key(n), StateValue::new_legacy(vec![n; 4].into())))
            .collect();
        let root = state_commitment(&snapshot)?;
        let keys: std::collections::BTreeSet<_> = (0..200).map(key).collect();
        let leaves = reference_openings::leaves(&snapshot)?;
        let rows = keys
            .iter()
            .cloned()
            .map(|key| reference_openings::opening(&snapshot, &leaves, root, key))
            .collect::<Result<Vec<_>>>()?;
        let expected = bcs::to_bytes(&rows)?;
        let actual = export(&snapshot, root, keys.clone(), &[], limits)?;
        assert_eq!(actual, expected, "snapshot size {size}");
        WitnessState::new(root, 0, &actual)?;
        assert!(export(
            &snapshot,
            root,
            keys.clone(),
            &[],
            CaptureLimits {
                max_bytes: expected.len() - 1,
                ..limits
            }
        )
        .is_err());
        assert_eq!(
            export(
                &snapshot,
                root,
                keys,
                &[],
                CaptureLimits {
                    max_bytes: expected.len(),
                    ..limits
                }
            )?,
            expected
        );
    }
    Ok(())
}
