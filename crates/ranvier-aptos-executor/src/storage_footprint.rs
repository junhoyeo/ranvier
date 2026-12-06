//! Inert metadata observer for VM change sets. This does not authorize refunds.
//! Callers must supply metadata from the authenticated transaction prestate.

use anyhow::{bail, ensure, Context, Result};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValueMetadata},
    write_set::WriteOp,
};
use aptos_vm_types::{
    abstract_write_op::AbstractResourceWriteOp, change_set::VMChangeSet,
    module_write_set::ModuleWriteSet,
};
use move_core_types::language_storage::ModuleId;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Deposits {
    pub slot: u64,
    pub bytes: u64,
}

impl Deposits {
    fn from_metadata(metadata: Option<&StateValueMetadata>) -> Self {
        metadata.map_or(Self::default(), |m| Self {
            slot: m.slot_deposit(),
            bytes: m.bytes_deposit(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositChange {
    pub before: Deposits,
    pub after: Deposits,
}

/// Only keys whose refundable principal changes are included.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StorageFootprint {
    pub changes: BTreeMap<StateKey, DepositChange>,
    pub added: u128,
    pub removed: u128,
}

impl StorageFootprint {
    fn insert(&mut self, key: StateKey, before: Deposits, after: Deposits) -> Result<()> {
        if before == after {
            return Ok(());
        }
        for (old, new) in [(before.slot, after.slot), (before.bytes, after.bytes)] {
            if new >= old {
                self.added = self
                    .added
                    .checked_add(u128::from(new - old))
                    .context("principal addition overflow")?;
            } else {
                self.removed = self
                    .removed
                    .checked_add(u128::from(old - new))
                    .context("principal removal overflow")?;
            }
        }
        ensure!(
            self.changes
                .insert(key, DepositChange { before, after })
                .is_none(),
            "duplicate changed key"
        );
        Ok(())
    }

    /// Checks each affected key, not merely aggregate additions and removals.
    pub fn ensure_unchanged(&self, final_footprint: &Self) -> Result<()> {
        ensure!(
            self == final_footprint,
            "storage principal changed after squash"
        );
        Ok(())
    }
}

/// Extract refundable-principal differences from a VM change set and module writes.
///
/// `resource_metadata` and `module_metadata` must read the same pre-transaction
/// state. Resource group metadata is read once at the group key. Unmaterialized
/// delayed fields and aggregator deltas are rejected, not treated as zero. This
/// helper is not wired into execution and does not validate readers or authority.
pub fn storage_footprint(
    change_set: &VMChangeSet,
    module_writes: &ModuleWriteSet,
    mut resource_metadata: impl FnMut(&StateKey) -> Result<Option<StateValueMetadata>>,
    mut module_metadata: impl FnMut(&StateKey, &ModuleId) -> Result<Option<StateValueMetadata>>,
) -> Result<StorageFootprint> {
    ensure!(
        change_set.delayed_field_change_set().is_empty(),
        "delayed fields unsupported"
    );
    ensure!(
        change_set.aggregator_v1_delta_set().is_empty(),
        "unmaterialized aggregator delta unsupported"
    );
    let mut seen = BTreeSet::new();
    let mut footprint = StorageFootprint::default();
    let mut record =
        |key: &StateKey, op: &WriteOp, old: Option<StateValueMetadata>| -> Result<()> {
            ensure!(
                seen.insert(key.clone()),
                "duplicate state key in change set"
            );
            let before = Deposits::from_metadata(old.as_ref());
            let after = if op.is_delete() {
                Deposits::default()
            } else {
                Deposits::from_metadata(Some(op.metadata()))
            };
            footprint.insert(key.clone(), before, after)
        };
    for (key, write) in change_set.resource_write_set() {
        let op = match write {
            AbstractResourceWriteOp::Write(op) => op,
            AbstractResourceWriteOp::WriteResourceGroup(group) => {
                ensure!(
                    group
                        .inner_ops()
                        .values()
                        .all(|(_, layout)| layout.is_none()),
                    "resource group delayed fields unsupported"
                );
                group.metadata_op()
            }
            _ => bail!("unmaterialized resource or delayed-field write unsupported"),
        };
        record(key, op, resource_metadata(key)?)?;
    }
    for (key, op) in change_set.aggregator_v1_write_set() {
        record(key, op, resource_metadata(key)?)?;
    }
    for (key, write) in module_writes.writes() {
        record(
            key,
            write.write_op(),
            module_metadata(key, write.module_id())?,
        )?;
    }
    Ok(footprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_fields_and_checks_keys_not_only_totals() {
        let first = StateKey::raw(b"first");
        let second = StateKey::raw(b"second");
        let old = Deposits { slot: 10, bytes: 4 };
        let new = Deposits { slot: 0, bytes: 8 };
        let mut a = StorageFootprint::default();
        a.insert(first.clone(), old, new).unwrap();
        assert_eq!((a.added, a.removed), (4, 10));
        a.ensure_unchanged(&a).unwrap();
        let mut b = StorageFootprint::default();
        b.insert(second, old, new).unwrap();
        assert!(a.ensure_unchanged(&b).is_err());
        let mut c = StorageFootprint::default();
        c.insert(
            first,
            Deposits { slot: 14, bytes: 0 },
            Deposits { slot: 4, bytes: 4 },
        )
        .unwrap();
        assert_eq!((a.added, a.removed), (c.added, c.removed));
        assert!(a.ensure_unchanged(&c).is_err());
    }

    #[test]
    fn extracts_concrete_deletion_and_rejects_delayed_group() {
        use aptos_types::state_store::state_value::PersistedStateValueMetadata;
        use aptos_vm_types::abstract_write_op::ResourceGroupInPlaceDelayedFieldChangeOp;

        let key = StateKey::raw(b"deleted");
        let metadata = PersistedStateValueMetadata::V1 {
            slot_deposit: 10,
            bytes_deposit: 3,
            creation_time_usecs: 0,
        }
        .into_in_mem_form();
        let writes = BTreeMap::from([(
            key.clone(),
            AbstractResourceWriteOp::Write(WriteOp::deletion(metadata.clone())),
        )]);
        let change_set = VMChangeSet::new(
            writes,
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let footprint = storage_footprint(
            &change_set,
            &ModuleWriteSet::empty(),
            |_| Ok(Some(metadata.clone())),
            |_, _| unreachable!(),
        )
        .unwrap();
        assert_eq!((footprint.added, footprint.removed), (0, 13));
        assert_eq!(footprint.changes[&key].after, Deposits::default());

        let delayed = AbstractResourceWriteOp::ResourceGroupInPlaceDelayedFieldChange(
            ResourceGroupInPlaceDelayedFieldChangeOp {
                materialized_size: 1,
                metadata,
            },
        );
        let change_set = VMChangeSet::new(
            BTreeMap::from([(key, delayed)]),
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        assert!(storage_footprint(
            &change_set,
            &ModuleWriteSet::empty(),
            |_| unreachable!(),
            |_, _| unreachable!()
        )
        .is_err());
    }

    #[test]
    fn unchanged_metadata_is_not_a_principal_change() {
        let mut footprint = StorageFootprint::default();
        let deposits = Deposits { slot: 4, bytes: 2 };
        footprint
            .insert(StateKey::raw(b"unchanged"), deposits, deposits)
            .unwrap();
        assert_eq!(footprint, StorageFootprint::default());
    }
}
