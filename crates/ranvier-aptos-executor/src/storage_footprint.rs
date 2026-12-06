//! Inert metadata observer for VM change sets. This does not authorize refunds.
//! Callers must supply metadata from the authenticated transaction prestate.

use anyhow::{bail, ensure, Context, Result};
use aptos_types::{
    state_store::{state_key::StateKey, state_value::StateValueMetadata},
    write_set::{TransactionWrite, WriteOp, WriteOpKind},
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
/// delayed fields, aggregator writes and deltas are rejected. This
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
    ensure!(
        change_set.aggregator_v1_write_set().is_empty(),
        "aggregator v1 writes unsupported"
    );
    let mut seen = BTreeSet::new();
    let mut footprint = StorageFootprint::default();
    let mut record =
        |key: &StateKey, op: &WriteOp, old: Option<StateValueMetadata>| -> Result<()> {
            ensure!(
                seen.insert(key.clone()),
                "duplicate state key in change set"
            );
            match op.write_op_kind() {
                WriteOpKind::Creation => ensure!(old.is_none(), "creation over existing key"),
                WriteOpKind::Modification => ensure!(old.is_some(), "modification of missing key"),
                WriteOpKind::Deletion => {
                    let metadata = old.as_ref().context("deletion of missing key")?;
                    ensure!(
                        metadata == op.metadata(),
                        "deletion metadata differs from prestate"
                    );
                }
            }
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
    for (key, write) in module_writes.writes() {
        ensure!(
            *key == StateKey::module(write.module_address(), write.module_name()),
            "module key does not match module id"
        );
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

    fn metadata(slot: u64, bytes: u64) -> StateValueMetadata {
        use aptos_types::state_store::state_value::PersistedStateValueMetadata;
        PersistedStateValueMetadata::V1 {
            slot_deposit: slot,
            bytes_deposit: bytes,
            creation_time_usecs: 0,
        }
        .into_in_mem_form()
    }

    fn changes(
        writes: BTreeMap<StateKey, AbstractResourceWriteOp>,
        aggregators: BTreeMap<StateKey, WriteOp>,
    ) -> VMChangeSet {
        VMChangeSet::new(
            writes,
            vec![],
            BTreeMap::new(),
            aggregators,
            BTreeMap::new(),
        )
    }

    #[test]
    fn validates_prestate_and_legacy_existence() {
        let key = StateKey::raw(b"key");
        let modules = ModuleWriteSet::empty();
        let observe = |op: WriteOp, old: Option<StateValueMetadata>| {
            let set = changes(
                BTreeMap::from([(key.clone(), AbstractResourceWriteOp::Write(op))]),
                BTreeMap::new(),
            );
            storage_footprint(&set, &modules, |_| Ok(old.clone()), |_, _| unreachable!())
        };
        let legacy = StateValueMetadata::none();
        assert!(observe(WriteOp::legacy_creation(vec![].into()), None).is_ok());
        assert!(observe(
            WriteOp::legacy_creation(vec![].into()),
            Some(legacy.clone())
        )
        .is_err());
        assert!(observe(WriteOp::legacy_modification(vec![].into()), None).is_err());
        assert!(observe(
            WriteOp::legacy_modification(vec![].into()),
            Some(legacy.clone())
        )
        .is_ok());
        assert!(observe(WriteOp::legacy_deletion(), None).is_err());
        assert!(observe(WriteOp::legacy_deletion(), Some(metadata(1, 0))).is_err());
        assert!(observe(WriteOp::legacy_deletion(), Some(legacy)).is_ok());
        let added = observe(WriteOp::creation(vec![].into(), metadata(4, 2)), None).unwrap();
        assert_eq!((added.added, added.removed), (6, 0));
        let growth = observe(
            WriteOp::modification(vec![].into(), metadata(4, 5)),
            Some(metadata(4, 2)),
        )
        .unwrap();
        assert_eq!((growth.added, growth.removed), (3, 0));
        assert!(observe(WriteOp::deletion(metadata(3, 0)), Some(metadata(4, 0))).is_err());
    }

    #[test]
    fn handles_group_and_module_metadata_and_rejects_aggregators() {
        use aptos_vm_types::{
            abstract_write_op::GroupWrite, module_write_set::ModuleWrite,
            resolver::ResourceGroupSize,
        };
        use move_core_types::{account_address::AccountAddress, identifier::Identifier};
        let group_key = StateKey::raw(b"group");
        let agg_key = StateKey::raw(b"aggregator");
        let group = GroupWrite::new(
            WriteOp::deletion(metadata(3, 2)),
            BTreeMap::new(),
            ResourceGroupSize::zero_concrete(),
            5,
        );
        let set = changes(
            BTreeMap::from([(
                group_key.clone(),
                AbstractResourceWriteOp::WriteResourceGroup(group),
            )]),
            BTreeMap::new(),
        );
        let id = ModuleId::new(AccountAddress::ONE, Identifier::new("example").unwrap());
        let key = StateKey::module(id.address(), id.name());
        let modules = ModuleWriteSet::new(BTreeMap::from([(
            key.clone(),
            ModuleWrite::new(
                id.clone(),
                WriteOp::modification(vec![].into(), metadata(4, 4)),
            ),
        )]));
        let found = storage_footprint(
            &set,
            &modules,
            |key| {
                if key == &group_key {
                    Ok(Some(metadata(3, 2)))
                } else {
                    unreachable!()
                }
            },
            |k, module| {
                assert_eq!(k, &key);
                assert_eq!(module, &id);
                Ok(Some(metadata(4, 2)))
            },
        )
        .unwrap();
        assert_eq!((found.added, found.removed), (2, 5));
        assert_eq!(found.changes.len(), 2);
        let aggregator = changes(
            BTreeMap::new(),
            BTreeMap::from([(agg_key, WriteOp::creation(vec![].into(), metadata(2, 1)))]),
        );
        assert!(storage_footprint(
            &aggregator,
            &ModuleWriteSet::empty(),
            |_| unreachable!(),
            |_, _| unreachable!()
        )
        .is_err());
        let wrong = ModuleWriteSet::new(BTreeMap::from([(
            StateKey::raw(b"wrong"),
            ModuleWrite::new(id, WriteOp::legacy_creation(vec![].into())),
        )]));
        assert!(storage_footprint(
            &VMChangeSet::empty(),
            &wrong,
            |_| unreachable!(),
            |_, _| unreachable!()
        )
        .is_err());
    }

    #[test]
    fn squash_of_delete_then_recreate_cannot_match_delete_footprint() {
        let key = StateKey::raw(b"slot");
        let original = metadata(7, 2);
        let mut first = changes(
            BTreeMap::from([(
                key.clone(),
                AbstractResourceWriteOp::Write(WriteOp::deletion(original.clone())),
            )]),
            BTreeMap::new(),
        );
        let deleted = storage_footprint(
            &first,
            &ModuleWriteSet::empty(),
            |_| Ok(Some(original.clone())),
            |_, _| unreachable!(),
        )
        .unwrap();
        let next = changes(
            BTreeMap::from([(
                key,
                AbstractResourceWriteOp::Write(WriteOp::creation(vec![].into(), metadata(0, 0))),
            )]),
            BTreeMap::new(),
        );
        first.squash_additional_change_set(next).unwrap();
        let final_footprint = storage_footprint(
            &first,
            &ModuleWriteSet::empty(),
            |_| Ok(Some(original.clone())),
            |_, _| unreachable!(),
        )
        .unwrap();
        assert!(deleted.ensure_unchanged(&final_footprint).is_err());
    }

    #[test]
    fn checked_totals_reject_overflow() {
        let mut footprint = StorageFootprint {
            added: u128::MAX,
            ..StorageFootprint::default()
        };
        assert!(footprint
            .insert(
                StateKey::raw(b"overflow"),
                Deposits::default(),
                Deposits { slot: 1, bytes: 0 }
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
