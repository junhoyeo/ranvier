//! Read changes in the persisted native storage deposits, separately from gas units and coin supply.
//! The raw amounts are rao only in a verified TaoCoin profile.
//! A caller deriving a proof statement must obtain `before` and `output` from the
//! authenticated canonical transition. This observer does not authorize a refund.
use crate::StateSnapshot;
use aptos_types::{state_store::state_value::StateValue, transaction::TransactionOutput};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct PrincipalChange {
    pub added_rao: u128,
    pub removed_rao: u128,
}
impl PrincipalChange {
    fn observe(&mut self, old: u64, new: u64) {
        if new >= old {
            self.added_rao += u128::from(new - old);
        } else {
            self.removed_rao += u128::from(old - new);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct StoragePrincipal {
    pub slot: PrincipalChange,
    pub bytes: PrincipalChange,
}

/// Differences are per key and per metadata field. This avoids cancelling a
/// deletion against a creation at a different key. It measures boundary
/// changes, not intra-transaction movements or the VM's fee statement.
pub fn storage_principal(before: &StateSnapshot, output: &TransactionOutput) -> StoragePrincipal {
    let deposits = |v: Option<&StateValue>| {
        v.map_or((0, 0), |v| {
            (v.metadata().slot_deposit(), v.metadata().bytes_deposit())
        })
    };
    let mut result = StoragePrincipal::default();
    for (k, op) in output.write_set().write_op_iter() {
        let (old_slot, old_bytes) = deposits(before.get(k));
        let (new_slot, new_bytes) = deposits(op.as_state_value_opt());
        result.slot.observe(old_slot, new_slot);
        result.bytes.observe(old_bytes, new_bytes);
    }
    result
}

/// Sum the deposits in a complete snapshot. This is not valid for sparse witnesses,
/// so guests never build it.
#[cfg(not(target_os = "zkvm"))]
pub fn live_storage_principal(state: &StateSnapshot) -> u128 {
    state
        .values()
        .map(|value| {
            u128::from(value.metadata().slot_deposit())
                + u128::from(value.metadata().bytes_deposit())
        })
        .sum()
}
