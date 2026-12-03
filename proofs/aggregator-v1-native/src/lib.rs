mod unsupported;
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::vm_status::StatusCode;
pub use ranvier_aggregator_v1_upstream::{
    aggregator,
    bounded_math::SignedU128,
    context::{AggregatorChangeSet, AggregatorChangeV1, NativeAggregatorContext},
    resolver::TAggregatorV1View,
    write_set::WriteOp,
};
use ranvier_pinned_state_row::{StateKey, StateValue, read_table_value};
pub use unsupported::UnsupportedDelayedFields;

/// Single-cell inclusion resolver for the scoped APT supply path. Verify on the first
/// actual read/materialization, using the key produced by the native. No implicit absence.
pub struct SupplyResolver<'a> {
    root: [u8; 32],
    witness: Option<&'a [u8]>,
}
impl<'a> SupplyResolver<'a> {
    pub fn new(root: [u8; 32], witness: Option<&'a [u8]>) -> Self {
        Self { root, witness }
    }
}
impl TAggregatorV1View for SupplyResolver<'_> {
    type Identifier = StateKey;
    fn get_aggregator_v1_state_value(&self, key: &StateKey) -> PartialVMResult<Option<StateValue>> {
        let error =
            |msg: &str| PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(msg.to_owned());
        let witness = self
            .witness
            .ok_or_else(|| error("missing V1 supply inclusion"))?;
        read_table_value(&self.root, key, witness)
            .map(Some)
            .map_err(|e| error(&e.to_string()))
    }
}
