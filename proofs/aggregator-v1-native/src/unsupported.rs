//! V2 is not registered by this package. Any attempt to use its resolver is fatal.
use move_binary_format::errors::PartialVMResult;
use move_core_types::{language_storage::StructTag, value::MoveTypeLayout};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use ranvier_aggregator_v1_upstream::{
    bounded_math::SignedU128,
    error::{PanicError, PanicOr, code_invariant_error},
    resolver::TDelayedFieldView,
    types::{DelayedFieldValue, DelayedFieldsSpeculativeError},
};
use ranvier_pinned_state_row::{StateKey, StateValueMetadata};
use std::collections::{BTreeMap, HashSet};
use triomphe::Arc as TriompheArc;

pub struct UnsupportedDelayedFields;
impl TDelayedFieldView for UnsupportedDelayedFields {
    type Identifier = DelayedFieldID;
    type ResourceGroupTag = StructTag;
    type ResourceKey = StateKey;

    fn get_delayed_field_value(
        &self,
        _id: &Self::Identifier,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
        Err(code_invariant_error("unsupported delayed-field access").into())
    }

    fn delayed_field_try_add_delta_outcome(
        &self,
        _id: &Self::Identifier,
        _base_delta: &SignedU128,
        _delta: &SignedU128,
        _max_value: u128,
    ) -> Result<bool, PanicOr<DelayedFieldsSpeculativeError>> {
        Err(code_invariant_error("unsupported delayed-field access").into())
    }

    fn generate_delayed_field_id(&self, _width: u32) -> Self::Identifier {
        panic!("unsupported delayed-field ID generation")
    }

    fn validate_delayed_field_id(&self, _id: &Self::Identifier) -> Result<(), PanicError> {
        Err(code_invariant_error("unsupported delayed-field access").into())
    }

    fn get_reads_needing_exchange(
        &self,
        _delayed_write_set_ids: &HashSet<Self::Identifier>,
        _skip: &HashSet<Self::ResourceKey>,
    ) -> Result<
        BTreeMap<Self::ResourceKey, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>,
        PanicError,
    > {
        Err(code_invariant_error("unsupported delayed-field access").into())
    }

    fn get_group_reads_needing_exchange(
        &self,
        _delayed_write_set_ids: &HashSet<Self::Identifier>,
        _skip: &HashSet<Self::ResourceKey>,
    ) -> PartialVMResult<BTreeMap<Self::ResourceKey, (StateValueMetadata, u64)>> {
        Err(code_invariant_error("unsupported delayed-field access").into())
    }
}
