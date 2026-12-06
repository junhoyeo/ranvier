// SPDX-License-Identifier: AGPL-3.0-or-later
//! Draft fixed-width mirror of the pinned Move verifier configuration.

use move_bytecode_verifier::verifier::{VerificationScope, VerifierConfig};
use serde::{Deserialize, Serialize};

/// BCS variant order matches the pinned upstream verifier.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationScopeV1 {
    Everything,
    Nothing,
}

/// Field order mirrors the pinned verifier; changing it changes the spec hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierConfigV1 {
    pub scope: VerificationScopeV1,
    pub max_loop_depth: Option<u64>,
    pub max_function_parameters: Option<u64>,
    pub max_generic_instantiation_length: Option<u64>,
    pub max_basic_blocks: Option<u64>,
    pub max_value_stack_size: u64,
    pub max_type_nodes: Option<u64>,
    pub max_push_size: Option<u64>,
    pub max_struct_definitions: Option<u64>,
    pub max_struct_variants: Option<u64>,
    pub max_fields_in_struct: Option<u64>,
    pub max_function_definitions: Option<u64>,
    pub max_back_edges_per_function: Option<u64>,
    pub max_back_edges_per_module: Option<u64>,
    pub max_basic_blocks_in_script: Option<u64>,
    pub max_per_fun_meter_units: Option<u128>,
    pub max_per_mod_meter_units: Option<u128>,
    pub _use_signature_checker_v2: bool,
    pub sig_checker_v2_fix_script_ty_param_count: bool,
    pub enable_enum_types: bool,
    pub enable_resource_access_control: bool,
    pub enable_function_values: bool,
    pub max_function_return_values: Option<u64>,
    pub max_type_depth: Option<u64>,
    pub sig_checker_v2_fix_function_signatures: bool,
}

impl VerifierConfigV1 {
    /// Convert every field explicitly; unsupported verification scope and
    /// integer widths fail rather than silently changing verification.
    pub fn to_move(&self) -> anyhow::Result<VerifierConfig> {
        anyhow::ensure!(
            self.scope == VerificationScopeV1::Everything,
            "verifier scope must be Everything"
        );
        anyhow::ensure!(
            self.max_function_definitions.is_some(),
            "function definition limit missing"
        );
        Ok(VerifierConfig {
            scope: VerificationScope::Everything,
            max_loop_depth: self.max_loop_depth.map(usize::try_from).transpose()?,
            max_function_parameters: self
                .max_function_parameters
                .map(usize::try_from)
                .transpose()?,
            max_generic_instantiation_length: self
                .max_generic_instantiation_length
                .map(usize::try_from)
                .transpose()?,
            max_basic_blocks: self.max_basic_blocks.map(usize::try_from).transpose()?,
            max_value_stack_size: usize::try_from(self.max_value_stack_size)?,
            max_type_nodes: self.max_type_nodes.map(usize::try_from).transpose()?,
            max_push_size: self.max_push_size.map(usize::try_from).transpose()?,
            max_struct_definitions: self
                .max_struct_definitions
                .map(usize::try_from)
                .transpose()?,
            max_struct_variants: self.max_struct_variants.map(usize::try_from).transpose()?,
            max_fields_in_struct: self.max_fields_in_struct.map(usize::try_from).transpose()?,
            max_function_definitions: self
                .max_function_definitions
                .map(usize::try_from)
                .transpose()?,
            max_back_edges_per_function: self
                .max_back_edges_per_function
                .map(usize::try_from)
                .transpose()?,
            max_back_edges_per_module: self
                .max_back_edges_per_module
                .map(usize::try_from)
                .transpose()?,
            max_basic_blocks_in_script: self
                .max_basic_blocks_in_script
                .map(usize::try_from)
                .transpose()?,
            max_per_fun_meter_units: self.max_per_fun_meter_units,
            max_per_mod_meter_units: self.max_per_mod_meter_units,
            _use_signature_checker_v2: self._use_signature_checker_v2,
            sig_checker_v2_fix_script_ty_param_count: self.sig_checker_v2_fix_script_ty_param_count,
            enable_enum_types: self.enable_enum_types,
            enable_resource_access_control: self.enable_resource_access_control,
            enable_function_values: self.enable_function_values,
            max_function_return_values: self
                .max_function_return_values
                .map(usize::try_from)
                .transpose()?,
            max_type_depth: self.max_type_depth.map(usize::try_from).transpose()?,
            sig_checker_v2_fix_function_signatures: self.sig_checker_v2_fix_function_signatures,
        })
    }

    /// Capture an actual runtime configuration for diagnostics, not a trust pin.
    pub fn from_move(value: &VerifierConfig) -> anyhow::Result<Self> {
        Ok(Self {
            scope: match &value.scope {
                VerificationScope::Everything => VerificationScopeV1::Everything,
                VerificationScope::Nothing => VerificationScopeV1::Nothing,
            },
            max_loop_depth: value.max_loop_depth.map(u64::try_from).transpose()?,
            max_function_parameters: value
                .max_function_parameters
                .map(u64::try_from)
                .transpose()?,
            max_generic_instantiation_length: value
                .max_generic_instantiation_length
                .map(u64::try_from)
                .transpose()?,
            max_basic_blocks: value.max_basic_blocks.map(u64::try_from).transpose()?,
            max_value_stack_size: u64::try_from(value.max_value_stack_size)?,
            max_type_nodes: value.max_type_nodes.map(u64::try_from).transpose()?,
            max_push_size: value.max_push_size.map(u64::try_from).transpose()?,
            max_struct_definitions: value
                .max_struct_definitions
                .map(u64::try_from)
                .transpose()?,
            max_struct_variants: value.max_struct_variants.map(u64::try_from).transpose()?,
            max_fields_in_struct: value.max_fields_in_struct.map(u64::try_from).transpose()?,
            max_function_definitions: value
                .max_function_definitions
                .map(u64::try_from)
                .transpose()?,
            max_back_edges_per_function: value
                .max_back_edges_per_function
                .map(u64::try_from)
                .transpose()?,
            max_back_edges_per_module: value
                .max_back_edges_per_module
                .map(u64::try_from)
                .transpose()?,
            max_basic_blocks_in_script: value
                .max_basic_blocks_in_script
                .map(u64::try_from)
                .transpose()?,
            max_per_fun_meter_units: value.max_per_fun_meter_units,
            max_per_mod_meter_units: value.max_per_mod_meter_units,
            _use_signature_checker_v2: value._use_signature_checker_v2,
            sig_checker_v2_fix_script_ty_param_count: value
                .sig_checker_v2_fix_script_ty_param_count,
            enable_enum_types: value.enable_enum_types,
            enable_resource_access_control: value.enable_resource_access_control,
            enable_function_values: value.enable_function_values,
            max_function_return_values: value
                .max_function_return_values
                .map(u64::try_from)
                .transpose()?,
            max_type_depth: value.max_type_depth.map(u64::try_from).transpose()?,
            sig_checker_v2_fix_function_signatures: value.sig_checker_v2_fix_function_signatures,
        })
    }
}
