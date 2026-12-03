#!/usr/bin/env python3
"""Extract framework natives and the pinned production VM config, without the node state view."""
import subprocess
import sys
from pathlib import Path
here = Path(__file__).resolve().parent
if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
repo = sys.argv[1]
pin = 'e33e3c1b9e8c4780b488df66fed58ee990de8b16'
for component in ('object-native', 'legacy-production-meter', 'table-native', 'type-info-native', 'aggregator-v1-native'):
    subprocess.run([sys.executable, str(here.parent / component / 'prepare.py'), repo], check=True)

def source(path):
    return subprocess.check_output(['git', '-C', repo, 'show', pin+':'+path]).decode()

def emit(name, data):
    out=here/'src/upstream'/name
    if out.exists() and out.read_text() != data:
        sys.exit(f'refusing changed generated source: {out}')
    out.parent.mkdir(parents=True,exist_ok=True)
    if not out.exists(): out.write_text(data)

emit('permissioned_signer.rs', source('aptos-move/framework/src/natives/permissioned_signer.rs'))
config=source('aptos-move/aptos-vm-environment/src/prod_configs.rs')
# The trailing RandomnessConfig performs node state-view reads; it isn't used by VM configuration.
config=config[:config.index('/// A collection of on-chain randomness API configs')]
config=config[:config.index('use aptos_types::{')]+"use aptos_types::on_chain_config::{FeatureFlag, Features, TimedFeatureFlag, TimedFeatureOverride, TimedFeatures};\n"+config[config.index('use move_binary_format'):]
emit('prod_configs.rs',config)

emit('as_move_value.rs',source('types/src/move_utils/as_move_value.rs'))

# Keep the original event-handle scan and byte-reader functions (including the pin's allocation cap).
args = source('aptos-move/aptos-vm/src/verifier/transaction_arg_validation.rs')
events = source('aptos-move/aptos-vm/src/verifier/event_validation.rs')
helpers = args[args.index('fn get_len('):args.index('fn load_constructor_function(')]
for name in ('get_len', 'serialize_uleb128', 'read_n_bytes'):
    helpers = helpers.replace('fn '+name+'(', 'pub(super) fn '+name+'(')
emit('entry_checks.rs', events[:events.index('use aptos_types')] + """
use move_binary_format::{binary_views::BinaryIndexedView, errors::{Location, PartialVMError, VMResult},
    file_format::{CompiledScript, FunctionHandle}, file_format_common::read_uleb128_as_u64};
use move_core_types::{account_address::AccountAddress, vm_status::{StatusCode, VMStatus}};
use std::io::{Cursor, Read};
""" + events[events.index('const EVENT_MODULE_NAME'):events.index('fn metadata_validation_err')]
    + events[events.index('pub(crate) fn verify_no_event_emission_in_compiled_script'):]
    + helpers)

# Native oracle only: use the full private argument validator with the real SessionExt.
# Relocate its three crate-local imports; do not change any function body.
imports = args[args.index('use crate::{'):args.index('use move_binary_format')]
emit('reference_args.rs', args[:args.index('#[cfg(test)]')].replace(imports, """
use super::SerializedSigners;
use aptos_vm::move_vm_ext::{AptosMoveResolver, SessionExt};
use move_core_types::vm_status::VMStatus;
"""))
vm = source('aptos-move/aptos-vm/src/aptos_vm.rs')
emit('reference_signers.rs', vm[vm.index('pub(crate) struct SerializedSigners'):vm.index('pub(crate) fn serialized_signer')])

# Keep the native FeeStatement layout and methods; Move reflection traits are not needed here.
fee = source('types/src/fee_statement.rs')
emit('fee_statement.rs', fee[:fee.index('use crate::')] + fee[fee.index('use serde::'):fee.index('impl MoveEventV2Type')])
