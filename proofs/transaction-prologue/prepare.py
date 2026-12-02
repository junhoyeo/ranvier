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
for component in ('object-native', 'legacy-production-meter', 'table-native'):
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
