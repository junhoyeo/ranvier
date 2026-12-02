#!/usr/bin/env python3
"""Pack existing public after-A fixtures plus a native exporter-produced code catalog."""
import sys
from pathlib import Path


def vector(data):
    n = len(data)
    prefix = bytearray()
    while n >= 128:
        prefix.append(0x80 | (n & 127))
        n >>= 7
    prefix.append(n)
    return bytes(prefix) + data


owner = sys.argv[1:2] == ["--owner"]
paths = sys.argv[2:] if owner else sys.argv[1:]
if len(paths) != 2:
    sys.exit("usage: python3 pack_fixture.py [--owner] MODULE_WITNESSES.bcs NEW_INPUT.bcs")
proofs = Path(__file__).resolve().parents[1]
signed = proofs / 'signed-account-precheck/fixtures'
gas = proofs / 'authenticated-signer-gas/fixture'
# The factory BCS tuple starts with the gas schedule witness, then four witness vectors.
factory = vector((gas / 'gas-schedule-v2-read.bcs').read_bytes()) + (proofs / 'signer-native-factory/fixture/non-gas-witnesses.bcs').read_bytes()
parts = [(signed / ('owner.signed.bcs' if owner else 'agent_pay.signed.bcs')).read_bytes(),
         ((signed / 'owner.witness.bcs') if owner else (proofs / 'authenticated-module-read/fixture/account-read.bcs')).read_bytes(),
         (signed / 'chain.witness.bcs').read_bytes(), (signed / 'clock.witness.bcs').read_bytes(),
         factory, (gas / 'approved-execution-hashes-read.bcs').read_bytes(),
         (signed / ('fee/owner-group.bcs' if owner else 'fee/agent-group.bcs')).read_bytes(), Path(paths[0]).read_bytes()]
with Path(paths[1]).open('xb') as out:
    out.write(b''.join(map(vector, parts)))
