#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Advance capture context from exact native child bytes, retaining the L1 anchor."""
import argparse
import hashlib
import json
from pathlib import Path
from public_values import decode_transition


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('previous_context',type=Path)
    p.add_argument('child_public_values',type=Path)
    p.add_argument('output',type=Path)
    a=p.parse_args()
    c=json.loads(a.previous_context.read_text())
    raw=a.child_public_values.read_bytes()
    v=decode_transition(raw)
    if v['height']!=c['height'] or bytes(c['pre_root']).hex()!=v['preRoot'][2:]:
        raise ValueError('context does not belong to the child')
    c.update(height=v['height']+1,predecessor=list(hashlib.sha256(raw).digest()),
             pre_root=list(bytes.fromhex(v['postRoot'][2:])),pre_version=v['postVersion'],
             forced_from=list(v['forcedTo'].to_bytes(32,'big')),
             forced_start_accumulator=list(bytes.fromhex(v['forcedAccTo'][2:])))
    names=['deposits_count','deposits_digest','deposits_cumulative','supply','issued_withdrawals',
           'issued_deposit_refunds','fee_account_transferred','escrow_deposited','escrow_refunded']
    c['old_boundary']={k:(list(bytes.fromhex(value[2:])) if isinstance(value,str) else value)
                       for k,value in zip(names,v['newBoundary'].values())}
    with a.output.open('x') as f:
        json.dump(c,f,indent=2)
        f.write('\n')


if __name__=='__main__':main()
