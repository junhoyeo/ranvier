#!/usr/bin/env python3
"""Generate only the two malformed local-control records; never overwrite."""
import hashlib, os, sys
from pathlib import Path
if len(sys.argv)!=3: raise SystemExit("usage: make_negative_inputs.py CORPUS_DIR NEW_OUTPUT_DIR")
source=Path(sys.argv[1]); target=Path(sys.argv[2]); target.mkdir(exist_ok=True)
for name, source_name, index, expected in [
    ("bad-parent.bcs","parent.bcs",0,"409be3a8c762e20e8fe5f531f90995c90994726f794a09cb625bf3d564d54fbb"),
    ("bad-signed.bcs","transactions.bcs",-1,"98275cc897b2351b69807fd53fbce88a9d6616d0534c7790e95718ab019f1835"),
]:
    data=bytearray((source/source_name).read_bytes()); data[index]^=1
    if hashlib.sha256(data).hexdigest()!=expected: raise SystemExit(f"unexpected {name} hash")
    fd=os.open(target/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    try:
        with os.fdopen(fd,"wb") as out: out.write(data)
    except BaseException:
        raise
