#!/usr/bin/env python3
"""Materialize type_info.rs and the original transaction-context data it reads."""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"


def source(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:{path}"]).decode()


def emit(name, text):
    out = HERE / "src/upstream" / name
    if out.exists():
        if out.read_bytes() != text.encode():
            sys.exit(f"refusing to replace changed file: {out}")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(text.encode())


if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
subprocess.run([sys.executable, HERE.parent / "signer-native-factory/prepare.py", sys.argv[1]], check=True)
base = "aptos-move/framework/src/natives"
emit("type_info.rs", source(f"{base}/type_info.rs"))
emit("user_transaction_context.rs", source("types/src/transaction/user_transaction_context.rs"))
txn = source(f"{base}/transaction_context.rs")
# Copy the extension struct, SessionListener and constructor/accessor as whole items.
start = txn.index("#[derive(Tid)]")
end = txn.index("/**********", start)
emit("transaction_context.rs", txn[:txn.index("use aptos_gas")] + txn[start:end])
factory = source(f"{base}/mod.rs")
start = factory.index("pub mod status {")
emit("status.rs", factory[:factory.index("pub mod account;")] + factory[start:factory.index("\n}", start) + 2] + "\n")
