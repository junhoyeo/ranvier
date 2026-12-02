#!/usr/bin/env python3
"""Prepare a one-window fixture from a local, signed matched32 Aptos workload."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from native_http_acceptance import run


def require(condition, message):
    if not condition:
        raise ValueError(message)


def invoke(*args):
    return json.loads(run(*args).stdout)


def digest(data):
    return hashlib.sha3_256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def prepare(args, tmp):
    destination = args.output.absolute()
    require(not any(p.is_symlink() for p in destination.parents), "symlink in output directory path")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    require(args.chain_id != 1, "Mainnet inputs are not supported")
    node = args.node.resolve(strict=True)
    ledger = args.ledger.resolve(strict=True)
    parent, batch = tmp / "parent.bcs", tmp / "pay.bcs"
    for src, dst in ((args.input_dir / "parent.bcs", parent),
                     (args.input_dir / (args.workload + ".bcs"), batch)):
        require(not src.is_symlink() and src.is_file(), f"expected regular fixture file: {src}")
        dst.write_bytes(src.read_bytes())

    anchor = {"domain": "ranvier-local-matched32", "epoch": 0, "chain_id": args.chain_id,
              "genesis_version": args.parent_version, "genesis_root": args.parent_root}
    genesis = {"epoch": 0, "sequence": 0, "version": args.parent_version, "state_root": args.parent_root}
    write_json(tmp / "anchor.json", anchor)
    write_json(tmp / "genesis-head.json", genesis)

    execution = invoke(node, "execute", "--backend", "aptos", "--mode", "sequential_only",
                       "--workers", "1", "--state", parent, "--input", batch)
    require((execution["backend"], execution["mode"], execution["workers"]) == ("Aptos", "sequential_only", 1),
            "expected native sequential execution")
    require((execution["parent_version"], execution["parent_state_root"], execution["chain_id"]) ==
            (args.parent_version, args.parent_root, args.chain_id), "execution does not match trusted anchor")
    require(execution["transaction_count"] == 32 and execution["statuses"] == ["success"] * 32,
            "matched32 requires 32 successful ordered transactions")
    output = bytes.fromhex(execution["outputs_bcs"])
    require(digest(batch.read_bytes()) == execution["batch_digest"], "signed batch digest mismatch")
    require(digest(output) == execution["outputs_digest"], "standalone output digest mismatch")
    head = {**genesis, "sequence": 1, "version": args.parent_version + 32, "state_root": execution["final_state_root"]}

    # Each local admin command opens its own SQLite WAL connection with synchronous=FULL.
    db, anchor_path = tmp / "ledger.db", tmp / "anchor.json"
    require(invoke(ledger, "init", db, anchor_path, parent) == genesis, "ledger genesis mismatch")
    receipt = invoke(ledger, "submit", db, anchor_path, tmp / "genesis-head.json", "pay", batch,
                     "sequential_only", "1")["receipt"]
    require(receipt["parent"] == genesis and receipt["key"] == "pay" and receipt["head"] == head,
            "ledger receipt head, key or parent mismatch")
    require(receipt["batch_digest"] == execution["batch_digest"] and receipt["outputs_digest"] == digest(output)
            and bytes(receipt["outputs_bcs"]) == output, "ledger execution differs from standalone VM")
    require(invoke(ledger, "snapshot", db, anchor_path, tmp / "final.bcs") == head, "exported head mismatch")
    (tmp / "pay.out.bcs").write_bytes(output)
    write_json(tmp / "pay-head.json", head)

    # Reserve a fresh directory, never merge into an existing fixture or follow a destination file link.
    destination.mkdir(mode=0o700)
    for name in ("anchor.json", "genesis-head.json", "parent.bcs", "pay.bcs", "pay.out.bcs", "pay-head.json", "final.bcs"):
        with (destination / name).open("xb") as target:
            target.write((tmp / name).read_bytes())
    return {"fixture": str(destination), "workload": args.workload, "transactions": 32,
            "batch_digest": receipt["batch_digest"], "outputs_digest": receipt["outputs_digest"], "head": head}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, required=True, help="release ranvier-node with Aptos backend")
    parser.add_argument("--ledger", type=Path, required=True, help="release ranvier-native-ledger admin")
    parser.add_argument("--input-dir", type=Path, required=True, help="directory containing the prior matched32 export")
    parser.add_argument("--workload", choices=("distinct", "shared"), required=True)
    parser.add_argument("--chain-id", type=int, required=True, help="trusted local chain ID")
    parser.add_argument("--parent-version", type=int, required=True)
    parser.add_argument("--parent-root", required=True, help="trusted lowercase hex state root")
    parser.add_argument("--output", type=Path, required=True, help="new fixture directory under an existing directory")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="ranvier-matched32-") as tmp:
        print(json.dumps(prepare(args, Path(tmp)), indent=2))


if __name__ == "__main__":
    main()
