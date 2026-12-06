# SPDX-License-Identifier: AGPL-3.0-or-later
"""Verify a live capture and explicitly specified storage assertions offline.

Inputs: capture directory; JSON assertions array; paths to the three prebuilt
qualification binaries. Each assertion has kind ("present" or "alias_absent"),
block_hash, proof, and key + value (kind "present" or "storage"), or vault (kind "alias_absent").
A storage value may be null for proven absence. Expected
values and the selection of blocks are the caller's responsibility.
"""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path


def verify(args):
    with tempfile.TemporaryDirectory(prefix="ranvier-proof-verify-") as tmp:
        verify_snapshot(args, Path(tmp))


def verify_snapshot(args, tmp):
    capture = args.capture
    manifest = json.loads((capture / "sha256.json").read_text())
    if "export.bin" not in manifest or "capture.json" not in manifest:
        raise ValueError("incomplete capture manifest")
    snapshots = {}
    for name, digest in manifest.items():
        if Path(name).name != name:
            raise ValueError("invalid capture filename")
        data = (capture / name).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError("capture digest mismatch: " + name)
        snapshots[name] = data
    export = tmp / "export.bin"
    export.write_bytes(snapshots["export.bin"])
    info = json.loads(snapshots["capture.json"])
    assertions = json.loads(args.assertions.read_text())
    if not isinstance(assertions, list) or not assertions:
        raise ValueError("assertions must be a nonempty array")
    results = []
    for assertion in assertions:
        block = assertion["block_hash"]
        proof_path = Path(assertion["proof"])
        if proof_path.resolve().parent == capture.resolve() and proof_path.name in snapshots:
            proof_bytes = snapshots[proof_path.name]
        else:
            proof_bytes = proof_path.read_bytes()
        proof = json.loads(proof_bytes)
        proof_snapshot = tmp / "proof.json"
        proof_snapshot.write_bytes(proof_bytes)
        if proof.get("result", {}).get("at") != block:
            raise ValueError("proof at mismatch")
        finality = json.loads(subprocess.check_output([
            str(args.finality), "--export", str(export),
            "--finalized-hash", info["finalized_head"], "--ancestor-hash", block,
        ], text=True))
        ancestor = finality["ancestor"]
        if ancestor["block_hash"] != block:
            raise ValueError("verified ancestor mismatch")
        root = ancestor["state_root"]
        if assertion["kind"] in ("present", "storage"):
            verified = json.loads(subprocess.check_output([
                str(args.membership), root, block, assertion["key"], str(proof_snapshot),
            ], text=True))
            if assertion["kind"] == "present" and verified["value"] is None:
                raise ValueError("expected present value")
            if verified["value"] != assertion["value"]:
                raise ValueError("authenticated value mismatch")
        elif assertion["kind"] == "alias_absent":
            subprocess.check_output([
                str(args.alias_absence), root, assertion["vault"], str(proof_snapshot),
            ], text=True)
            verified = {"vault": assertion["vault"], "absent": True}
        else:
            raise ValueError("unsupported assertion kind")
        results.append({"kind": assertion["kind"], "block_hash": block,
                        "state_root": root, "proof_sha256": hashlib.sha256(proof_bytes).hexdigest(),
                        "result": verified})
    print(json.dumps({"finalized_head": info["finalized_head"], "assertions": results}, indent=2))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("capture", type=Path)
    p.add_argument("assertions", type=Path)
    p.add_argument("--finality", type=Path, required=True)
    p.add_argument("--membership", type=Path, required=True)
    p.add_argument("--alias-absence", type=Path, required=True)
    verify(p.parse_args())


if __name__ == "__main__":
    main()
