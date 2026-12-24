#!/usr/bin/env python3
"""Verify that a 356-byte SP1 proof carries the assigned nonce and statement."""
from __future__ import annotations

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python"))

from ranvier.subnet import groth16, proofs
from ranvier.subnet.ledger import nonce_value


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path, help="raw 356-byte proof")
    parser.add_argument("statement", type=Path, help="expected public values (expected.bin)")
    parser.add_argument("nonce", nargs=4, type=int, help="four assigned nonce words")
    args = parser.parse_args()

    proof = args.proof.read_bytes()
    values = args.statement.read_bytes()
    assigned = nonce_value(args.nonce)
    actual = groth16.nonce(proof)
    assert len(proof) == 356, f"wrong proof size: {len(proof)}"
    assert actual == assigned, f"proof nonce {actual} != assigned nonce {assigned}"
    assert groth16.verify(proofs.PROGRAM, values, proof), "Groth16 verification failed"
    assert proofs.sp1(values, assigned, proof), "proof does not match the assignment"
    print(json.dumps({
        "proofBytes": len(proof),
        "proofSha256": sha256(proof).hexdigest(),
        "statementSha256": sha256(values).hexdigest(),
        "assignedNonce": str(assigned),
        "proofNonce": str(actual),
        "verified": True,
    }, indent=2))


if __name__ == "__main__":
    main()
