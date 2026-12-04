"""Execute the family-isolation and native snapshot controls on a local SP1 interpreter."""

import argparse
import hashlib
from pathlib import Path
import subprocess


WITHDRAW_PARENT_SHA3 = (
    "5bd0ca74603fc0a90875cad32febe4b873e66b63a9f63e45d861f44a77a3dabe"
)
WITHDRAW_PARENT_ROOT = bytes.fromhex(
    "4f55acbfa2b1dd186832341099cc6fd947d4b884847402dba3b935deac66aac9"
)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    for arg in ("runner", "elf", "parent", "new_results_dir"):
        ap.add_argument(arg, type=Path)
    args = ap.parse_args()
    if hashlib.sha3_256(args.parent.read_bytes()).hexdigest() != WITHDRAW_PARENT_SHA3:
        ap.error("expected the independently recorded pre-withdrawal snapshot")
    out = args.new_results_dir
    out.mkdir()
    good, bad = out / "root", out / "wrong_root"
    good.write_bytes(WITHDRAW_PARENT_ROOT)
    bad.write_bytes(bytes([WITHDRAW_PARENT_ROOT[0] ^ 1]) + WITHDRAW_PARENT_ROOT[1:])
    for mode in range(4):
        (out / f"mode{mode}").write_bytes(bytes([mode]))
    leaf_seed = hashlib.sha3_256(b"APTOS::SparseMerkleLeafNode").digest()
    leaf = hashlib.sha3_256(leaf_seed + bytes([1]) * 32 + bytes([9]) * 32).digest()
    cases = [
        ("one-key", 0, [], leaf, None),
        ("wrong-layer", 1, [], None, b"base_layer.is_family"),
        ("wrong-tree", 2, [], None, b"base_smt.is_family"),
        ("actual-parent", 3, [args.parent, good], WITHDRAW_PARENT_ROOT, None),
        (
            "wrong-root",
            3,
            [args.parent, bad],
            None,
            b"unexpected native parent state root",
        ),
    ]
    for name, mode, extra, expected, failure in cases:
        output = out / (name + ".public")
        result = subprocess.run(
            [args.runner, args.elf, output, out / f"mode{mode}", *extra],
            capture_output=True,
            timeout=180,
            check=False,
        )
        (out / (name + ".log")).write_bytes(result.stderr)
        if expected is not None:
            result.check_returncode()
            if output.read_bytes() != expected:
                raise ValueError(f"{name}: wrong public root")
        elif (
            result.returncode != 1
            or output.exists()
            or failure not in result.stderr
            or b"public_bytes=0" not in result.stderr
        ):
            raise ValueError(f"{name}: not the expected rejection")
        print(name, result.returncode)


if __name__ == "__main__":
    main()
