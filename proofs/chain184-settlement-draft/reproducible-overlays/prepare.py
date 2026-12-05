#!/usr/bin/env python3
"""Reconstruct the #188 Aptos VM and Move VM types overlays.

Requires the verified #163 aptos-vm stage and its workspace inheritance
resolver. Outputs reproduce the #188 snapshot trees, not a full guest graph.
"""
import argparse
import hashlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
ROOT_MANIFEST = "1fc2c2658c9007e77bda301505353c455c2f43e707b1b3c2d2817197ce8b809e"
INPUTS = {
    "aptos-vm": "ae026ea1056ee0f61d5d7f792eff183915193825c4a043300d3108b623fa96f1",
    "move-vm-types": "78c6fb972f7ef96a8389c006f66fae993514f0a7995ab7e78048115291282250",
}
OUTPUTS = {
    "aptos-vm": "e290dc4bdd9f38219b19088ab873201ba9425016ff1f771378c4903eb7aaef88",
    "move-vm-types": "7b2613d3045dce23d1e73872b5fd490ee3937366d0e0de7121d7eb681fe9150c",
}
PATCHES = {
    "aptos-vm": "50b8f68e19f21527816f597091a37e6997df0f33480122aae0faae9648e12760",
    "move-vm-types": "c5f7c3e1cb06173b995cab6dbf8185974e26f9503e0a159cca8f38609043be75",
}
HERE = Path(__file__).resolve().parent


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.name != ".DS_Store":
            digest.update(str(path.relative_to(root)).encode())
            digest.update(file_digest(path).encode())
    return digest.hexdigest()


def require_digest(label, actual, expected):
    if actual != expected:
        raise SystemExit(f"{label}: {actual} != {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aptos_checkout", type=Path)
    parser.add_argument("baseline_vm", type=Path)
    parser.add_argument("resolver", type=Path, help="#163 resolve-workspace-inheritance.py")
    parser.add_argument("output", type=Path, help="new directory for the two overlays")
    args = parser.parse_args()
    checkout, baseline, resolver, output = (p.resolve() for p in
        (args.aptos_checkout, args.baseline_vm, args.resolver, args.output))
    if output.exists():
        raise SystemExit(f"output already exists: {output}")
    head = subprocess.check_output(["git", "-C", str(checkout), "rev-parse", "HEAD"], text=True).strip()
    if head != REV:
        raise SystemExit(f"unexpected Aptos HEAD: {head}")
    require_digest("baseline aptos-vm", tree_digest(baseline), INPUTS["aptos-vm"])
    for name, expected in PATCHES.items():
        require_digest(name + " patch", file_digest(HERE / (name + ".patch")), expected)

    with tempfile.TemporaryDirectory(prefix="chain184-metadata-") as tmp:
        tmp = Path(tmp)
        archive = tmp / "source.tar"
        subprocess.run(["git", "-C", str(checkout), "archive", "--format=tar",
                        f"--output={archive}", REV, "Cargo.toml", "LICENSE",
                        "third_party/move/move-vm/types"], check=True)
        with tarfile.open(archive) as source:
            source.extractall(tmp / "source", filter="data")
        source = tmp / "source"
        require_digest("Aptos workspace Cargo.toml", file_digest(source / "Cargo.toml"), ROOT_MANIFEST)
        types = source / "third_party/move/move-vm/types"
        subprocess.run([sys.executable, str(resolver), str(source), str(types)], check=True)
        require_digest("resolved move-vm-types", tree_digest(types), INPUTS["move-vm-types"])
        # Prepare outside the destination and publish only after all digest checks.
        assembled = tmp / "assembled"
        assembled.mkdir()
        shutil.copytree(baseline, assembled / "aptos-vm")
        shutil.copytree(types, assembled / "move-vm-types")
        for name in OUTPUTS:
            crate = assembled / name
            shutil.copyfile(source / "LICENSE", crate / "LICENSE")
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                            str(HERE / (name + ".patch"))], cwd=crate, check=True)
            require_digest(name + " output", tree_digest(crate), OUTPUTS[name])
        # copytree refuses to overwrite an output created concurrently.
        shutil.copytree(assembled, output)
    print(f"verified overlays: {output}")


if __name__ == "__main__":
    main()
