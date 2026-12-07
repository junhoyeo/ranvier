#!/usr/bin/env python3
"""Prepare an inert Aptos VM draft from authenticated pinned Git objects."""
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
TREE = "63dc7e1c797ee4adb8c7ca0dd395622ee5f87c4a"
ROOT_SHA256 = "1fc2c2658c9007e77bda301505353c455c2f43e707b1b3c2d2817197ce8b809e"
OUTPUT_SHA256 = "b50f09efcef367b2b61c9d60ab8448db30ea45a8805bea6c3c1d8597240bdcec"
HERE = Path(__file__).resolve().parent


def tree_digest(root):
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(root)).encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: prepare.py <pinned aptos checkout> <new output directory>")
    checkout, out = map(lambda s: Path(s).resolve(), sys.argv[1:])
    if out.exists():
        raise SystemExit("output directory already exists")
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_ATTR_NOSYSTEM="1")
    git = ["git", "-c", "core.attributesfile=/dev/null", "-C", str(checkout)]
    def run(args):
        return subprocess.run(args, env=env, check=True, capture_output=True).stdout
    head = run(git + ["rev-parse", "HEAD"]).decode().strip()
    tree = run(git + ["rev-parse", f"{REV}^{{tree}}"]).decode().strip()
    if head != REV or tree != TREE:
        raise SystemExit("unexpected pinned commit or tree")
    entries = run(git + ["ls-tree", "-rz", REV, "Cargo.toml", "aptos-move/aptos-vm"])
    expected = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        header, name = entry.split(b"\t", 1)
        mode, kind, oid = header.split()
        if mode != b"100644" or kind != b"blob":
            raise SystemExit("unexpected source tree entry")
        expected[name.decode()] = oid.decode()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        tar = root / "source.tar"
        run(git + ["archive", "--format=tar", f"--output={tar}", REV, "Cargo.toml", "aptos-move/aptos-vm"])
        with tarfile.open(tar) as archive:
            archive.extractall(root, filter="data")
        src = root / "aptos-move/aptos-vm"
        paths = [root / "Cargo.toml", *(p for p in src.rglob("*") if p.is_file())]
        actual = {}
        for path in paths:
            data = path.read_bytes()
            actual[str(path.relative_to(root))] = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if actual != expected:
            raise SystemExit("archive differs from pinned Git tree")
        if hashlib.sha256((root / "Cargo.toml").read_bytes()).hexdigest() != ROOT_SHA256:
            raise SystemExit("pinned workspace manifest digest mismatch")
        run([sys.executable, str(HERE / "resolve.py"), str(root), str(src)])
        subprocess.run(["patch", "-p1", "--no-backup-if-mismatch", "-i", str(HERE / "epilogue.patch")], cwd=src, env=env, check=True)
        digest = tree_digest(src)
        if digest != OUTPUT_SHA256:
            raise SystemExit(f"draft output tree digest mismatch: {digest}")
        print(f"draft output tree sha256: {digest}")
        shutil.copytree(src, out)
    print(f"inert VM draft prepared: {out}")
    print("Synthetic diagnostic issuance/publication only; refund steps deny-all. No production admission.")


if __name__ == "__main__":
    main()
