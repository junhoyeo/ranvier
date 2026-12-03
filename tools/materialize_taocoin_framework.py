#!/usr/bin/env python3
"""Prepare a local TEST framework without editing the upstream checkout or old fixtures."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "move-profiles/taocoin-local-test"
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
FRAMEWORK = Path("aptos-move/framework")
PACKAGES = ("move-stdlib", "aptos-stdlib", "aptos-framework", "aptos-token",
            "aptos-token-objects", "aptos-experimental")
COIN_IDS = re.compile(r"\b(aptos_coin|AptosCoin)\b")
RENAMES = {"aptos_coin": "tao_coin", "AptosCoin": "TaoCoin"}


def materialize(upstream, out):
    out.mkdir(parents=True, exist_ok=False)
    paths = [str(FRAMEWORK / pkg / item) for pkg in PACKAGES for item in ("sources", "Move.toml")]
    archive = subprocess.check_output(["git", "-C", upstream, "archive", PIN, "LICENSE", *paths])
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for member in tar:
            if member.isfile():
                dest = out / member.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tar.extractfile(member).read())

    framework = out / FRAMEWORK
    subprocess.run(["git", "apply", "--no-index", str(PROFILE / "local-test.patch")],
                   cwd=framework, check=True)
    # Rewrite only the audited module/type identifiers, including the type-name check
    # for the special metadata object at 0xa. Substrings in upstream ABI names stay intact.
    files = sorted(framework.glob("*/sources/**/*.move"))
    refs = json.loads((PROFILE / "coin-references.json").read_text())
    found = [p.relative_to(framework).as_posix() for p in files if COIN_IDS.search(p.read_text())]
    if found != refs:
        raise ValueError("unexpected native coin reference inventory")
    patched = {line[6:] for line in (PROFILE / "local-test.patch").read_text().splitlines()
               if line.startswith("+++ b/")}
    for rel in sorted(set(refs) | patched):
        path = framework / rel
        text = path.read_text()
        if rel in refs:
            text = COIN_IDS.sub(lambda m: RENAMES[m[0]], text)
        marker = "#" if path.suffix == ".toml" else "//"
        path.write_text(f"{marker} Modified for Ranvier local TEST from Apache-2.0 aptos-core {PIN}.\n" + text)
        if path.name.startswith("aptos_coin."):
            path.rename(path.with_name(path.name.replace("aptos_coin.", "tao_coin.", 1)))
    inputs = {p.relative_to(out).as_posix(): hashlib.sha3_256(p.read_bytes()).hexdigest()
              for p in sorted(out.rglob("*")) if p.is_file()}
    (out / "source-sha3.json").write_text(json.dumps(inputs, indent=2) + "\n")


def verify(out, file):
    expected = json.loads((PROFILE / "checksums.json").read_text())[file]
    actual = hashlib.sha3_256((out / file).read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(f"{file}: SHA3-256 mismatch: expected {expected}, got {actual}")
    print(f"{file} SHA3-256: {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--compile", action="store_true", help="build ranvier-test.mrb with pinned compiler")
    args = parser.parse_args()
    out = args.out.resolve()
    materialize(args.upstream.resolve(), out)
    verify(out, "source-sha3.json")
    if args.compile:
        subprocess.run(["cargo", "+1.90.0", "run", "--locked", "--example", "ranvier_framework_build",
                        "--", out], cwd=ROOT / "crates/ranvier-aptos-executor", check=True)
        verify(out, "ranvier-test.mrb")


if __name__ == "__main__":
    main()
