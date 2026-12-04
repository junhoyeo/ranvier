#!/usr/bin/env python3
"""Prepare a private Move unit-test fixture; never use its test mint as backing."""
import argparse
import io
from pathlib import Path
import re
import shutil
import subprocess
import tarfile

from materialize_taocoin_framework import PIN, materialize, verify

ROOT = Path(__file__).resolve().parents[1]
PACKAGES = ("move-stdlib", "aptos-stdlib", "aptos-framework")
RENAMES = {"aptos_coin": "tao_coin", "AptosCoin": "TaoCoin"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--module",
        type=Path,
        default=ROOT / "move-profiles/tao-withdraw-prototype/sources/tao_withdraw.move",
        help="withdrawal module source to test (v1 default; v2 derivative passes its own path)",
    )
    args = parser.parse_args()
    out = args.out.resolve()
    materialize(args.upstream.resolve(), out)
    verify(out, "source-sha3.json")
    paths = [f"aptos-move/framework/{name}/tests" for name in PACKAGES]
    raw = subprocess.check_output(["git", "-C", str(args.upstream), "archive", PIN, *paths])
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive:
            if member.isfile():
                dest = out / member.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                data = archive.extractfile(member).read()
                if dest.suffix == ".move":
                    text = re.sub(r"\b(aptos_coin|AptosCoin)\b", lambda m: RENAMES[m[0]], data.decode())
                    data = text.encode()
                dest.write_bytes(data)
    package = out / "tao-withdraw-package"
    (package / "sources").mkdir(parents=True)
    shutil.copyfile(args.module, package / "sources/tao_withdraw.move")
    (package / "Move.toml").write_text(
        '[package]\nname = "TaoWithdrawPrototype"\nversion = "0.1.0"\n'
        '[dependencies]\nRanvierFramework = { local = "../aptos-move/framework/aptos-framework" }\n'
    )
    print(f"Private test package: {package}")


if __name__ == "__main__":
    main()
