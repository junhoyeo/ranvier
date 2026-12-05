#!/usr/bin/env python3
"""Stage the historical chain184 move-vm-metrics overlay from pinned Aptos sources."""
import argparse
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

REV = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"
CRATE = "third_party/move/move-vm/metrics"
EXPECTED = {
    "Cargo.toml": "6f143e194a194ed827bb8e4b0f0d63a6f08856b102124b5894a649404924c1bd",
    "src/lib.rs": "f1efc40360ccc9340d0212c5e180a42d34f2fa13efc14eef858d409854b5db3e",
}
HERE = Path(__file__).resolve().parent
RESOLVER = HERE.parent.parent / "signed-transition-check/host-partition/resolve-workspace-inheritance.py"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aptos_checkout", type=Path, help="git repository containing the pinned Aptos revision")
    parser.add_argument("output", type=Path, help="new directory for the staged crate")
    args = parser.parse_args()
    archive = subprocess.run(
        ["git", "-C", str(args.aptos_checkout), "archive", "--format=tar", REV,
         "Cargo.toml", CRATE], check=True, stdout=subprocess.PIPE,
    ).stdout
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar.getmembers():
                if member.isfile():
                    target = root / member.name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(tar.extractfile(member).read())
        for source in (root / CRATE).rglob("*"):
            if source.is_file():
                dest = args.output / source.relative_to(root / CRATE)
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(source.read_bytes())
        subprocess.run([sys.executable, str(RESOLVER), str(root), str(args.output)], check=True)
        subprocess.run(["patch", "-p1", "-i", str(HERE / "guest-timer.patch")],
                       cwd=args.output, check=True)
    actual = {str(path.relative_to(args.output)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in args.output.rglob("*") if path.is_file()}
    if actual != EXPECTED:
        raise SystemExit(f"staged file digests differ from historical overlay: {actual}")
    print("verified historical move-vm-metrics file digests")


if __name__ == "__main__":
    main()
