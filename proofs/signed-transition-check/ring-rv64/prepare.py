"""Prepare a scratch build from the verified crates.io archive (Python 3.12+)."""
import argparse
import hashlib
import io
import re
import shutil
import tarfile
from pathlib import Path

ARCHIVE_SHA256 = "3053cf52e236a3ed746dfc745aa9cacf1b791d846bdaf412f60a8d7d6e17c8fc"
HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("out", type=Path, help="must not exist")
    args = parser.parse_args()
    data = args.archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        parser.error("unexpected ring archive digest")
    args.out.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        archive.extractall(args.out, filter="data")
    shutil.copytree(HERE / "guest", args.out / "guest")
    source = args.out / "ring-0.16.20" / "tests" / "rsa_pkcs1_verify_tests.txt"
    valid = [body for body in re.split(r"\n\s*\n", source.read_text())
             if "Result = P" in body and "Digest = SHA256" in body]
    # Three upstream test cases pinned by the archive: two key sizes and
    # both an empty and a nonempty signed message.
    for case, index in enumerate((0, 4, 6)):
        fields = dict(re.findall(r"^(Key|Msg|Sig) = (.*)$", valid[index], re.M))
        dest = args.out / "vectors" / str(case)
        dest.mkdir(parents=True)
        for name in ("Key", "Msg", "Sig"):
            value = fields[name]
            (dest / name.lower()).write_bytes(b"" if value == '\"\"' else bytes.fromhex(value))
    print(f"Prepared {args.out}; apply ring-rv64.patch before building")


if __name__ == "__main__":
    main()
