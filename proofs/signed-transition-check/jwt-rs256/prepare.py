"""Extract the pinned jsonwebtoken source into a new diagnostic directory."""
import hashlib
import sys
import tarfile
from pathlib import Path

archive, out = map(Path, sys.argv[1:])
expected = "6971da4d9c3aa03c3d8f3ff0f4155b534aad021292003895a469716b2a230378"
if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
    raise SystemExit("unexpected jsonwebtoken archive digest")
out.mkdir()
with tarfile.open(archive, "r:gz") as package:
    package.extractall(out, filter="data")
print(out / "jsonwebtoken-8.3.0")
