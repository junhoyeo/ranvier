#!/usr/bin/env python3
"""Materialize object.rs and the pinned subset of its address/hash dependencies."""
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = "e33e3c1b9e8c4780b488df66fed58ee990de8b16"


def source(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", f"{PIN}:{path}"]).decode()


def item(text, prefix):
    # Extract a whole item at its original indentation, including its closing brace.
    matches = list(re.finditer(r"^" + re.escape(prefix) + r"[^\n]*$", text, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"expected one item starting with {prefix!r}")
    start = matches[0]
    if start.group().endswith(";"):
        return start.group()
    indent = prefix[:len(prefix) - len(prefix.lstrip())]
    end = text.index("\n" + indent + "}\n", start.end())
    return text[start.start():end + len(indent) + 2]


def emit(name, text):
    out = HERE / "src/upstream" / name
    if out.exists():
        if out.read_bytes() != text.encode():
            sys.exit(f"refusing to replace changed file: {out}")
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(text.encode())


if len(sys.argv) != 2:
    sys.exit("usage: python3 prepare.py /path/to/aptos-core")
subprocess.run([sys.executable, HERE.parent / "signer-native-factory/prepare.py", sys.argv[1]], check=True)
emit("object.rs", source("aptos-move/framework/src/natives/object.rs"))
auth = source("types/src/transaction/authenticator.rs")
hash_src = source("crates/aptos-crypto/src/hash.rs")
header = "\n".join(auth.splitlines()[:3])
emit("address.rs", "\n".join([
    header, "use move_core_types::account_address::AccountAddress;",
    item(hash_src, "use tiny_keccak::"),
    "#[allow(dead_code)]", "#[repr(u8)]", item(auth, "pub enum Scheme {"),
    item(auth, "pub struct AuthenticationKey("), "impl AuthenticationKey {",
    *[item(auth, p) for p in ["    pub const LENGTH:", "    pub const fn new(",
        "    pub fn from_preimage(", "    pub fn object_address_from_object(", "    pub fn account_address("]],
    "}", item(hash_src, "pub struct HashValue {"), "impl HashValue {",
    *[item(hash_src, p) for p in ["    pub const LENGTH:", "    pub const fn zero(",
        "    pub fn sha3_256_of(", "    fn from_keccak(", "    fn as_ref_mut("]],
    "}", item(hash_src, "impl AsRef<[u8; HashValue::LENGTH]> for HashValue {"), "",
]))
