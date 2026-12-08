"""Extract only the public pinned JWT and prepare negative controls."""
import base64
import hashlib
import re
import sys
from pathlib import Path

source, out = map(Path, sys.argv[1:])
if hashlib.sha256(source.read_bytes()).hexdigest() != "81ac965aa26c411e327ee3ad4242854a5e88dc8b90033fd6d7c679bda787d5a5":
    raise SystemExit("unexpected pinned Aptos SDK source")
text = source.read_text().split("test_derive_keyless_account", 1)[1]
token = re.search(r'let jwt = "([^"]+)";', text).group(1)
if hashlib.sha256(token.encode()).hexdigest() != "0397f2601aaf27075d1832cc6f427311d666ecfea6fc693e3a15fbee5efc9019":
    raise SystemExit("unexpected public token")
out.mkdir()
header, payload, signature = token.split(".")
flip = lambda s: ("A" if s[0] != "A" else "B") + s[1:]
es = base64.urlsafe_b64encode(b'{"alg":"ES256","typ":"JWT"}').decode().rstrip("=")
for name, value in {
    "valid": token, "bad-signature": header + "." + payload + "." + flip(signature),
    "bad-message": header + "." + flip(payload) + "." + signature,
    "unsupported": es + "." + payload + "." + signature,
}.items():
    (out / name).write_text(value)
for i in range(4):
    (out / f"case{i}").write_bytes(bytes([i]))
