#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate named Ed25519 boundary records from pinned speccheck/Wycheproof fixtures."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
payload = (HERE / "fixtures/cases.bin").read_bytes()
offset = 0
cases = []
while offset < len(payload):
    fields = []
    for _ in range(3):
        size = int.from_bytes(payload[offset:offset + 4], "little")
        offset += 4
        fields.append(payload[offset:offset + size])
        offset += size
    cases.append(fields)
# The first Wycheproof entry is a valid signature under a non-small-order key.
valid_a, valid_sig, valid_msg = cases[12]
assert len(valid_a) == 32 and len(valid_sig) == 64
records = []
def add(name, a, sig, msg=valid_msg):
    records.append((name, a, sig, msg))
def point(name, encoded):
    add(name + "/A", encoded, valid_sig)
    add(name + "/R", valid_a, encoded + valid_sig[32:])

p = 2**255 - 19
for j in range(19):
    for sign in range(2):
        for label, y in (("noncanonical", p+j), ("canonical", j)):
            encoded = (y | (sign << 255)).to_bytes(32, "little")
            point(f"y={label}-{j}-sign{sign}", encoded)
for y in (1, p-1):
    for sign in range(2):
        point(f"x=0-y{y}-sign{sign}", (y | sign << 255).to_bytes(32, "little"))
torsion = [
"0100000000000000000000000000000000000000000000000000000000000000",
"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
"0000000000000000000000000000000000000000000000000000000000000080",
"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
"0000000000000000000000000000000000000000000000000000000000000000",
"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
]
for i, encoded in enumerate(torsion):
    point(f"torsion-{i}", bytes.fromhex(encoded))
for size in (0, 31, 33):
    add(f"invalid-A-length-{size}", (valid_a + b"\0")[:size], valid_sig)
l = 2**252 + 27742317777372353535851937790883648493
for label, scalar in (("L-1", l-1), ("L", l), ("L+1", l+1), ("2^253",2**253), ("high-bit",2**255)):
    add("S-" + label, valid_a, valid_sig[:32] + scalar.to_bytes(32,"little"))
# These upstream vectors specifically cover mixed-order cofactorless acceptance/rejection.
for i in (3,4,5):
    a,sig,msg = cases[i]
    add(f"speccheck-mixed-order-{i}",a,sig,msg)
output = bytearray()
for name, a, sig, msg in records:
    for data in (a,sig,msg):
        output += len(data).to_bytes(4,"little") + data
(HERE / "fixtures/extra-cases.bin").write_bytes(output)
(HERE / "fixtures/extra-cases-labels.txt").write_text("".join(name + "\n" for name, *_ in records))
points = [a for name, a, _, _ in records if name.endswith("/A")]
assert len(points) == 88 and all(len(a) == 32 for a in points)
(HERE / "fixtures/point-cases.bin").write_bytes(b"".join(points))
print(f"generated {len(records)} named boundary cases and {len(points)} point cases")
