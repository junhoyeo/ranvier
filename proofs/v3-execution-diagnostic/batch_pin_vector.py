#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Independently regenerate the diagnostic batch-pin vector fixture.

Prints the fixture JSON on stdout; the committed file must match exactly.
BCS here is written from the specification, not from any Rust crate output.
"""
import hashlib
import json
import sys

DOMAIN = b"ranvier/v3-diagnostic-batch/v1\0"


def uleb(n):
    out = bytearray()
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def batch_pin(issuance, ordinary):
    deposit = uleb(len(issuance)) + b"".join(
        bytes(r) + bytes(f) + a.to_bytes(8, "little") for (r, f, a) in issuance)
    ordinary_bcs = uleb(len(ordinary)) + b"".join(uleb(len(b)) + bytes(b) for b in ordinary)
    return hashlib.sha3_256(DOMAIN + deposit + ordinary_bcs).hexdigest()


def hex_entry(name, mutation, issuance, ordinary, pin):
    return {"name": name, "mutation": mutation,
            "issuance": [{"receiver": bytes(r).hex(), "refund": bytes(f).hex(), "amount_rao": a}
                         for (r, f, a) in issuance],
            "ordinary": [bytes(b).hex() for b in ordinary], "pin_hex": pin}


def main():
    positive_records = [([1] * 32, [2] * 32, 1), ([2] * 32, [3] * 32, 2)]
    positive_ordinary = [[3] * 10, [4] * 12]
    positive_pin = batch_pin(positive_records, positive_ordinary)
    controls = [
        hex_entry("issuance_count_minus_one", "drop the second issuance record",
                  positive_records[:1], positive_ordinary, batch_pin(positive_records[:1], positive_ordinary)),
        hex_entry("ordinary_count_minus_one", "drop the second ordinary item",
                  positive_records, positive_ordinary[:1], batch_pin(positive_records, positive_ordinary[:1])),
        hex_entry("first_record_rao_incremented", "record 0 amount_rao 1 -> 2",
                  [(positive_records[0][0], positive_records[0][1], 2), positive_records[1]],
                  positive_ordinary,
                  batch_pin([(positive_records[0][0], positive_records[0][1], 2), positive_records[1]],
                            positive_ordinary)),
        hex_entry("second_ordinary_last_byte_incremented", "ordinary item 1 last byte 0x04 -> 0x05",
                  positive_records, [positive_ordinary[0], [4] * 11 + [5]],
                  batch_pin(positive_records, [positive_ordinary[0], [4] * 11 + [5]])),
        hex_entry("extra_ordinary_item", "append one 0x05 ordinary item",
                  positive_records, positive_ordinary + [[5]],
                  batch_pin(positive_records, positive_ordinary + [[5]])),
    ]
    for control in controls:
        assert control["pin_hex"] != positive_pin, control["name"]
    fixture = {
        "format": "ranvier/v3-diagnostic-batch-pin-vector/v1",
        "note": ("Independent Python BCS implementation of the diagnostic batch pin: "
                 "sha3-256 over 'ranvier/v3-diagnostic-batch/v1'+NUL || BCS((Vec<DepositV1>, Vec<Vec<u8>>)). "
                 "Every entry carries its FULL exact input vectors and the independently generated expected pin, so a "
                 "second implementation must recompute each pin from the stated inputs. Fixture identity only; "
                 "never authenticated vault context. Regenerate with batch_pin_vector.py."),
        "domain_hex": DOMAIN.hex(),
        "positive": {"issuance": [{"receiver": bytes(r).hex(), "refund": bytes(f).hex(), "amount_rao": a}
                                  for (r, f, a) in positive_records],
                     "ordinary": [bytes(b).hex() for b in positive_ordinary],
                     "pin_hex": positive_pin},
        "negative_controls": controls,
    }
    json.dump(fixture, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
