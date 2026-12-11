#!/usr/bin/env python3
"""Decode selector guest diagnostic BCS and compare full VM output to native."""
import hashlib
import json
import sys
from pathlib import Path

def length(data, pos):
    value = shift = 0
    while True:
        if pos >= len(data) or shift >= 35:
            raise ValueError("bad ULEB128")
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, pos
        shift += 7

def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: decode.py <cold|warm> <diagnostic.bcs> <native-output.bcs>")
    mode, result, expected = sys.argv[1:]
    if mode not in ("cold", "warm"):
        raise SystemExit("invalid mode")
    data = Path(result).read_bytes()
    size, pos = length(data, 0)
    output, pos = data[pos:pos+size], pos+size
    count, pos = length(data, pos)
    end = pos + count * 32
    if count >= 4096 or end + 8 != len(data):
        raise ValueError("invalid or saturated diagnostic")
    misses = [data[i:i+32].hex() for i in range(pos, end, 32)]
    parent_count = int.from_bytes(data[end:end+8], "little")
    if output != Path(expected).read_bytes():
        raise ValueError("complete TransactionOutput differs")
    if mode == "cold" and (count == 0 or parent_count == 0):
        raise ValueError("cold did not verify an authenticated module")
    if mode == "warm" and parent_count != 0:
        raise ValueError("warm verified an authenticated module")
    print(json.dumps({"mode":mode, "full_output_sha256":hashlib.sha256(output).hexdigest(),
          "full_output_bytes":len(output), "verifier_invocations":count,
          "authenticated_hash_invocations":parent_count, "invocation_hashes":misses}, indent=2))

if __name__ == "__main__":
    main()
