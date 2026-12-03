"""Compare the guest with the native reference and require attributable, zero-output rejections."""

import argparse
import hashlib
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runner", "elf", "genesis", "new_output_directory"):
        parser.add_argument(name, type=Path)
    a = parser.parse_args()
    fixture = Path(__file__).resolve().parents[2] / "fixtures/chain83-deposit-witness"
    honest = fixture / "witness-v1.bcs"
    expected = (fixture / "expected-public-v1.bin").read_bytes()
    if (
        hashlib.sha3_256(a.genesis.read_bytes()).hexdigest()
        != "5491cafe1ce26a742eb792078963523163336d12c8ed4db7f7bc2f74b3059eee"
    ):
        parser.error("expected independently pinned strict zero genesis")
    dest = a.new_output_directory
    dest.mkdir()
    data = honest.read_bytes()
    changed = bytearray(data)
    changed[-8] ^= 1  # last record's u64 little-endian rao
    (dest / "amount.bcs").write_bytes(changed)
    (dest / "trailing.bcs").write_bytes(data + b"x")
    changed = bytearray(data)
    changed[0] ^= 1
    (dest / "instance.bcs").write_bytes(changed)
    # Keep a well-formed BCS snapshot but change its authenticated version.
    parent = bytearray(a.genesis.read_bytes())
    parent[8:16] = (1).to_bytes(8, "little")
    (dest / "version.bcs").write_bytes(parent)
    cases = [
        ("actual", a.genesis, honest, None),
        ("altered-amount", a.genesis, dest / "amount.bcs", b"suffix/end mismatch"),
        (
            "trailing-record",
            a.genesis,
            dest / "trailing.bcs",
            b"oversized deposit batch",
        ),
        ("wrong-instance", a.genesis, dest / "instance.bcs", b"wrong deposit instance"),
        ("wrong-version", dest / "version.bcs", honest, b"noncanonical starting state"),
    ]
    for name, source, witness, error in cases:
        public = dest / (name + ".public")
        result = subprocess.run(
            [a.runner, a.elf, public, source, witness],
            capture_output=True,
            timeout=240,
            check=False,
        )
        (dest / (name + ".log")).write_bytes(result.stderr)
        if error is None:
            result.check_returncode()
            if public.read_bytes() != expected:
                raise ValueError(
                    "guest public bytes differ from independent native execution"
                )
        elif (
            result.returncode != 1
            or public.exists()
            or error not in result.stderr
            or b"public_bytes=0" not in result.stderr
        ):
            raise ValueError(f"{name}: did not observe the expected guest rejection")
        print(name, result.returncode)


if __name__ == "__main__":
    main()
