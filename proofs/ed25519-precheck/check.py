"""Compare a pinned Aptos native projection with the RV64 signature-only guest."""

import argparse
from hashlib import sha3_256
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("projection", "host", "elf", "new_output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    out = args.new_output
    out.mkdir()
    fixture = Path(__file__).parent / "fixtures" / "agent_pay.signed.bcs"
    inputs = out / "native"
    subprocess.run([args.projection, fixture, inputs], check=True)
    raw, key, sig = [
        (inputs / name).read_bytes() for name in ("raw.bcs", "public-key.bin", "signature.bin")
    ]
    message = sha3_256(b"APTOS::RawTransaction").digest() + raw
    if message != (inputs / "signing-message.bin").read_bytes():
        raise ValueError("native Aptos signing message differs")
    # Assert this fixture has the legacy Ed25519 BCS layout before mutating a field.
    def encode(r, k, s):
        return r + b"\x00\x20" + k + b"\x40" + s

    if encode(raw, key, sig) != fixture.read_bytes():
        raise ValueError("not the expected single-sender fixture")

    # The scalar group order is excluded by Aptos's S < L check.
    order = (2**252 + 27742317777372353535851937790883648493).to_bytes(32, "little")
    cases = [
        ("original", raw, key, sig, True),
        ("changed-signature", raw, key, bytes([sig[0] ^ 1]) + sig[1:], False),
        ("changed-raw", raw[:-1] + bytes([raw[-1] ^ 1]), key, sig, False),
        ("noncanonical-scalar", raw, key, sig[:32] + order, False),
    ]
    for name, r, k, s, valid in cases:
        case = out / name
        case.mkdir()
        if not valid:
            signed = case / "signed.bcs"
            signed.write_bytes(encode(r, k, s))
            native = subprocess.run([args.projection, signed, case / "projection"])
            if native.returncode != 1 or (case / "projection").exists():
                raise ValueError(f"unexpected native acceptance or failure: {name}")
        paths = [case / filename for filename in ("raw.bcs", "public-key.bin", "signature.bin")]
        for path, data in zip(paths, (r, k, s)):
            path.write_bytes(data)
        public = case / "precheck.digest"
        result = subprocess.run([args.host, args.elf, public, *paths])
        if valid:
            result.check_returncode()
            expected = sha3_256(b"ranvier/ed25519-precheck/v1" + key + sig + raw).digest()
            if public.read_bytes() != expected:
                raise ValueError("incorrect precheck digest")
        elif result.returncode != 1 or public.exists():
            raise ValueError(f"unexpected guest acceptance or failure: {name}")
        print(f"{name}: native and guest {'accepted' if valid else 'rejected'}", flush=True)


if __name__ == "__main__":
    main()
