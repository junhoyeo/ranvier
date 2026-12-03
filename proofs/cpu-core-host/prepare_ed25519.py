"""Prepare the #69 public fixture using the pinned Aptos native verifier."""
import argparse
from hashlib import sha3_256
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("projector", type=Path)
    parser.add_argument("new_directory", type=Path)
    args = parser.parse_args()
    fixture = Path(__file__).resolve().parents[1] / "ed25519-precheck/fixtures/agent_pay.signed.bcs"
    out = args.new_directory
    subprocess.run([args.projector.resolve(), fixture, out], check=True)
    raw, key, sig = [(out / name).read_bytes() for name in ("raw.bcs", "public-key.bin", "signature.bin")]
    if raw + b"\x00\x20" + key + b"\x40" + sig != fixture.read_bytes():
        raise ValueError("native projection did not reconstruct the signed fixture")
    if (out / "signing-message.bin").read_bytes() != sha3_256(b"APTOS::RawTransaction").digest() + raw:
        raise ValueError("unexpected Aptos signing message")
    digest = sha3_256(b"ranvier/ed25519-precheck/v1" + key + sig + raw).digest()
    (out / "expected.bin").write_bytes(digest)
    print(f"Native Ed25519 precheck accepted. Expected public bytes: {digest.hex()}")


if __name__ == "__main__":
    main()
