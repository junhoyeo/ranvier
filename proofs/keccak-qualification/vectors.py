"""Compare stock and patched guests with independent local digest implementations."""
import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("runner", type=Path)
    parser.add_argument("stock", type=Path)
    parser.add_argument("patched", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="rv64-keccak-vectors-") as directory:
        d = Path(directory)
        for n in (0, 3, 135, 136, 137, 272, 409):
            message = b"abc" if n == 3 else bytes(i % 251 for i in range(n))
            raw = d / "message"
            raw.write_bytes(message)
            keccak = subprocess.run(
                ["openssl", "dgst", "-KECCAK-256", "-binary", str(raw)],
                check=True, capture_output=True,
            ).stdout
            for selector, expected in ((0, hashlib.sha3_256(message).digest()), (1, keccak)):
                if len(expected) != 32:
                    raise ValueError("unexpected digest length")
                input_path = d / "input"
                input_path.write_bytes(bytes([selector]) + message)
                for name, elf in (("stock", args.stock), ("patched", args.patched)):
                    output = d / f"{name}-{selector}-{n}.public"
                    result = subprocess.run(
                        [str(args.runner), str(elf), str(output), str(input_path)],
                        check=True, capture_output=True,
                    )
                    if output.read_bytes() != expected:
                        raise ValueError(f"{name} algorithm={selector} length={n}: digest mismatch")
                    print(f"{name} algorithm={selector} length={n}: {result.stderr.decode().strip()}")


if __name__ == "__main__":
    main()
