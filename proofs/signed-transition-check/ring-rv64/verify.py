"""Run three RSA verification vectors and two mismatches through the SP1 interpreter."""
import argparse
import hashlib
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("runner", type=Path)
    parser.add_argument("elf", type=Path)
    parser.add_argument("vectors", type=Path)
    parser.add_argument("out", type=Path, help="must not exist")
    args = parser.parse_args()
    args.out.mkdir()

    def run(name, key, msg, sig, success):
        public = args.out / f"{name}.public"
        result = subprocess.run([args.runner, args.elf, public, key, msg, sig], capture_output=True)
        (args.out / f"{name}.log").write_bytes(result.stderr)
        if success:
            result.check_returncode()
            if public.read_bytes() != hashlib.sha256(msg.read_bytes()).digest():
                raise ValueError(f"{name}: wrong public message digest")
        elif (result.returncode != 1 or public.exists() or b"public_bytes=0" not in result.stderr
              or b"invalid RSA PKCS#1" not in result.stderr):
            raise ValueError(f"{name}: expected a signature rejection and no public output")
        print(name, result.returncode)

    for i in range(3):
        d = args.vectors / str(i)
        run(f"valid-{i}", d/"key", d/"msg", d/"sig", True)
    changed = args.out / "changed-message"
    changed.write_bytes((d/"msg").read_bytes() + b"x")
    run("wrong-message", d/"key", changed, d/"sig", False)
    changed = args.out / "changed-signature"
    sig = bytearray((d/"sig").read_bytes())
    sig[-1] ^= 1
    changed.write_bytes(sig)
    run("wrong-signature", d/"key", d/"msg", changed, False)


if __name__ == "__main__":
    main()
