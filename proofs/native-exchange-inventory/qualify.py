"""Run the strict native inventory check and the missing-observation build on both fixtures."""

import argparse
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def qualify(stage):
    cargo = ["cargo", "+1.90.0", "run", "--offline", "--locked", "--quiet"]
    with tempfile.TemporaryDirectory() as tmp:
        for missing in [False, True]:
            args = cargo + (["--features", "omit-resolve-control"] if missing else [])
            for fixture, reference in [("b-alt", "success"), ("owner", "kept")]:
                if shutil.disk_usage(stage).free < 10 * 2**30:
                    raise RuntimeError("less than 10 GiB free")
                out = Path(tmp) / f"{fixture}-{missing}.bcs"
                run = subprocess.run(
                    args
                    + [
                        "--",
                        HERE / "inputs/after-a.bcs",
                        HERE / f"inputs/{fixture}.batch.bcs",
                        out,
                    ],
                    cwd=stage,
                    capture_output=True,
                    text=True,
                )
                if missing:
                    if (
                        run.returncode != 1
                        or run.stdout
                        or out.exists()
                        or "missing, extra or reordered allocator/operation/resolution/serialization hooks"
                        not in run.stderr
                    ):
                        raise RuntimeError(f"unexpected missing-resolve result: {run}")
                    print(
                        f"{fixture}: rejected missing resolve, no output file or stdout"
                    )
                else:
                    if (
                        run.returncode
                        or out.read_bytes()
                        != (HERE / f"reference/{reference}-output.bcs").read_bytes()
                    ):
                        raise RuntimeError(f"native output mismatch: {run}")
                    print(f"{fixture}: {run.stdout.strip()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    qualify(parser.parse_args().stage)
