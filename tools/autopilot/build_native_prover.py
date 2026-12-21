#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the isolated RVNM SP1 guest and its local CPU runner.

This does not create a proof, publish artifacts, or change any existing proof
profile.  It refuses an SP1 compiler older than the pinned Rust dependencies.
"""

import argparse
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
TARGET = "riscv64im-succinct-zkvm-elf"


def run(argv, **kwargs):
    subprocess.run(argv, check=True, **kwargs)


def rust_version(compiler: Path) -> tuple[int, int]:
    output = subprocess.check_output([compiler, "-V"], text=True).strip()
    try:
        version = output.split()[1].split("-")[0]
        major, minor, *_ = version.split(".")
        return int(major), int(minor)
    except (IndexError, ValueError) as error:
        raise SystemExit(f"Could not parse SP1 rustc version: {output!r}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sp1-rustc", type=Path, required=True)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--upstream", type=Path, help="Pinned Aptos checkout used to prepare guest overlays")
    parser.add_argument("--registry-cache", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "target/native-market")
    args = parser.parse_args()
    compiler = args.sp1_rustc.resolve(strict=True)
    if rust_version(compiler) < (1, 93):
        raise SystemExit(
            f"RVNM needs an SP1 rustc >= 1.93; {compiler} is {subprocess.check_output([compiler, '-V'], text=True).strip()}. "
            "Do not build with an older compiler: it would require changing the pinned dependency graph."
        )
    if not all((ROOT / name).is_dir() for name in (".v3-guest/aptos-vm", ".chain184-guest/aptos-types")):
        from build import prepare_overlays

        upstream = args.upstream or next(
            (Path.home() / ".cargo/git/checkouts").glob("aptos-core-*/e33e3c1"), None
        )
        if not upstream:
            parser.error("Pass --upstream with the pinned Aptos checkout")
        prepare_overlays(upstream.resolve(), args.registry_cache)
    guest = ROOT / "proofs/native-market"
    host = ROOT / "proofs/settlement-aggregator-host"
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    cargo = ["cargo", "+1.97.1", "build", "--release", "--locked"]
    if args.offline:
        cargo.append("--offline")
    env = {
        **os.environ,
        "CARGO_INCREMENTAL": "0",
        "CARGO_PROFILE_RELEASE_DEBUG": "0",
        "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "3"),
        "CC_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-gcc",
        "CFLAGS_riscv64im_succinct_zkvm_elf": "-march=rv64im -mabi=lp64",
        "AR_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-ar",
        "RANLIB_riscv64im_succinct_zkvm_elf": "riscv64-unknown-elf-ranlib",
    }
    flags = [
        f"--remap-path-prefix={ROOT}=/ranvier",
        "-C",
        "passes=lower-atomic",
        "-C",
        "link-arg=--image-base=2013265920",
        "-C",
        "panic=abort",
        "--cfg",
        'getrandom_backend="custom"',
        "-C",
        "llvm-args=-misched-prera-direction=bottomup",
        "-C",
        "llvm-args=-misched-postra-direction=bottomup",
    ]
    run(
        [*cargo, "--target", TARGET, "--target-dir", guest / "target"],
        cwd=guest,
        env={**env, "RUSTC": str(compiler), "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags)},
    )
    run([*cargo, "--bin", "native-market", "--target-dir", host / "target"], cwd=host, env=env)
    artifacts = [
        (guest / "target" / TARGET / "release" / "ranvier-native-market", output / "ranvier-native-market"),
        (host / "target" / "release" / "native-market", output / "native-market"),
    ]
    for source, destination in artifacts:
        temporary = destination.with_suffix(".tmp")
        shutil.copy2(source, temporary)
        temporary.replace(destination)


if __name__ == "__main__":
    main()
